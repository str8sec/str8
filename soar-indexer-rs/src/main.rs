//! soar-indexer-rs: Server HTTP OpenSearch-compatible ringan (Axum + SQLite FTS5).

use anyhow::Result;
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path as AxumPath, Query, State},
    http::StatusCode,
    middleware,
    response::IntoResponse,
    routing::{get, post, put},
    Json, Router,
};
use clap::Parser;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::net::TcpListener;
use tracing::{error, info, warn};

mod auth;
mod store;

use auth::{basic_auth_middleware, is_loopback_bind, AuthConfig};
use store::{
    validate_retention_days, AlertStore, BulkActionKind, BulkOp, IngestDoc, QueryTimeoutError,
    WriteResultKind,
};

#[derive(Parser, Debug, Clone)]
#[command(
    name = "soar-indexer-rs",
    about = "Lightweight OpenSearch-compatible SOAR log and alert indexer (Axum + SQLite WAL/FTS5, :9200)"
)]
struct Args {
    /// HTTP server bind address.
    #[arg(long, env = "SOAR_INDEXER_BIND", default_value = "127.0.0.1:9200")]
    bind: String,

    /// Path to SQLite database file.
    #[arg(long, env = "SOAR_INDEXER_DB", default_value = "./state/soar-indexer.db")]
    db: String,

    /// Basic Auth username (compatible with WAZUH_INDEXER_USER).
    #[arg(long, env = "SOAR_INDEXER_USER", default_value = "admin")]
    username: String,

    /// Basic Auth password (compatible with WAZUH_INDEXER_PASS; required on non-loopback binds).
    #[arg(long, env = "SOAR_INDEXER_PASS", default_value = "")]
    password: String,

    /// Allow binding to a non-loopback address without Basic Auth (local testing only).
    #[arg(long, default_value_t = false)]
    allow_insecure_no_auth: bool,

    /// Historical event retention in days (0 = disable automatic pruning).
    #[arg(long, env = "SOAR_INDEXER_RETENTION_DAYS", default_value = "90")]
    retention_days: u64,

    /// Per-query SQLite execution timeout in milliseconds (0 = unlimited).
    #[arg(long, env = "SOAR_INDEXER_QUERY_TIMEOUT_MS", default_value = "15000")]
    query_timeout_ms: u64,
}

#[derive(Default)]
struct IndexerMetrics {
    search_requests_total: AtomicU64,
    search_errors_total: AtomicU64,
    search_timeouts_total: AtomicU64,
    search_duration_ms_sum: AtomicU64,
    single_index_requests_total: AtomicU64,
    bulk_requests_total: AtomicU64,
    bulk_docs_indexed_total: AtomicU64,
    bulk_errors_total: AtomicU64,
    prune_requests_total: AtomicU64,
    prune_deleted_docs_total: AtomicU64,
}

#[derive(Clone)]
struct AppState {
    store: AlertStore,
    seq: Arc<AtomicU64>,
    retention_days: u64,
    metrics: Arc<IndexerMetrics>,
    started_at: std::time::Instant,
}

impl AppState {
    fn next_doc_id(&self) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("soar-{}-{}", chrono::Utc::now().timestamp_micros(), n)
    }
}

#[derive(Debug, Deserialize)]
struct MitreQuery {
    since: Option<String>,
    until: Option<String>,
    agent_id: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct GetSearchQuery {
    q: Option<String>,
    size: Option<i64>,
    from: Option<i64>,
    #[serde(rename = "_source")]
    source: Option<String>,
}

fn default_index_name() -> String {
    format!("wazuh-alerts-4.x-{}", chrono::Utc::now().format("%Y.%m.%d"))
}

pub fn build_router(store: AlertStore, auth_cfg: AuthConfig, retention_days: u64) -> Router {
    let state = AppState {
        store,
        seq: Arc::new(AtomicU64::new(1)),
        retention_days,
        metrics: Arc::new(IndexerMetrics::default()),
        started_at: std::time::Instant::now(),
    };

    let bulk_routes = Router::new()
        .route("/_bulk", post(bulk_root))
        .route("/{index}/_bulk", post(bulk_with_index))
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024));

    let protected = Router::new()
        .route("/", get(cluster_banner))
        .route("/_cluster/health", get(cluster_health))
        .route("/metrics", get(prometheus_metrics))
        .route("/_search", get(search_all_get).post(search_all_post))
        .route("/{index}/_search", get(search_index_get).post(search_index_post))
        .route("/{index}/_doc", post(index_doc_auto_id))
        .route("/{index}/_doc/{id}", put(index_doc_with_id).post(index_doc_with_id))
        .route("/api/mitre/hits", get(get_mitre_hits))
        .route("/api/prune", post(post_prune))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .merge(bulk_routes)
        .route_layer(middleware::from_fn_with_state(auth_cfg, basic_auth_middleware))
        .with_state(state.clone());

    Router::new()
        .route("/healthz", get(healthz))
        .with_state(state)
        .merge(protected)
}

async fn healthz(State(st): State<AppState>) -> impl IntoResponse {
    match st.store.count_docs() {
        Ok(count) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "engine": "soar-indexer-rs",
                "docs": count,
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "status": "error", "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn cluster_banner() -> impl IntoResponse {
    Json(json!({
        "name": "soar-indexer-rs",
        "cluster_name": "soar-native-cluster",
        "cluster_uuid": "soar-indexer-sqlite-fts5",
        "version": {
            "number": "2.19.0",
            "distribution": "soar-indexer-rs",
            "lucene_version": "sqlite-fts5"
        },
        "tagline": "The OpenSearch Project: soar-indexer-rs"
    }))
}

async fn cluster_health(State(st): State<AppState>) -> impl IntoResponse {
    let res = tokio::task::spawn_blocking(move || st.store.count_docs()).await;
    match res {
        Ok(Ok(docs)) => (
            StatusCode::OK,
            Json(json!({
                "cluster_name": "soar-native-cluster",
                "status": "green",
                "timed_out": false,
                "number_of_nodes": 1,
                "number_of_data_nodes": 1,
                "active_primary_shards": 1,
                "active_shards": 1,
                "docs_count": docs,
            })),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "cluster_name": "soar-native-cluster",
                "status": "red",
                "error": e.to_string(),
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "cluster_name": "soar-native-cluster",
                "status": "red",
                "error": e.to_string(),
            })),
        )
            .into_response(),
    }
}

fn build_get_search_body(q: GetSearchQuery) -> Value {
    let mut obj = serde_json::Map::new();
    if let Some(s) = q.size {
        obj.insert("size".into(), json!(s));
    }
    if let Some(f) = q.from {
        obj.insert("from".into(), json!(f));
    }
    if let Some(src) = q.source {
        let trimmed = src.trim();
        if trimmed.eq_ignore_ascii_case("false") {
            obj.insert("_source".into(), json!(false));
        } else if !trimmed.eq_ignore_ascii_case("true") {
            let fields: Vec<String> = trimmed
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            obj.insert("_source".into(), json!(fields));
        }
    }
    if let Some(qs) = q.q.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        obj.insert("query".into(), json!({ "query_string": { "query": qs } }));
    } else {
        obj.insert("query".into(), json!({ "match_all": {} }));
    }
    Value::Object(obj)
}

async fn search_all_get(
    State(st): State<AppState>,
    Query(q): Query<GetSearchQuery>,
) -> impl IntoResponse {
    execute_search(st, None, build_get_search_body(q)).await
}

async fn search_all_post(State(st): State<AppState>, Json(body): Json<Value>) -> impl IntoResponse {
    execute_search(st, None, body).await
}

async fn search_index_get(
    State(st): State<AppState>,
    AxumPath(index): AxumPath<String>,
    Query(q): Query<GetSearchQuery>,
) -> impl IntoResponse {
    execute_search(st, Some(index), build_get_search_body(q)).await
}

async fn search_index_post(
    State(st): State<AppState>,
    AxumPath(index): AxumPath<String>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    execute_search(st, Some(index), body).await
}

async fn prometheus_metrics(State(st): State<AppState>) -> impl IntoResponse {
    let store = st.store.clone();
    let docs = tokio::task::spawn_blocking(move || store.count_docs())
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(0);
    let m = &st.metrics;
    let uptime_secs = st.started_at.elapsed().as_secs_f64();
    let body = format!(
        concat!(
            "# HELP soar_indexer_uptime_seconds Indexer process uptime in seconds.\n",
            "# TYPE soar_indexer_uptime_seconds gauge\n",
            "soar_indexer_uptime_seconds {:.3}\n",
            "# HELP soar_indexer_docs_total Total alert documents currently stored in SQLite FTS5.\n",
            "# TYPE soar_indexer_docs_total gauge\n",
            "soar_indexer_docs_total {}\n",
            "# HELP soar_indexer_search_requests_total Total OpenSearch-compatible search requests.\n",
            "# TYPE soar_indexer_search_requests_total counter\n",
            "soar_indexer_search_requests_total {}\n",
            "# HELP soar_indexer_search_errors_total Total failed search requests.\n",
            "# TYPE soar_indexer_search_errors_total counter\n",
            "soar_indexer_search_errors_total {}\n",
            "# HELP soar_indexer_search_timeouts_total Total timed-out search requests.\n",
            "# TYPE soar_indexer_search_timeouts_total counter\n",
            "soar_indexer_search_timeouts_total {}\n",
            "# HELP soar_indexer_search_duration_ms_sum Cumulative search query execution time in milliseconds.\n",
            "# TYPE soar_indexer_search_duration_ms_sum counter\n",
            "soar_indexer_search_duration_ms_sum {}\n",
            "# HELP soar_indexer_single_index_requests_total Total single-document index requests.\n",
            "# TYPE soar_indexer_single_index_requests_total counter\n",
            "soar_indexer_single_index_requests_total {}\n",
            "# HELP soar_indexer_bulk_requests_total Total NDJSON _bulk ingestion requests.\n",
            "# TYPE soar_indexer_bulk_requests_total counter\n",
            "soar_indexer_bulk_requests_total {}\n",
            "# HELP soar_indexer_bulk_docs_indexed_total Total documents indexed via _bulk.\n",
            "# TYPE soar_indexer_bulk_docs_indexed_total counter\n",
            "soar_indexer_bulk_docs_indexed_total {}\n",
            "# HELP soar_indexer_bulk_errors_total Total per-item or request errors during _bulk ingestion.\n",
            "# TYPE soar_indexer_bulk_errors_total counter\n",
            "soar_indexer_bulk_errors_total {}\n",
            "# HELP soar_indexer_prune_requests_total Total retention prune invocations.\n",
            "# TYPE soar_indexer_prune_requests_total counter\n",
            "soar_indexer_prune_requests_total {}\n",
            "# HELP soar_indexer_prune_deleted_docs_total Total historical documents deleted by retention pruning.\n",
            "# TYPE soar_indexer_prune_deleted_docs_total counter\n",
            "soar_indexer_prune_deleted_docs_total {}\n"
        ),
        uptime_secs,
        docs,
        m.search_requests_total.load(Ordering::Relaxed),
        m.search_errors_total.load(Ordering::Relaxed),
        m.search_timeouts_total.load(Ordering::Relaxed),
        m.search_duration_ms_sum.load(Ordering::Relaxed),
        m.single_index_requests_total.load(Ordering::Relaxed),
        m.bulk_requests_total.load(Ordering::Relaxed),
        m.bulk_docs_indexed_total.load(Ordering::Relaxed),
        m.bulk_errors_total.load(Ordering::Relaxed),
        m.prune_requests_total.load(Ordering::Relaxed),
        m.prune_deleted_docs_total.load(Ordering::Relaxed),
    );
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

async fn execute_search(st: AppState, index_pat: Option<String>, body: Value) -> impl IntoResponse {
    st.metrics.search_requests_total.fetch_add(1, Ordering::Relaxed);
    let metrics = st.metrics.clone();
    let res = tokio::task::spawn_blocking(move || st.store.search(index_pat.as_deref(), &body)).await;
    match res {
        Ok(Ok(outcome)) => {
            metrics
                .search_duration_ms_sum
                .fetch_add(outcome.took_ms, Ordering::Relaxed);
            (
                StatusCode::OK,
                Json(json!({
                    "took": outcome.took_ms,
                    "timed_out": false,
                    "_shards": { "total": 1, "successful": 1, "skipped": 0, "failed": 0 },
                    "hits": {
                        "total": { "value": outcome.total_hits, "relation": "eq" },
                        "max_score": Value::Null,
                        "hits": outcome.hits,
                    },
                    "aggregations": outcome.aggregations,
                })),
            )
                .into_response()
        }
        Ok(Err(e)) => {
            metrics.search_errors_total.fetch_add(1, Ordering::Relaxed);
            if e.downcast_ref::<QueryTimeoutError>().is_some() {
                metrics.search_timeouts_total.fetch_add(1, Ordering::Relaxed);
                return (
                    StatusCode::GATEWAY_TIMEOUT,
                    Json(json!({
                        "timed_out": true,
                        "error": { "type": "search_timeout_exception", "reason": e.to_string() },
                        "status": 504
                    })),
                )
                    .into_response();
            }
            (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": { "type": "query_shard_exception", "reason": e.to_string() },
                    "status": 400
                })),
            )
                .into_response()
        }
        Err(e) => {
            metrics.search_errors_total.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string(), "status": 500 })),
            )
                .into_response()
        }
    }
}

async fn index_doc_auto_id(
    State(st): State<AppState>,
    AxumPath(index): AxumPath<String>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let doc_id = st.next_doc_id();
    index_doc_inner(st, index, doc_id, body).await
}

async fn index_doc_with_id(
    State(st): State<AppState>,
    AxumPath((index, doc_id)): AxumPath<(String, String)>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    index_doc_inner(st, index, doc_id, body).await
}

async fn index_doc_inner(st: AppState, index: String, doc_id: String, body: Value) -> impl IntoResponse {
    st.metrics
        .single_index_requests_total
        .fetch_add(1, Ordering::Relaxed);
    let idx_clone = index.clone();
    let res = tokio::task::spawn_blocking(move || {
        st.store.index_doc(IngestDoc {
            id: doc_id,
            index_name: idx_clone,
            body,
        })
    })
    .await;

    match res {
        Ok(Ok((WriteResultKind::Updated, id))) => (
            StatusCode::OK,
            Json(json!({
                "_index": index,
                "_id": id,
                "result": "updated",
            })),
        )
            .into_response(),
        Ok(Ok((_, id))) => (
            StatusCode::CREATED,
            Json(json!({
                "_index": index,
                "_id": id,
                "result": "created",
            })),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string(), "status": 400 })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string(), "status": 500 })),
        )
            .into_response(),
    }
}

async fn bulk_root(State(st): State<AppState>, body: Bytes) -> impl IntoResponse {
    bulk_inner(st, None, body).await
}

async fn bulk_with_index(
    State(st): State<AppState>,
    AxumPath(index): AxumPath<String>,
    body: Bytes,
) -> impl IntoResponse {
    bulk_inner(st, Some(index), body).await
}

async fn bulk_inner(st: AppState, default_index: Option<String>, raw: Bytes) -> impl IntoResponse {
    let started = std::time::Instant::now();
    st.metrics.bulk_requests_total.fetch_add(1, Ordering::Relaxed);
    let text = match std::str::from_utf8(&raw) {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("bulk payload bukan UTF-8 valid: {}", e) })),
            )
                .into_response()
        }
    };

    let mut ops = Vec::new();
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let fallback_idx = default_index.unwrap_or_else(default_index_name);

    while let Some(action_line) = lines.next() {
        let Ok(action_val) = serde_json::from_str::<Value>(action_line) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "NDJSON action line tidak valid" })),
            )
                .into_response();
        };

        if action_val.get("delete").is_some() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "aksi bulk 'delete' belum didukung" })),
            )
                .into_response();
        }
        if action_val.get("update").is_some() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "aksi bulk 'update' belum didukung" })),
            )
                .into_response();
        }

        let action_kind = if action_val.get("create").is_some() {
            Some((BulkActionKind::Create, action_val.get("create")))
        } else if action_val.get("index").is_some() {
            Some((BulkActionKind::Index, action_val.get("index")))
        } else {
            None
        };

        if let Some((kind, Some(meta_obj))) = action_kind {
            let Some(doc_line) = lines.next() else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "baris dokumen NDJSON tidak lengkap di akhir payload" })),
                )
                    .into_response();
            };
            let Ok(doc_val) = serde_json::from_str::<Value>(doc_line) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "baris dokumen JSON di bulk tidak valid" })),
                )
                    .into_response();
            };
            let idx_name = meta_obj
                .get("_index")
                .and_then(|v| v.as_str())
                .unwrap_or(&fallback_idx)
                .to_string();
            let doc_id = meta_obj
                .get("_id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| st.next_doc_id());
            ops.push(BulkOp {
                action: kind,
                doc: IngestDoc {
                    id: doc_id,
                    index_name: idx_name,
                    body: doc_val,
                },
            });
        } else {
            // Mendukung juga NDJSON dokumen langsung tanpa baris action
            ops.push(BulkOp {
                action: BulkActionKind::Index,
                doc: IngestDoc {
                    id: st.next_doc_id(),
                    index_name: fallback_idx.clone(),
                    body: action_val,
                },
            });
        }
    }

    let store = st.store.clone();
    let metrics = st.metrics.clone();
    let res = tokio::task::spawn_blocking(move || store.bulk_index(ops)).await;
    match res {
        Ok(Ok(outcomes)) => {
            let mut has_errors = false;
            let mut indexed_ok: u64 = 0;
            let mut item_errs: u64 = 0;
            let items: Vec<Value> = outcomes
                .into_iter()
                .map(|(act, result)| {
                    let act_key = match act {
                        BulkActionKind::Create => "create",
                        BulkActionKind::Index => "index",
                    };
                    match result {
                        Ok((kind, idx, id)) => {
                            indexed_ok += 1;
                            let st_code = match kind {
                                WriteResultKind::Updated => 200,
                                _ => 201,
                            };
                            let result_label = match kind {
                                WriteResultKind::Updated => "updated",
                                _ => "created",
                            };
                            json!({
                                act_key: { "_index": idx, "_id": id, "status": st_code, "result": result_label }
                            })
                        }
                        Err((st_code, err)) => {
                            has_errors = true;
                            item_errs += 1;
                            json!({
                                act_key: { "status": st_code, "error": err }
                            })
                        }
                    }
                })
                .collect();
            metrics
                .bulk_docs_indexed_total
                .fetch_add(indexed_ok, Ordering::Relaxed);
            if item_errs > 0 {
                metrics
                    .bulk_errors_total
                    .fetch_add(item_errs, Ordering::Relaxed);
            }
            (
                StatusCode::OK,
                Json(json!({
                    "took": started.elapsed().as_millis() as u64,
                    "errors": has_errors,
                    "items": items,
                })),
            )
                .into_response()
        }
        Ok(Err(e)) => {
            metrics.bulk_errors_total.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response()
        }
        Err(e) => {
            metrics.bulk_errors_total.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response()
        }
    }
}

async fn get_mitre_hits(State(st): State<AppState>, Query(q): Query<MitreQuery>) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(50);
    let res = tokio::task::spawn_blocking(move || {
        st.store
            .mitre_hits(q.since.as_deref(), q.until.as_deref(), q.agent_id.as_deref(), limit)
    })
    .await;

    match res {
        Ok(Ok(val)) => (StatusCode::OK, Json(val)).into_response(),
        Ok(Err(e)) => {
            if e.downcast_ref::<QueryTimeoutError>().is_some() {
                return (
                    StatusCode::GATEWAY_TIMEOUT,
                    Json(json!({ "timed_out": true, "error": e.to_string() })),
                )
                    .into_response();
            }
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn post_prune(State(st): State<AppState>) -> impl IntoResponse {
    st.metrics
        .prune_requests_total
        .fetch_add(1, Ordering::Relaxed);
    let metrics = st.metrics.clone();
    let days = st.retention_days;
    let res = tokio::task::spawn_blocking(move || st.store.prune_older_than_days(days)).await;
    match res {
        Ok(Ok(deleted)) => {
            metrics
                .prune_deleted_docs_total
                .fetch_add(deleted as u64, Ordering::Relaxed);
            (
                StatusCode::OK,
                Json(json!({ "deleted": deleted, "retention_days": days })),
            )
                .into_response()
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    validate_retention_days(args.retention_days)?;
    let password = args.password.clone();
    if password.is_empty() && !is_loopback_bind(&args.bind) && !args.allow_insecure_no_auth {
        anyhow::bail!(
            "SOAR_INDEXER_PASS wajib diisi jika bind non-loopback ({}) kecuali dengan --allow-insecure-no-auth",
            args.bind
        );
    }
    if password.is_empty() {
        warn!(
            bind = %args.bind,
            "SOAR_INDEXER_PASS kosong: Basic Auth nonaktif pada loopback/dev mode"
        );
    }

    let store = AlertStore::open(&args.db)?
        .with_query_timeout(Duration::from_millis(args.query_timeout_ms));
    if args.retention_days > 0 {
        let prune_store = store.clone();
        let days = args.retention_days;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
                let s = prune_store.clone();
                match tokio::task::spawn_blocking(move || s.prune_older_than_days(days)).await {
                    Ok(Ok(n)) if n > 0 => info!(deleted = n, retention_days = days, "prune retensi OK"),
                    Ok(Err(e)) => error!(error = %e, "prune retensi gagal"),
                    _ => {}
                }
            }
        });
    }

    let auth_cfg = AuthConfig {
        username: args.username.clone(),
        password,
    };
    let app = build_router(store, auth_cfg, args.retention_days);
    let listener = TcpListener::bind(&args.bind).await?;
    info!(bind = %args.bind, db = %args.db, "soar-indexer-rs siap melayani :9200");
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration as ChronoDuration, TimeZone, Utc};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_test_server(auth_cfg: AuthConfig) -> (String, AlertStore) {
        let store = AlertStore::open_in_memory().unwrap();
        let app = build_router(store.clone(), auth_cfg, 90);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("127.0.0.1:{}", addr.port()), store)
    }

    async fn raw_http_request(
        addr: &str,
        method: &str,
        path: &str,
        auth_b64: Option<&str>,
        content_type: &str,
        body: &str,
    ) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            method,
            path,
            addr,
            content_type,
            body.len()
        );
        if let Some(tok) = auth_b64 {
            req.push_str(&format!("Authorization: Basic {}\r\n", tok));
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (status, resp_body.to_string())
    }

    #[test]
    fn store_handles_search_severity_date_histogram_wita_top_paths_and_mitre() {
        let store = AlertStore::open_in_memory().unwrap();
        // 2026-12-02T17:00:00Z = 2026-12-03T01:00:00+08:00 (sudah masuk tgl 3 WITA!)
        let ts_wita_rollover = "2026-12-02T17:00:00Z";
        store
            .index_doc(IngestDoc {
                id: "doc-1".into(),
                index_name: "wazuh-alerts-4.x-2026.12.02".into(),
                body: json!({
                    "@timestamp": ts_wita_rollover,
                    "rule": {
                        "id": "100005",
                        "level": 12,
                        "description": "Double extension eicar-bali-handmade.pdf.exe",
                        "mitre": { "id": ["T1036.007"] },
                        "groups": ["syscheck", "attack_T1036.007"]
                    },
                    "agent": { "id": "003", "name": "ravi-debian" },
                    "syscheck": {
                        "path": "/home/ravi/Downloads/bali-handmade.pdf.exe",
                        "sha256_after": "aaaa1111"
                    },
                    "data": { "path": "/home/ravi/Downloads/bali-handmade.pdf.exe" }
                }),
            })
            .unwrap();

        store
            .index_doc(IngestDoc {
                id: "doc-2".into(),
                index_name: "wazuh-alerts-4.x-2026.12.03".into(),
                body: json!({
                    "@timestamp": "2026-12-03T02:00:00Z",
                    "rule": {
                        "id": "110039",
                        "level": 12,
                        "description": "Ransomware T1490 vssadmin delete shadows",
                        "groups": ["process_chain", "attack_T1490"]
                    },
                    "agent": { "id": "004", "name": "pc-kasir" },
                    "data": {
                        "win": {
                            "eventdata": {
                                "image": "C:\\Windows\\System32\\vssadmin.exe",
                                "commandLine": "vssadmin delete shadows /all /quiet"
                            }
                        }
                    }
                }),
            })
            .unwrap();

        store
            .index_doc(IngestDoc {
                id: "doc-3".into(),
                index_name: "wazuh-alerts-4.x-2026.12.03".into(),
                body: json!({
                    "@timestamp": "2026-12-03T03:00:00Z",
                    "rule": { "id": "550", "level": 7, "description": "File modified" },
                    "agent": { "id": "003", "name": "ravi-debian" },
                    "syscheck": { "path": "/etc/hosts" }
                }),
            })
            .unwrap();

        // Query search filter persis seperti fleet_monitor._indexer_search_body
        let q_body = json!({
            "size": 1000,
            "track_total_hits": true,
            "sort": [{ "@timestamp": { "order": "desc" } }],
            "query": {
                "bool": {
                    "filter": [
                        { "range": { "@timestamp": { "gte": "2026-12-01T00:00:00Z", "lte": "2026-12-04T00:00:00Z" } } },
                        { "term": { "agent.id": "003" } },
                        {
                            "bool": {
                                "should": [
                                    { "wildcard": { "syscheck.path": { "value": "*bali-handmade*", "case_insensitive": true } } },
                                    { "wildcard": { "rule.description": { "value": "*bali-handmade*", "case_insensitive": true } } }
                                ],
                                "minimum_should_match": 1
                            }
                        }
                    ],
                    "must": [
                        { "bool": { "should": [{ "range": { "rule.level": { "gte": 12 } } }], "minimum_should_match": 1 } }
                    ]
                }
            },
            "_source": ["@timestamp", "rule", "agent", "syscheck", "data"]
        });

        let res = store.search(Some("wazuh-alerts-*"), &q_body).unwrap();
        assert_eq!(res.total_hits, 1);
        assert_eq!(res.hits[0]["_id"], "doc-1");

        // match_none (severity=UNVERIFIED di Wazuh) harus 0 hits
        let none_res = store
            .search(Some("wazuh-alerts-*"), &json!({ "query": { "match_none": {} } }))
            .unwrap();
        assert_eq!(none_res.total_hits, 0);

        // Stats body persis fleet_monitor._indexer_stats_body + MITRE terms agg
        let stats_body = json!({
            "size": 0,
            "query": {
                "bool": {
                    "filter": [{ "range": { "@timestamp": { "gte": "2026-12-01T00:00:00Z", "lte": "2026-12-04T00:00:00Z" } } }]
                }
            },
            "aggs": {
                "severity": {
                    "filters": {
                        "filters": {
                            "CRITICAL": { "range": { "rule.level": { "gte": 12 } } },
                            "HIGH": { "range": { "rule.level": { "gte": 7, "lt": 12 } } },
                            "MEDIUM": { "range": { "rule.level": { "gte": 5, "lt": 7 } } },
                            "INFO": { "range": { "rule.level": { "lt": 5 } } }
                        }
                    }
                },
                "daily": {
                    "date_histogram": {
                        "field": "@timestamp",
                        "calendar_interval": "day",
                        "time_zone": "+08:00",
                        "format": "yyyy-MM-dd",
                        "min_doc_count": 1
                    }
                },
                "top_agents": { "terms": { "field": "agent.name", "size": 5 } },
                "top_paths": { "terms": { "field": "syscheck.path", "size": 5 } },
                "mitre_hits": { "terms": { "field": "rule.mitre.id", "size": 10 } }
            }
        });

        let stats = store.search(Some("wazuh-alerts-*"), &stats_body).unwrap();
        assert_eq!(stats.total_hits, 3);
        let sev_buckets = &stats.aggregations["severity"]["buckets"];
        assert_eq!(sev_buckets["CRITICAL"]["doc_count"], 2);
        assert_eq!(sev_buckets["HIGH"]["doc_count"], 1);
        assert_eq!(sev_buckets["MEDIUM"]["doc_count"], 0);

        // Semua 3 event berada pada 2026-12-03 di WITA (+08:00)!
        let daily = stats.aggregations["daily"]["buckets"].as_array().unwrap();
        assert_eq!(daily.len(), 1);
        assert_eq!(daily[0]["key_as_string"], "2026-12-03");
        assert_eq!(daily[0]["doc_count"], 3);

        let top_agents = stats.aggregations["top_agents"]["buckets"].as_array().unwrap();
        assert_eq!(top_agents[0]["key"], "ravi-debian");
        assert_eq!(top_agents[0]["doc_count"], 2);

        let top_paths = stats.aggregations["top_paths"]["buckets"].as_array().unwrap();
        assert_eq!(top_paths.len(), 2);

        let mitre_terms = stats.aggregations["mitre_hits"]["buckets"].as_array().unwrap();
        assert_eq!(mitre_terms.len(), 2);

        let mitre_summary = store.mitre_hits(None, None, None, 20).unwrap();
        assert_eq!(mitre_summary["total_events"], 2);

        // Multi-index comma pattern & `_source: false` & `**` wildcard guard
        let multi = store
            .search(
                Some("wazuh-alerts-4.x-2026.12.02,wazuh-alerts-4.x-2026.12.03"),
                &json!({
                    "_source": false,
                    "size": 10,
                    "query": { "wildcard": { "agent.name": { "value": "**" } } }
                }),
            )
            .unwrap();
        assert_eq!(multi.total_hits, 3);
        assert_eq!(multi.hits[0]["_source"], json!({}));

        // Nested `_source` projection hanya mengambil `agent.id` (tanpa `agent.name`)
        let nested_proj = store
            .search(
                Some("wazuh-alerts-4.x-2026.12.02"),
                &json!({ "_source": ["agent.id"], "size": 10 }),
            )
            .unwrap();
        assert_eq!(nested_proj.hits[0]["_source"], json!({ "agent": { "id": "003" } }));

        // Operator tak dikenal harus error (bukan silent match_all)
        assert!(store
            .search(None, &json!({ "query": { "prefix": { "agent.name": "ravi" } } }))
            .is_err());

        // term exact pada field tak dikenal juga harus error
        assert!(store
            .search(None, &json!({ "query": { "term": { "unknown.field": "x" } } }))
            .is_err());

        // term rule.level + case-sensitive wildcard + min_doc_count: 0 gap fill
        let lvl7 = store
            .search(None, &json!({ "query": { "term": { "rule.level": 7 } } }))
            .unwrap();
        assert_eq!(lvl7.total_hits, 1);

        let cs_miss = store
            .search(
                None,
                &json!({ "query": { "wildcard": { "agent.name": { "value": "RAVI-*" } } } }),
            )
            .unwrap();
        assert_eq!(cs_miss.total_hits, 0);

        // Index isolation: doc_id yang sama di 2 index berbeda tidak saling menimpa
        store
            .index_doc(IngestDoc {
                id: "shared-id".into(),
                index_name: "alerts-a".into(),
                body: json!({ "@timestamp": "2026-12-01T01:00:00Z", "agent": { "id": "1" }, "rule": { "level": 5 } }),
            })
            .unwrap();
        store
            .index_doc(IngestDoc {
                id: "shared-id".into(),
                index_name: "alerts-b".into(),
                body: json!({ "@timestamp": "2026-12-03T01:00:00Z", "agent": { "id": "2" }, "rule": { "level": 5 } }),
            })
            .unwrap();
        assert_eq!(
            store.search(Some("alerts-a"), &json!({})).unwrap().total_hits,
            1
        );
        assert_eq!(
            store.search(Some("alerts-b"), &json!({})).unwrap().total_hits,
            1
        );
        // Empty entry pada daftar index ditolak (bukan wildcard all)
        assert!(store.search(Some("alerts-a,"), &json!({})).is_err());

        // min_doc_count: 0 mengisi hari kosong (2026-12-02) di antara tgl 1 dan tgl 3
        let gap_hist = store
            .search(
                Some("alerts-a,alerts-b"),
                &json!({
                    "size": 0,
                    "aggs": {
                        "daily": { "date_histogram": { "field": "@timestamp", "time_zone": "+00:00", "min_doc_count": 0 } }
                    }
                }),
            )
            .unwrap();
        let gap_buckets = gap_hist.aggregations["daily"]["buckets"].as_array().unwrap();
        assert_eq!(gap_buckets.len(), 3);
        assert_eq!(gap_buckets[1]["key_as_string"], "2026-12-02");
        assert_eq!(gap_buckets[1]["doc_count"], 0);
    }

    #[test]
    fn opensearch_date_math_and_retention_prune_work() {
        let now = Utc.with_ymd_and_hms(2026, 12, 3, 12, 0, 0).unwrap();
        assert_eq!(
            store::parse_opensearch_time("now", now, false),
            Some(now.timestamp_millis())
        );
        assert_eq!(
            store::parse_opensearch_time("now-90d", now, false),
            Some((now - ChronoDuration::days(90)).timestamp_millis())
        );
        assert_eq!(
            store::parse_opensearch_time("now-24h/h", now, false),
            Some(Utc.with_ymd_and_hms(2026, 12, 2, 12, 0, 0).unwrap().timestamp_millis())
        );
        assert_eq!(
            store::parse_opensearch_time("now-1d/d", now, true),
            Some(Utc.with_ymd_and_hms(2026, 12, 2, 23, 59, 59).unwrap().timestamp_millis() + 999)
        );
        // Overflow & UTF-8 boundary invalid harus None (bukan panic)
        assert_eq!(store::parse_opensearch_time("now-9999999999999999d", now, false), None);
        assert_eq!(store::parse_opensearch_time("ééé+0800", now, false), None);
        assert_eq!(store::parse_tz_offset("+éééé"), None);
        assert!(store::validate_retention_days(u64::MAX).is_err());

        let st = AlertStore::open_in_memory().unwrap();
        st.index_doc(IngestDoc {
            id: "old".into(),
            index_name: "wazuh-alerts-old".into(),
            body: json!({
                "@timestamp": (Utc::now() - ChronoDuration::days(120)).to_rfc3339(),
                "rule": { "id": "550", "level": 5, "description": "old event" },
                "agent": { "id": "001", "name": "old-host" }
            }),
        })
        .unwrap();
        st.index_doc(IngestDoc {
            id: "fresh".into(),
            index_name: "wazuh-alerts-new".into(),
            body: json!({
                "@timestamp": Utc::now().to_rfc3339(),
                "rule": { "id": "554", "level": 7, "description": "fresh event" },
                "agent": { "id": "001", "name": "new-host" }
            }),
        })
        .unwrap();

        let deleted = st.prune_older_than_days(90).unwrap();
        assert_eq!(deleted, 1);
        assert_eq!(st.count_docs().unwrap(), 1);
    }

    #[tokio::test]
    async fn http_auth_bulk_search_and_mitre_end_to_end() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let auth = AuthConfig {
            username: "admin".into(),
            password: "secret-indexer-pass".into(),
        };
        let (addr, _store) = spawn_test_server(auth).await;
        let tok = STANDARD.encode("admin:secret-indexer-pass");

        // /healthz harus terbuka tanpa Basic Auth (docker healthcheck)
        let (st_hz, _) = raw_http_request(&addr, "GET", "/healthz", None, "application/json", "").await;
        assert_eq!(st_hz, 200);

        // /_search tanpa Basic Auth harus 401
        let (st_unauth, _) = raw_http_request(
            &addr,
            "POST",
            "/wazuh-alerts-*/_search",
            None,
            "application/json",
            "{}",
        )
        .await;
        assert_eq!(st_unauth, 401);

        // Skema BASIC huruf besar/campuran diterima
        let (st_banner, _) = raw_http_request(&addr, "GET", "/", Some(&tok), "application/json", "").await;
        assert_eq!(st_banner, 200);
        let mut stream_upper = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let req_upper = format!("GET / HTTP/1.1\r\nHost: {}\r\nAuthorization: BASIC {}\r\nConnection: close\r\n\r\n", addr, tok);
        stream_upper.write_all(req_upper.as_bytes()).await.unwrap();
        let mut ubuf = Vec::new();
        stream_upper.read_to_end(&mut ubuf).await.unwrap();
        assert!(String::from_utf8_lossy(&ubuf).starts_with("HTTP/1.1 200"));

        // Bulk NDJSON ingest dengan auth
        let ndjson = concat!(
            r#"{"index":{"_index":"wazuh-alerts-4.x-2026.12.03","_id":"b1"}}"#,
            "\n",
            r#"{"@timestamp":"2026-12-03T04:00:00Z","rule":{"id":"110033","level":10,"description":"certutil decode payload","groups":["lolbin","attack_T1105","attack_T1140"]},"agent":{"id":"007","name":"pc-finance"},"syscheck":{"path":"C:\\Temp\\a.exe"}}"#,
            "\n"
        );
        let (st_bulk, body_bulk) = raw_http_request(
            &addr,
            "POST",
            "/_bulk",
            Some(&tok),
            "application/x-ndjson",
            ndjson,
        )
        .await;
        assert_eq!(st_bulk, 200, "bulk body: {body_bulk}");
        let bulk_json: Value = serde_json::from_str(&body_bulk).unwrap();
        assert_eq!(bulk_json["errors"], false);

        // Search via FTS / query_string
        let (st_search, body_search) = raw_http_request(
            &addr,
            "POST",
            "/wazuh-alerts-*/_search",
            Some(&tok),
            "application/json",
            r#"{"size":10,"query":{"query_string":{"query":"certutil decode"}}}"#,
        )
        .await;
        assert_eq!(st_search, 200);
        let s_json: Value = serde_json::from_str(&body_search).unwrap();
        assert_eq!(s_json["hits"]["total"]["value"], 1);
        assert_eq!(s_json["hits"]["hits"][0]["_id"], "b1");

        // Endpoint native /api/mitre/hits
        let (st_mitre, body_mitre) = raw_http_request(
            &addr,
            "GET",
            "/api/mitre/hits",
            Some(&tok),
            "application/json",
            "",
        )
        .await;
        assert_eq!(st_mitre, 200);
        let m_json: Value = serde_json::from_str(&body_mitre).unwrap();
        assert_eq!(m_json["total_events"], 1);
        assert_eq!(m_json["techniques"].as_array().unwrap().len(), 2);

        // Bulk delete & update ditolak 400 (tidak jatuh ke raw doc); create duplikat 409; GET _search?q= bekerja
        let (st_del, _) = raw_http_request(
            &addr,
            "POST",
            "/_bulk",
            Some(&tok),
            "application/x-ndjson",
            "{\"delete\":{\"_index\":\"wazuh-alerts-4.x-2026.12.03\",\"_id\":\"b1\"}}\n",
        )
        .await;
        assert_eq!(st_del, 400);

        let (st_create_dup, body_dup) = raw_http_request(
            &addr,
            "POST",
            "/_bulk",
            Some(&tok),
            "application/x-ndjson",
            "{\"create\":{\"_index\":\"wazuh-alerts-4.x-2026.12.03\",\"_id\":\"b1\"}}\n{\"@timestamp\":\"2026-12-03T04:00:00Z\"}\n",
        )
        .await;
        assert_eq!(st_create_dup, 200);
        let dup_json: Value = serde_json::from_str(&body_dup).unwrap();
        assert_eq!(dup_json["errors"], true);
        assert_eq!(dup_json["items"][0]["create"]["status"], 409);

        let (st_get_q, body_get_q) = raw_http_request(
            &addr,
            "GET",
            "/wazuh-alerts-*/_search?q=nonexistent_token_xyz&size=5",
            Some(&tok),
            "application/json",
            "",
        )
        .await;
        assert_eq!(st_get_q, 200);
        assert_eq!(serde_json::from_str::<Value>(&body_get_q).unwrap()["hits"]["total"]["value"], 0);

        let (st_metrics, body_metrics) = raw_http_request(
            &addr,
            "GET",
            "/metrics",
            Some(&tok),
            "text/plain",
            "",
        )
        .await;
        assert_eq!(st_metrics, 200);
        assert!(body_metrics.contains("soar_indexer_docs_total 1"));
        assert!(body_metrics.contains("soar_indexer_search_requests_total 2"));
        assert!(body_metrics.contains("soar_indexer_bulk_docs_indexed_total 1"));
        assert!(body_metrics.contains("soar_indexer_bulk_errors_total 1"));
    }
}
