//! Unified Axum HTTP routes for str8-control-plane (alert-log parity + fleet hot-path + strangler-fig fallback).

use crate::auth::AuthConfig;
use crate::metrics::{render_prometheus, RuntimeCounters, PROMETHEUS_CONTENT_TYPE};
use crate::models::{
    clean_str, AckCommandReq, AgentHeartbeatReq, EscalateDecisionReq, IngestEventReq,
    QueueCommandReq, RegisterDecisionReq, ResolveDecisionReq, MAX_HASH_LEN,
};
use crate::store::{Store, StoreError};
use axum::{
    body::{to_bytes, Body},
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{atomic::Ordering, Arc};

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub auth: AuthConfig,
    pub counters: Arc<RuntimeCounters>,
    pub legacy_upstream: Option<String>,
    pub http_client: reqwest::Client,
}

impl AppState {
    fn unauthorized(&self) -> Response {
        self.counters
            .auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            Json(json!({"error": "unauthorized"})),
        )
            .into_response()
    }

    fn require_admin(&self, headers: &HeaderMap) -> Result<(), Response> {
        self.counters.requests_total.fetch_add(1, Ordering::Relaxed);
        if self.auth.verify_admin(headers) {
            Ok(())
        } else {
            Err(self.unauthorized())
        }
    }

    fn require_agent_or_admin(&self, headers: &HeaderMap, agent_id: &str) -> Result<(), Response> {
        self.counters.requests_total.fetch_add(1, Ordering::Relaxed);
        if self.auth.verify_agent_or_admin(headers, agent_id) {
            Ok(())
        } else {
            Err(self.unauthorized())
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        // Health & Prometheus observability
        .route("/", get(healthz))
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics_handler))
        // 100% alert-log.py API parity
        .route("/log", get(get_alert_logs).post(post_alert_logs))
        .route("/stats", get(get_alert_stats))
        .route(
            "/decision/pending",
            get(get_pending_decisions).post(post_pending_decision),
        )
        .route("/decision/resolve", post(post_resolve_decision))
        .route("/decision/escalate", post(post_escalate_decision))
        .route("/decision/audit", get(get_decision_audit))
        .route("/decision/stats", get(get_decision_stats))
        // Core fleet control-plane hot-path routes
        .route("/api/fleet", get(get_fleet))
        .route("/api/heartbeat", post(post_heartbeat))
        .route("/api/agents/heartbeat", post(post_heartbeat))
        .route(
            "/api/commands",
            get(get_agent_commands).post(post_queue_command),
        )
        .route("/api/commands/ack", post(post_agent_ack))
        .route("/api/agents/commands", get(get_agent_commands))
        .route("/api/agents/ack", post(post_agent_ack))
        .route("/api/events", get(get_events).post(post_event))
        .route("/api/ingest/{source}", post(post_external_ingest))
        .route("/api/audit", get(get_audit))
        .route("/api/audit/verify", post(post_verify_audit))
        // Strangler-fig fallback proxy to legacy fleet-monitor.py (when configured)
        .fallback(legacy_proxy_fallback)
        .with_state(state)
}

async fn healthz(State(st): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "service": "str8-control-plane",
        "backend": st.store.backend_name(),
    }))
}

async fn metrics_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    match st.store.metrics_snapshot().await {
        Ok(snap) => {
            let body = render_prometheus(&st.counters, &snap);
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                body,
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": err.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct LimitQuery {
    limit: Option<usize>,
}

async fn get_alert_logs(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LimitQuery>,
) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    match st.store.list_alerts(q.limit.unwrap_or(50)).await {
        Ok(items) => Json(json!({"count": items.len(), "items": items})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn post_alert_logs(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    let records = match body {
        Value::Array(arr) => arr,
        other => vec![other],
    };
    match st.store.append_alerts(&records).await {
        Ok(stored) => Json(json!({"ok": true, "stored": stored})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn get_alert_stats(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    match st.store.alert_stats().await {
        Ok(stats) => Json(stats).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct PendingQuery {
    overdue: Option<String>,
    overdue_only: Option<String>,
    all: Option<String>,
    limit: Option<usize>,
}

fn truthy(v: Option<&str>) -> bool {
    matches!(
        v.unwrap_or("").trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    )
}

async fn get_pending_decisions(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PendingQuery>,
) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    let overdue = truthy(q.overdue.as_deref()) || truthy(q.overdue_only.as_deref());
    let include_all = truthy(q.all.as_deref());
    match st
        .store
        .list_pending_decisions(overdue, include_all, q.limit.unwrap_or(100))
        .await
    {
        Ok(items) => {
            let now = chrono::Utc::now().timestamp() as f64;
            Json(json!({
                "count": items.len(),
                "overdue": overdue,
                "server_ts": now,
                "items": items,
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn post_pending_decision(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterDecisionReq>,
) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    match st.store.register_decision(&req).await {
        Ok(rec) => Json(json!({
            "ok": true,
            "hash": rec.hash,
            "did": rec.did,
            "status": rec.status,
            "deadline_ts": rec.deadline_ts,
            "deadline_secs": rec.deadline_secs,
        }))
        .into_response(),
        Err(StoreError::BadRequest(msg)) => {
            (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": msg}))).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": err.to_string()})),
        )
            .into_response(),
    }
}

async fn post_resolve_decision(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ResolveDecisionReq>,
) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    match st.store.resolve_decision(&req).await {
        Ok(out) => {
            if !out.duplicate {
                let _ = st
                    .store
                    .append_audit(
                        out.by.as_deref().unwrap_or("analyst"),
                        "hitl.resolve",
                        &out.filepath,
                        &json!({
                            "did": out.did,
                            "agent_id": out.agent_id,
                            "action": out.action,
                        }),
                    )
                    .await;
            }
            Json(out).into_response()
        }
        Err(StoreError::NotFound(msg)) => {
            Json(json!({"ok": false, "found": false, "error": msg})).into_response()
        }
        Err(StoreError::BadRequest(msg)) => {
            (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": msg}))).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": err.to_string()})),
        )
            .into_response(),
    }
}

async fn post_escalate_decision(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EscalateDecisionReq>,
) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    let key = clean_str(req.did.as_deref().or(req.hash.as_deref()), MAX_HASH_LEN).to_lowercase();
    let aid = clean_str(req.agent_id.as_deref(), 64);
    match st.store.escalate_decision(&key, &aid).await {
        Ok(Some(rec)) => Json(json!({
            "ok": true,
            "hash": rec.hash,
            "did": rec.did,
            "escalated_at": rec.escalated_at,
        }))
        .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "error": "nothing pending"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct DecisionAuditQuery {
    hash: Option<String>,
    limit: Option<usize>,
}

async fn get_decision_audit(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DecisionAuditQuery>,
) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    match st
        .store
        .list_decision_audit(q.hash.as_deref(), q.limit.unwrap_or(100))
        .await
    {
        Ok(items) => Json(json!({"count": items.len(), "items": items})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn get_decision_stats(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    match st.store.decision_stats().await {
        Ok(stats) => Json(stats).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn get_fleet(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    match st.store.list_agents().await {
        Ok(agents) => {
            let online = agents.iter().filter(|a| a.status == "online").count();
            Json(json!({
                "total": agents.len(),
                "online": online,
                "offline": agents.len().saturating_sub(online),
                "backend": st.store.backend_name(),
                "agents": agents,
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn post_heartbeat(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AgentHeartbeatReq>,
) -> Response {
    if let Err(resp) = st.require_agent_or_admin(&headers, &req.agent_id) {
        return resp;
    }
    match st.store.upsert_heartbeat(&req).await {
        Ok(agent) => Json(json!({"ok": true, "agent": agent})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn post_queue_command(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<QueueCommandReq>,
) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    match st.store.queue_command(&req).await {
        Ok(cmd) => {
            let _ = st
                .store
                .append_audit(
                    &cmd.requested_by,
                    "command.queue",
                    &cmd.command_id,
                    &json!({"agent_id": cmd.agent_id, "action": cmd.action, "target": cmd.target}),
                )
                .await;
            (StatusCode::CREATED, Json(json!({"ok": true, "command": cmd}))).into_response()
        }
        Err(StoreError::BadRequest(msg)) => {
            (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": err.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct PollCommandsQuery {
    agent_id: String,
    limit: Option<usize>,
}

async fn get_agent_commands(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PollCommandsQuery>,
) -> Response {
    if let Err(resp) = st.require_agent_or_admin(&headers, &q.agent_id) {
        return resp;
    }
    match st.store.poll_commands(&q.agent_id, q.limit.unwrap_or(20)).await {
        Ok(commands) => Json(json!({"count": commands.len(), "commands": commands})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn post_agent_ack(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AckCommandReq>,
) -> Response {
    if let Err(resp) = st.require_agent_or_admin(&headers, &req.agent_id) {
        return resp;
    }
    match st.store.ack_command(&req).await {
        Ok(Some(cmd)) => {
            let _ = st
                .store
                .append_audit(
                    &cmd.agent_id,
                    "command.ack",
                    &cmd.command_id,
                    &json!({"status": cmd.status, "message": cmd.result_message}),
                )
                .await;
            Json(json!({"ok": true, "command": cmd})).into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "command not found"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct EventsQuery {
    severity: Option<String>,
    agent_id: Option<String>,
    limit: Option<usize>,
}

async fn get_events(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    match st
        .store
        .list_events(q.severity.as_deref(), q.agent_id.as_deref(), q.limit.unwrap_or(100))
        .await
    {
        Ok(events) => Json(json!({"count": events.len(), "events": events})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn post_event(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<IngestEventReq>,
) -> Response {
    if let Err(resp) = st.require_agent_or_admin(&headers, &req.agent_id) {
        return resp;
    }
    match st.store.ingest_event(&req).await {
        Ok(event) => (StatusCode::CREATED, Json(json!({"ok": true, "event": event}))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

fn normalize_external_ingest(source: &str, payload: &Value) -> Result<IngestEventReq, String> {
    let obj = payload
        .as_object()
        .ok_or_else(|| "ingest payload must be a JSON object".to_string())?;
    let src = source.trim().to_ascii_lowercase();
    match src.as_str() {
        "falco" => {
            let rule = clean_str(obj.get("rule").and_then(Value::as_str), 256);
            let output = clean_str(obj.get("output").and_then(Value::as_str), 1024);
            if rule.is_empty() && output.is_empty() {
                return Err("Falco payload requires 'rule' or 'output'".into());
            }
            let prio = clean_str(obj.get("priority").and_then(Value::as_str), 32).to_ascii_lowercase();
            let severity = match prio.as_str() {
                "emergency" | "alert" | "critical" => "CRITICAL",
                "error" | "warning" | "" => "HIGH",
                "notice" => "MEDIUM",
                _ => "INFO",
            };
            let host = clean_str(obj.get("hostname").and_then(Value::as_str), 64);
            let host_or_default = if host.is_empty() { "falco-host".to_string() } else { host };
            Ok(IngestEventReq {
                event_id: None,
                agent_id: format!("ext-falco-{}", host_or_default),
                agent_name: host_or_default,
                severity: severity.to_string(),
                rule_id: "falco-alert".to_string(),
                title: if rule.is_empty() { output } else { format!("Falco: {rule}") },
                payload: json!({"source": "falco", "raw": payload}),
            })
        }
        "suricata" => {
            let alert = obj
                .get("alert")
                .and_then(Value::as_object)
                .ok_or_else(|| "Suricata EVE payload requires an 'alert' object".to_string())?;
            let sig = clean_str(alert.get("signature").and_then(Value::as_str), 256);
            if sig.is_empty() {
                return Err("Suricata alert requires 'alert.signature'".into());
            }
            let sev_num = alert.get("severity").and_then(Value::as_i64).unwrap_or(2);
            let severity = match sev_num {
                1 => "CRITICAL",
                2 => "HIGH",
                _ => "MEDIUM",
            };
            let sig_id = alert
                .get("signature_id")
                .map(|v| v.to_string())
                .unwrap_or_else(|| "0".to_string());
            let sensor = clean_str(
                obj.get("host")
                    .or_else(|| obj.get("sensor"))
                    .and_then(Value::as_str),
                64,
            );
            let sensor_name = if sensor.is_empty() { "suricata-sensor".to_string() } else { sensor };
            Ok(IngestEventReq {
                event_id: None,
                agent_id: format!("ext-suricata-{}", sensor_name),
                agent_name: sensor_name,
                severity: severity.to_string(),
                rule_id: format!("suricata-{}", sig_id),
                title: format!("Suricata: {sig}"),
                payload: json!({"source": "suricata", "raw": payload}),
            })
        }
        "generic" => {
            let title = clean_str(
                obj.get("title")
                    .or_else(|| obj.get("description"))
                    .and_then(Value::as_str),
                256,
            );
            if title.is_empty() {
                return Err("Generic payload requires 'title' or 'description'".into());
            }
            let sev = clean_str(obj.get("severity").and_then(Value::as_str), 16).to_ascii_uppercase();
            let severity = match sev.as_str() {
                "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" => sev,
                _ => "HIGH".to_string(),
            };
            let host = clean_str(
                obj.get("host")
                    .or_else(|| obj.get("agent"))
                    .and_then(Value::as_str),
                64,
            );
            let host_name = if host.is_empty() { "external".to_string() } else { host };
            let rule_id = clean_str(obj.get("rule_id").and_then(Value::as_str), 64);
            Ok(IngestEventReq {
                event_id: None,
                agent_id: format!("ext-generic-{}", host_name),
                agent_name: host_name,
                severity,
                rule_id: if rule_id.is_empty() { "ext-generic".to_string() } else { rule_id },
                title,
                payload: json!({"source": "generic", "raw": payload}),
            })
        }
        other => Err(format!(
            "unsupported ingest source '{other}' (expected falco|suricata|generic)"
        )),
    }
}

async fn post_external_ingest(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(source): Path<String>,
    Json(payload): Json<Value>,
) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    let req = match normalize_external_ingest(&source, &payload) {
        Ok(r) => r,
        Err(msg) => return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response(),
    };
    match st.store.ingest_event(&req).await {
        Ok(event) => {
            let _ = st
                .store
                .append_audit(
                    &format!("ingest:{source}"),
                    &format!("ingest.{source}"),
                    &event.event_id,
                    &json!({"severity": event.severity, "rule_id": event.rule_id}),
                )
                .await;
            (
                StatusCode::CREATED,
                Json(json!({"ok": true, "source": source, "event": event})),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn get_audit(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LimitQuery>,
) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    match st.store.list_audit(q.limit.unwrap_or(100)).await {
        Ok(entries) => Json(json!({"count": entries.len(), "entries": entries})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn post_verify_audit(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = st.require_admin(&headers) {
        return resp;
    }
    match st.store.verify_audit().await {
        Ok(res) => Json(res).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn legacy_proxy_fallback(State(st): State<AppState>, req: Request) -> Response {
    let Some(base) = st.legacy_upstream.as_deref() else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response();
    };
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let url = format!("{}{}", base.trim_end_matches('/'), path_and_query);
    let method = req.method().clone();
    let headers = req.headers().clone();
    let body_bytes = match to_bytes(req.into_body(), 2 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({"error": "payload too large"})),
            )
                .into_response()
        }
    };

    let mut upstream_req = st.http_client.request(method, &url);
    for (k, v) in &headers {
        if k != header::HOST && k != header::CONTENT_LENGTH {
            upstream_req = upstream_req.header(k, v);
        }
    }
    if !body_bytes.is_empty() {
        upstream_req = upstream_req.body(body_bytes);
    }

    st.counters
        .legacy_proxied_total
        .fetch_add(1, Ordering::Relaxed);

    match upstream_req.send().await {
        Ok(resp) => {
            let status = resp.status();
            let content_type = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .cloned()
                .unwrap_or_else(|| header::HeaderValue::from_static("application/json"));
            let bytes = resp.bytes().await.unwrap_or_default();
            let mut out = Response::new(Body::from(bytes));
            *out.status_mut() = status;
            out.headers_mut().insert(header::CONTENT_TYPE, content_type);
            out
        }
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": format!("legacy upstream unreachable: {err}")})),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::DEFAULT_DECISION_TTL_SECS;
    use std::collections::HashMap;
    use tokio::net::TcpListener;

    async fn spawn_test_server() -> (String, String) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let store = Store::open(":memory:", DEFAULT_DECISION_TTL_SECS)
            .await
            .unwrap();
        let mut agent_tokens = HashMap::new();
        agent_tokens.insert("agent-01".to_string(), "agent-secret-01".to_string());
        let state = AppState {
            store,
            auth: AuthConfig {
                admin_tokens: vec!["admin-token-123".to_string()],
                agent_tokens,
                dev_insecure: false,
            },
            counters: Arc::new(RuntimeCounters::new()),
            legacy_upstream: None,
            http_client: reqwest::Client::new(),
        };
        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), "admin-token-123".to_string())
    }

    #[tokio::test]
    async fn end_to_end_http_hitl_fleet_and_metrics_flow() {
        let (base, token) = spawn_test_server().await;
        let client = reqwest::Client::new();

        // 1. Healthz is public
        let health = client.get(format!("{base}/healthz")).send().await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        // 2. Protected route rejects missing auth (fail-closed)
        let unauth = client.get(format!("{base}/api/fleet")).send().await.unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 3. Agent registers heartbeat with scoped per-agent token
        let hb = client
            .post(format!("{base}/api/heartbeat"))
            .bearer_auth("agent-secret-01")
            .json(&json!({
                "agent_id": "agent-01",
                "hostname": "linux-ebpf-01",
                "os": "linux",
                "version": "0.4.0",
                "ebpf_active": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(hb.status(), StatusCode::OK);

        // 4. Register HITL decision + resolve it via alert-log parity routes
        let reg = client
            .post(format!("{base}/decision/pending"))
            .bearer_auth(&token)
            .json(&json!({
                "hash": "b".repeat(64),
                "agent_id": "agent-01",
                "filepath": "/tmp/dropper.bin",
                "severity": "HIGH",
                "hitl": true,
                "deadline_secs": 900
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(reg.status(), StatusCode::OK);
        let reg_body: Value = reg.json().await.unwrap();
        let did = reg_body["did"].as_str().unwrap();

        let res = client
            .post(format!("{base}/decision/resolve"))
            .bearer_auth(&token)
            .json(&json!({
                "did": did,
                "action": "quarantine",
                "by": "ravi"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 5. Verify SHA-256 audit chain integrity
        let verify: Value = client
            .post(format!("{base}/api/audit/verify"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(verify["ok"], Value::Bool(true));
        assert_eq!(verify["total"], Value::from(1));

        // 6. Prometheus /metrics exposes fleet + eBPF + HITL + control-plane counters
        let metrics_text = client
            .get(format!("{base}/metrics"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(metrics_text.contains("str8_fleet_agents_online 1"));
        assert!(metrics_text.contains("str8_fleet_agents_ebpf_active 1"));
        assert!(metrics_text.contains("str8_hitl_decisions_by_action{action=\"quarantine\"} 1"));
        assert!(metrics_text.contains("str8_audit_chain_entries_total 1"));

        // 7. Queue block_ip Active Response + universal Falco & Suricata ingestion
        let blk = client
            .post(format!("{base}/api/commands"))
            .bearer_auth(&token)
            .json(&json!({
                "agent_id": "agent-01",
                "action": "block_ip",
                "target": "198.51.100.42",
                "reason": "C2 egress"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(blk.status(), StatusCode::CREATED);

        let falco = client
            .post(format!("{base}/api/ingest/falco"))
            .bearer_auth(&token)
            .json(&json!({
                "rule": "Terminal shell in container",
                "priority": "Warning",
                "hostname": "k8s-worker-01",
                "output": "Shell spawned in container"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(falco.status(), StatusCode::CREATED);

        let suri = client
            .post(format!("{base}/api/ingest/suricata"))
            .bearer_auth(&token)
            .json(&json!({
                "host": "edge-ids-01",
                "src_ip": "10.0.0.5",
                "dest_ip": "198.51.100.42",
                "alert": {
                    "signature": "ET MALWARE CobaltStrike Beacon",
                    "signature_id": 2030001,
                    "severity": 1
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(suri.status(), StatusCode::CREATED);
        let suri_body: Value = suri.json().await.unwrap();
        assert_eq!(suri_body["event"]["severity"], "CRITICAL");
        assert_eq!(suri_body["event"]["rule_id"], "suricata-2030001");
    }

    #[tokio::test]
    async fn agent_rs_wire_compat_heartbeat_poll_delivered_and_ack_succeeded() {
        let (base, admin_token) = spawn_test_server().await;
        let client = reqwest::Client::new();

        // 1. Agent heartbeat using agent-rs field names (`id`, `name`)
        let hb = client
            .post(format!("{base}/api/heartbeat"))
            .bearer_auth("agent-secret-01")
            .json(&json!({
                "id": "agent-01",
                "name": "workstation-linux",
                "os": "linux",
                "version": "0.4.0",
                "cpu_pct": 4.2,
                "ebpf_active": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(hb.status(), StatusCode::OK);
        let hb_body: Value = hb.json().await.unwrap();
        assert_eq!(hb_body["agent"]["agent_id"], "agent-01");
        assert_eq!(hb_body["agent"]["hostname"], "workstation-linux");

        // 2. Reject invalid command targets via shared validator
        let bad = client
            .post(format!("{base}/api/commands"))
            .bearer_auth(&admin_token)
            .json(&json!({
                "agent_id": "agent-01",
                "action": "quarantine",
                "target": "/etc/shadow"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        // 3. Queue valid command
        let queued = client
            .post(format!("{base}/api/commands"))
            .bearer_auth(&admin_token)
            .json(&json!({
                "agent_id": "agent-01",
                "action": "quarantine",
                "target": "/tmp/malware.bin",
                "reason": "static hit"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(queued.status(), StatusCode::CREATED);
        let queued_body: Value = queued.json().await.unwrap();
        let cmd_id = queued_body["command"]["id"].as_str().unwrap().to_string();
        assert_eq!(cmd_id, queued_body["command"]["command_id"].as_str().unwrap());

        // 4. Poll via `GET /api/commands?agent_id=...` transitions row to `delivered` and exposes `id`
        let poll1 = client
            .get(format!("{base}/api/commands?agent_id=agent-01"))
            .bearer_auth("agent-secret-01")
            .send()
            .await
            .unwrap();
        assert_eq!(poll1.status(), StatusCode::OK);
        let poll1_body: Value = poll1.json().await.unwrap();
        assert_eq!(poll1_body["count"], 1);
        assert_eq!(poll1_body["commands"][0]["id"], cmd_id);
        assert_eq!(poll1_body["commands"][0]["status"], "delivered");

        // Second poll must return 0 (already delivered, prevents duplicate execution)
        let poll2: Value = client
            .get(format!("{base}/api/commands?agent_id=agent-01"))
            .bearer_auth("agent-secret-01")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(poll2["count"], 0);

        // 5. ACK via `POST /api/commands/ack` using agent-rs payload (`id`, `status: "succeeded"`, `output`)
        let ack = client
            .post(format!("{base}/api/commands/ack"))
            .bearer_auth("agent-secret-01")
            .json(&json!({
                "id": cmd_id,
                "agent_id": "agent-01",
                "status": "succeeded",
                "ok": true,
                "output": "quarantined to vault"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ack.status(), StatusCode::OK);
        let ack_body: Value = ack.json().await.unwrap();
        assert_eq!(ack_body["command"]["status"], "completed");
        assert_eq!(ack_body["command"]["result_message"], "quarantined to vault");
    }
}
