//! Engine penyimpanan dan query OpenSearch-compatible berbasis SQLite WAL + FTS5.

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, FixedOffset, NaiveDate, TimeZone, Timelike, Utc};
use rusqlite::{params, types::Value as SqlValue, Connection, OpenFlags};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

pub const DEFAULT_QUERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const ROWID_FASTPATH_CAP: usize = 2_000;

/// Error khusus saat eksekusi query SQLite melewati batas waktu (`progress_handler`).
#[derive(Debug)]
pub struct QueryTimeoutError;

impl std::fmt::Display for QueryTimeoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "query indexer melebihi batas waktu eksekusi")
    }
}

impl std::error::Error for QueryTimeoutError {}

struct ProgressDeadlineGuard<'a> {
    conn: &'a Connection,
    active: bool,
}

impl<'a> ProgressDeadlineGuard<'a> {
    fn new(conn: &'a Connection, timeout: std::time::Duration) -> Self {
        if timeout.is_zero() {
            return Self { conn, active: false };
        }
        let deadline = std::time::Instant::now() + timeout;
        conn.progress_handler(
            10_000,
            Some(move || std::time::Instant::now() >= deadline),
        );
        Self { conn, active: true }
    }
}

impl Drop for ProgressDeadlineGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.conn.progress_handler(0, None::<fn() -> bool>);
        }
    }
}

fn reclassify_interrupt(err: anyhow::Error) -> anyhow::Error {
    if let Some(rusqlite::Error::SqliteFailure(ffi_err, _)) = err.downcast_ref::<rusqlite::Error>()
    {
        if ffi_err.code == rusqlite::ErrorCode::OperationInterrupted {
            return anyhow::Error::new(QueryTimeoutError);
        }
    }
    err
}

/// Wrapper thread-safe di atas koneksi SQLite WAL (1 writer + 1 reader untuk DB file).
#[derive(Clone)]
pub struct AlertStore {
    conn: Arc<Mutex<Connection>>,
    read_conn: Arc<Mutex<Connection>>,
    doc_count: Arc<AtomicU64>,
    query_timeout: std::time::Duration,
}

#[derive(Debug, Clone)]
pub struct SearchOutcome {
    pub took_ms: u64,
    pub total_hits: u64,
    pub hits: Vec<Value>,
    pub aggregations: Map<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkActionKind {
    Index,
    Create,
}

#[derive(Debug, Clone)]
pub struct BulkOp {
    pub action: BulkActionKind,
    pub doc: IngestDoc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteResultKind {
    Created,
    Updated,
    Conflict,
}

pub const MAX_RETENTION_DAYS: u64 = 36_500;

pub fn validate_retention_days(days: u64) -> Result<()> {
    if days > MAX_RETENTION_DAYS {
        anyhow::bail!(
            "retention_days {} melebihi batas maksimum {} hari",
            days,
            MAX_RETENTION_DAYS
        );
    }
    Ok(())
}
#[derive(Debug, Clone)]
pub struct IngestDoc {
    pub id: String,
    pub index_name: String,
    pub body: Value,
}

#[derive(Debug, Clone)]
struct NormalizedAlert {
    doc_id: String,
    index_name: String,
    ts_epoch_ms: i64,
    ts_iso: String,
    agent_id: String,
    agent_name: String,
    rule_id: String,
    rule_level: i64,
    rule_desc: String,
    syscheck_path: Option<String>,
    data_path: String,
    sha256: String,
    url: String,
    mitre_ids_json: String,
    searchable_text: String,
    source_json: String,
}

impl AlertStore {
    pub fn open<P: AsRef<Path>>(db_path: P) -> Result<Self> {
        let path_ref = db_path.as_ref();
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("gagal membuat direktori DB {}", parent.display()))?;
            }
        }
        let conn = Connection::open_with_flags(
            path_ref,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )
        .with_context(|| format!("gagal membuka SQLite {}", path_ref.display()))?;
        init_schema(&conn)?;
        let initial_count: i64 = conn.query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))?;
        let read_conn = Connection::open_with_flags(
            path_ref,
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .with_context(|| format!("gagal membuka koneksi baca SQLite {}", path_ref.display()))?;
        read_conn.execute_batch(
            "
            PRAGMA query_only = ON;
            PRAGMA temp_store = MEMORY;
            PRAGMA cache_size = -32000;
            PRAGMA busy_timeout = 10000;
            ",
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            read_conn: Arc::new(Mutex::new(read_conn)),
            doc_count: Arc::new(AtomicU64::new(initial_count.max(0) as u64)),
            query_timeout: DEFAULT_QUERY_TIMEOUT,
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        init_schema(&conn)?;
        let shared = Arc::new(Mutex::new(conn));
        Ok(Self {
            conn: Arc::clone(&shared),
            read_conn: shared,
            doc_count: Arc::new(AtomicU64::new(0)),
            query_timeout: DEFAULT_QUERY_TIMEOUT,
        })
    }

    pub fn with_query_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.query_timeout = timeout;
        self
    }

    pub fn index_doc(&self, doc: IngestDoc) -> Result<(WriteResultKind, String)> {
        let norm = normalize_doc(doc);
        let doc_id = norm.doc_id.clone();
        let conn = self.conn.lock().unwrap();
        let kind = upsert_normalized(&conn, &norm)?;
        if kind == WriteResultKind::Created {
            self.doc_count.fetch_add(1, Ordering::Relaxed);
        }
        Ok((kind, doc_id))
    }

    pub fn bulk_index(
        &self,
        ops: Vec<BulkOp>,
    ) -> Result<Vec<(BulkActionKind, std::result::Result<(WriteResultKind, String, String), (u16, String)>)>> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let mut results = Vec::with_capacity(ops.len());
        let mut created_count = 0u64;
        for op in ops {
            let index_name = op.doc.index_name.clone();
            let norm = normalize_doc(op.doc);
            let doc_id = norm.doc_id.clone();
            let outcome = match op.action {
                BulkActionKind::Index => upsert_normalized(&tx, &norm),
                BulkActionKind::Create => create_normalized(&tx, &norm),
            };
            match outcome {
                Ok(WriteResultKind::Conflict) => results.push((
                    op.action,
                    Err((409, format!("document [{}/{}] sudah ada", index_name, doc_id))),
                )),
                Ok(kind) => {
                    if kind == WriteResultKind::Created {
                        created_count += 1;
                    }
                    results.push((op.action, Ok((kind, index_name, doc_id))));
                }
                Err(e) if tx.is_autocommit() => return Err(e),
                Err(e) => results.push((op.action, Err((400, e.to_string())))),
            }
        }
        tx.commit()?;
        if created_count > 0 {
            self.doc_count.fetch_add(created_count, Ordering::Relaxed);
        }
        Ok(results)
    }

    pub fn prune_older_than_days(&self, retention_days: u64) -> Result<usize> {
        if retention_days == 0 {
            return Ok(0);
        }
        validate_retention_days(retention_days)?;
        let days_i64 = i64::try_from(retention_days)?;
        let delta = Duration::try_days(days_i64)
            .ok_or_else(|| anyhow::anyhow!("retention_days di luar rentang kalender"))?;
        let cutoff = Utc::now()
            .checked_sub_signed(delta)
            .ok_or_else(|| anyhow::anyhow!("cutoff retention overflow"))?;
        let cutoff_ms = cutoff.timestamp_millis();
        let conn = self.conn.lock().unwrap();
        let deleted = conn.execute("DELETE FROM alerts WHERE ts_epoch_ms < ?1", [cutoff_ms])?;
        if deleted > 0 {
            let sub = deleted as u64;
            let mut cur = self.doc_count.load(Ordering::Relaxed);
            while let Err(next) = self.doc_count.compare_exchange_weak(
                cur,
                cur.saturating_sub(sub),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                cur = next;
            }
        }
        Ok(deleted)
    }

    pub fn count_docs(&self) -> Result<u64> {
        Ok(self.doc_count.load(Ordering::Relaxed))
    }

    pub fn exact_count_docs(&self) -> Result<u64> {
        let conn = self.read_conn.lock().unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))?;
        Ok(count.max(0) as u64)
    }

    /// Eksekusi OpenSearch `_search` DSL query (`query`, `size`, `sort`, `_source`, `aggs`).
    pub fn search(&self, index_pattern: Option<&str>, body: &Value) -> Result<SearchOutcome> {
        let started = std::time::Instant::now();
        let now = Utc::now();

        let size = body
            .get("size")
            .and_then(|v| v.as_i64())
            .unwrap_or(10)
            .clamp(0, 10_000) as usize;
        let from = body
            .get("from")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            .clamp(0, 100_000) as usize;

        let order_dir = extract_sort_direction(body);
        let search_after = extract_search_after(body);
        let source_filter = extract_source_filter(body);

        let mut sql_parts = Vec::new();
        let mut params: Vec<SqlValue> = Vec::new();

        if let Some(pat) = index_pattern {
            if let Some(likes) = index_pattern_likes(pat)? {
                let mut or_parts = Vec::with_capacity(likes.len());
                for like_pat in likes {
                    let idx = push_param(&mut params, SqlValue::Text(like_pat));
                    or_parts.push(format!("index_name LIKE ?{} ESCAPE '\\'", idx));
                }
                sql_parts.push(format!("({})", or_parts.join(" OR ")));
            }
        }

        let mut has_text_filter = false;
        if let Some(query_val) = body.get("query") {
            let cond = compile_query(query_val, &mut params, now)?;
            has_text_filter = cond.contains("INSTR(")
                || cond.contains(" LIKE ")
                || cond.contains(" GLOB ")
                || cond.contains("alerts_fts");
            sql_parts.push(cond);
        }

        let where_clause = if sql_parts.is_empty() {
            "1 = 1".to_string()
        } else {
            sql_parts.join(" AND ")
        };

        let aggs_obj = body
            .get("aggs")
            .or_else(|| body.get("aggregations"))
            .and_then(|v| v.as_object());

        let conn = self.read_conn.lock().unwrap();
        let _guard = ProgressDeadlineGuard::new(&conn, self.query_timeout);

        let run = || -> Result<SearchOutcome> {
            // Untuk filter teks (`wildcard` / `query_string`), ambil daftar `rowid` dalam 1 scan
            // covering index supaya `COUNT(*)`, `hits`, dan `aggs` tidak mengulang full-scan.
            if has_text_filter && (size > 0 || aggs_obj.is_some()) {
                let pre_sql = format!(
                    "SELECT rowid, ts_epoch_ms FROM alerts WHERE {} ORDER BY ts_epoch_ms {}, rowid {} LIMIT {}",
                    where_clause,
                    order_dir,
                    order_dir,
                    ROWID_FASTPATH_CAP + 1
                );
                let mut pre_stmt = conn.prepare(&pre_sql)?;
                let mut matched_pairs: Vec<(i64, i64)> = Vec::new();
                let pre_rows = pre_stmt.query_map(rusqlite::params_from_iter(params.iter()), |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                })?;
                for row in pre_rows {
                    matched_pairs.push(row?);
                }

                if matched_pairs.len() <= ROWID_FASTPATH_CAP {
                    let total_hits = matched_pairs.len() as u64;
                    let filtered_pairs: Vec<(i64, i64)> = if let Some((c_ts, c_rid)) = search_after {
                        matched_pairs
                            .iter()
                            .copied()
                            .filter(|&(rid, ts)| {
                                if order_dir == "ASC" {
                                    ts > c_ts || (ts == c_ts && rid > c_rid)
                                } else {
                                    ts < c_ts || (ts == c_ts && rid < c_rid)
                                }
                            })
                            .collect()
                    } else {
                        matched_pairs.clone()
                    };
                    let mut hits = Vec::new();
                    if size > 0 && !filtered_pairs.is_empty() {
                        let start = from.min(filtered_pairs.len());
                        let end = from.saturating_add(size).min(filtered_pairs.len());
                        let page_pairs = &filtered_pairs[start..end];
                        if !page_pairs.is_empty() {
                            let placeholders = (1..=page_pairs.len())
                                .map(|i| format!("?{}", i))
                                .collect::<Vec<_>>()
                                .join(", ");
                            let fetch_sql = format!(
                                "SELECT rowid, ts_epoch_ms, index_name, doc_id, source_json FROM alerts WHERE rowid IN ({})",
                                placeholders
                            );
                            let fetch_params: Vec<SqlValue> =
                                page_pairs.iter().map(|&(rid, _)| SqlValue::Integer(rid)).collect();
                            let mut fetch_stmt = conn.prepare(&fetch_sql)?;
                            let rows = fetch_stmt.query_map(
                                rusqlite::params_from_iter(fetch_params.iter()),
                                |row| {
                                    Ok((
                                        row.get::<_, i64>(0)?,
                                        row.get::<_, i64>(1)?,
                                        row.get::<_, String>(2)?,
                                        row.get::<_, String>(3)?,
                                        row.get::<_, String>(4)?,
                                    ))
                                },
                            )?;
                            let mut by_rowid: HashMap<i64, (i64, String, String, String)> =
                                HashMap::with_capacity(page_pairs.len());
                            for row in rows {
                                let (rid, ts_ms, idx_name, doc_id, src_raw) = row?;
                                by_rowid.insert(rid, (ts_ms, idx_name, doc_id, src_raw));
                            }
                            for &(rid, _) in page_pairs {
                                if let Some((ts_ms, idx_name, doc_id, src_raw)) = by_rowid.remove(&rid) {
                                    let mut src: Value = serde_json::from_str(&src_raw)
                                        .unwrap_or_else(|_| json!({}));
                                    if let Some(fields) = &source_filter {
                                        src = project_source(&src, fields);
                                    }
                                    hits.push(json!({
                                        "_index": idx_name,
                                        "_id": doc_id,
                                        "_source": src,
                                        "sort": [ts_ms, rid],
                                    }));
                                }
                            }
                        }
                    }

                    let aggregations = if let Some(aggs) = aggs_obj {
                        if matched_pairs.is_empty() {
                            compute_aggregations(&conn, "1 = 0", &[], aggs, now)?
                        } else {
                            let placeholders = (1..=matched_pairs.len())
                                .map(|i| format!("?{}", i))
                                .collect::<Vec<_>>()
                                .join(", ");
                            let agg_where = format!("rowid IN ({})", placeholders);
                            let agg_params: Vec<SqlValue> =
                                matched_pairs.iter().map(|&(rid, _)| SqlValue::Integer(rid)).collect();
                            compute_aggregations(&conn, &agg_where, &agg_params, aggs, now)?
                        }
                    } else {
                        Map::new()
                    };

                    return Ok(SearchOutcome {
                        took_ms: started.elapsed().as_millis() as u64,
                        total_hits,
                        hits,
                        aggregations,
                    });
                }
            }

            let count_sql = format!("SELECT COUNT(*) FROM alerts WHERE {}", where_clause);
            let total_hits: i64 =
                conn.query_row(&count_sql, rusqlite::params_from_iter(params.iter()), |r| {
                    r.get(0)
                })?;

            let mut hits = Vec::new();
            if size > 0 {
                let mut hit_params = params.clone();
                let mut hits_where = where_clause.clone();
                if let Some((c_ts, c_rid)) = search_after {
                    let ts_p = push_param(&mut hit_params, SqlValue::Integer(c_ts));
                    let rid_p = push_param(&mut hit_params, SqlValue::Integer(c_rid));
                    let cmp = if order_dir == "ASC" { ">" } else { "<" };
                    hits_where = format!(
                        "({}) AND (ts_epoch_ms {} ?{} OR (ts_epoch_ms = ?{} AND rowid {} ?{}))",
                        where_clause, cmp, ts_p, ts_p, cmp, rid_p
                    );
                }
                let limit_p = push_param(&mut hit_params, SqlValue::Integer(size as i64));
                let offset_p = push_param(&mut hit_params, SqlValue::Integer(from as i64));
                let hits_sql = format!(
                    "SELECT rowid, ts_epoch_ms, index_name, doc_id, source_json FROM alerts WHERE {} ORDER BY ts_epoch_ms {}, rowid {} LIMIT ?{} OFFSET ?{}",
                    hits_where, order_dir, order_dir, limit_p, offset_p
                );

                let mut stmt = conn.prepare(&hits_sql)?;
                let rows = stmt.query_map(rusqlite::params_from_iter(hit_params.iter()), |row| {
                    let rid: i64 = row.get(0)?;
                    let ts_ms: i64 = row.get(1)?;
                    let idx_name: String = row.get(2)?;
                    let doc_id: String = row.get(3)?;
                    let src_raw: String = row.get(4)?;
                    Ok((rid, ts_ms, idx_name, doc_id, src_raw))
                })?;

                for row in rows {
                    let (rid, ts_ms, idx_name, doc_id, src_raw) = row?;
                    let mut src: Value =
                        serde_json::from_str(&src_raw).unwrap_or_else(|_| json!({}));
                    if let Some(fields) = &source_filter {
                        src = project_source(&src, fields);
                    }
                    hits.push(json!({
                        "_index": idx_name,
                        "_id": doc_id,
                        "_source": src,
                        "sort": [ts_ms, rid],
                    }));
                }
            }

            let aggregations = if let Some(aggs) = aggs_obj {
                compute_aggregations(&conn, &where_clause, &params, aggs, now)?
            } else {
                Map::new()
            };

            Ok(SearchOutcome {
                took_ms: started.elapsed().as_millis() as u64,
                total_hits: total_hits.max(0) as u64,
                hits,
                aggregations,
            })
        };

        run().map_err(reclassify_interrupt)
    }

    /// Ringkasan MITRE ATT&CK hits langsung untuk view MITRE / SOAR.
    pub fn mitre_hits(&self, since: Option<&str>, until: Option<&str>, agent_id: Option<&str>, limit: usize) -> Result<Value> {
        let now = Utc::now();
        let mut clauses = Vec::new();
        let mut params: Vec<SqlValue> = Vec::new();

        if let Some(s) = since.map(str::trim).filter(|s| !s.is_empty()) {
            let ms = parse_opensearch_time(s, now, false)
                .ok_or_else(|| anyhow::anyhow!("parameter since tidak valid: {}", s))?;
            let p = push_param(&mut params, SqlValue::Integer(ms));
            clauses.push(format!("ts_epoch_ms >= ?{}", p));
        }
        if let Some(u) = until.map(str::trim).filter(|u| !u.is_empty()) {
            let ms = parse_opensearch_time(u, now, true)
                .ok_or_else(|| anyhow::anyhow!("parameter until tidak valid: {}", u))?;
            let p = push_param(&mut params, SqlValue::Integer(ms));
            clauses.push(format!("ts_epoch_ms <= ?{}", p));
        }
        if let Some(aid) = agent_id.filter(|s| !s.trim().is_empty()) {
            let p = push_param(&mut params, SqlValue::Text(aid.trim().to_string()));
            clauses.push(format!("agent_id = ?{}", p));
        }

        let where_sql = if clauses.is_empty() {
            "mitre_ids_json != '[]'".to_string()
        } else {
            format!("mitre_ids_json != '[]' AND {}", clauses.join(" AND "))
        };

        let conn = self.read_conn.lock().unwrap();
        let _guard = ProgressDeadlineGuard::new(&conn, self.query_timeout);
        let run = || -> Result<Value> {
            let sql = format!(
                "SELECT mitre_ids_json, rule_id, rule_level, rule_desc, ts_iso, agent_id, agent_name FROM alerts WHERE {} ORDER BY ts_epoch_ms DESC",
                where_sql
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(params.iter()), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })?;

            let mut counts: HashMap<String, u64> = HashMap::new();
            let mut max_level: HashMap<String, i64> = HashMap::new();
            let mut last_seen: HashMap<String, String> = HashMap::new();
            let mut sample_rules: HashMap<String, HashSet<String>> = HashMap::new();
            let mut total_events_with_mitre = 0u64;

            for row in rows {
                let (mjson, rid, rlvl, _rdesc, ts_iso, _aid, _aname) = row?;
                let ids: Vec<String> = serde_json::from_str(&mjson).unwrap_or_default();
                if ids.is_empty() {
                    continue;
                }
                total_events_with_mitre += 1;
                for tid in ids {
                    *counts.entry(tid.clone()).or_insert(0) += 1;
                    max_level
                        .entry(tid.clone())
                        .and_modify(|cur| *cur = (*cur).max(rlvl))
                        .or_insert(rlvl);
                    last_seen.entry(tid.clone()).or_insert_with(|| ts_iso.clone());
                    if !rid.is_empty() {
                        sample_rules.entry(tid).or_default().insert(rid.clone());
                    }
                }
            }

            let mut techniques: Vec<Value> = counts
                .into_iter()
                .map(|(tid, count)| {
                    let mut rules: Vec<String> = sample_rules
                        .remove(&tid)
                        .map(|s| s.into_iter().collect())
                        .unwrap_or_default();
                    rules.sort();
                    json!({
                        "technique_id": tid,
                        "count": count,
                        "max_level": max_level.get(&tid).copied().unwrap_or(0),
                        "last_seen": last_seen.get(&tid).cloned().unwrap_or_default(),
                        "rule_ids": rules,
                    })
                })
                .collect();

            techniques.sort_by(|a, b| {
                let ca = a["count"].as_u64().unwrap_or(0);
                let cb = b["count"].as_u64().unwrap_or(0);
                cb.cmp(&ca).then_with(|| a["technique_id"].as_str().cmp(&b["technique_id"].as_str()))
            });
            techniques.truncate(limit.clamp(1, 200));

            Ok(json!({
                "total_events": total_events_with_mitre,
                "techniques": techniques,
            }))
        };
        run().map_err(reclassify_interrupt)
    }
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA temp_store = MEMORY;
        PRAGMA cache_size = -32000;
        PRAGMA busy_timeout = 10000;

        CREATE TABLE IF NOT EXISTS alerts (
            rowid INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_id TEXT NOT NULL,
            index_name TEXT NOT NULL,
            ts_epoch_ms INTEGER NOT NULL,
            ts_iso TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            agent_name TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            rule_level INTEGER NOT NULL,
            rule_desc TEXT NOT NULL,
            syscheck_path TEXT,
            data_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            url TEXT NOT NULL,
            mitre_ids_json TEXT NOT NULL,
            searchable_text TEXT NOT NULL,
            source_json TEXT NOT NULL,
            UNIQUE(index_name, doc_id)
        );

        DROP INDEX IF EXISTS idx_alerts_ts;
        CREATE INDEX IF NOT EXISTS idx_alerts_agent_ts ON alerts(agent_id, ts_epoch_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_alerts_level_ts ON alerts(rule_level, ts_epoch_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_alerts_path ON alerts(syscheck_path);
        CREATE INDEX IF NOT EXISTS idx_alerts_index_ts ON alerts(index_name, ts_epoch_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_alerts_mitre_partial
            ON alerts(ts_epoch_ms DESC, agent_id, rule_id, rule_level, rule_desc, ts_iso, agent_name, mitre_ids_json)
            WHERE mitre_ids_json != '[]';

        CREATE VIRTUAL TABLE IF NOT EXISTS alerts_fts USING fts5(
            searchable_text,
            content='alerts',
            content_rowid='rowid',
            tokenize='unicode61'
        );

        CREATE TRIGGER IF NOT EXISTS alerts_ai AFTER INSERT ON alerts BEGIN
            INSERT INTO alerts_fts(rowid, searchable_text) VALUES (new.rowid, new.searchable_text);
        END;
        CREATE TRIGGER IF NOT EXISTS alerts_ad AFTER DELETE ON alerts BEGIN
            INSERT INTO alerts_fts(alerts_fts, rowid, searchable_text) VALUES ('delete', old.rowid, old.searchable_text);
        END;
        CREATE TRIGGER IF NOT EXISTS alerts_au AFTER UPDATE ON alerts BEGIN
            INSERT INTO alerts_fts(alerts_fts, rowid, searchable_text) VALUES ('delete', old.rowid, old.searchable_text);
            INSERT INTO alerts_fts(rowid, searchable_text) VALUES (new.rowid, new.searchable_text);
        END;
        ",
    )?;

    // Migrasi idx_alerts_covering jika belum menyertakan kolom wildcard (data_path, sha256, url, rule_desc).
    let mut col_stmt = conn.prepare("PRAGMA index_info('idx_alerts_covering')")?;
    let cols: Vec<String> = col_stmt
        .query_map([], |r| r.get::<_, String>(2))?
        .filter_map(|r| r.ok())
        .collect();
    if !cols.is_empty() && !cols.iter().any(|c| c == "rule_desc") {
        conn.execute("DROP INDEX IF EXISTS idx_alerts_covering", [])?;
    }
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_alerts_covering
         ON alerts(ts_epoch_ms DESC, index_name, rule_level, agent_id, agent_name, syscheck_path, rule_id, data_path, sha256, url, rule_desc)",
        [],
    )?;
    Ok(())
}

fn doc_exists(conn: &Connection, index_name: &str, doc_id: &str) -> Result<bool> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM alerts WHERE index_name = ?1 AND doc_id = ?2 LIMIT 1",
            params![index_name, doc_id],
            |r| r.get(0),
        )
        .ok();
    Ok(found.is_some())
}

fn upsert_normalized(conn: &Connection, n: &NormalizedAlert) -> Result<WriteResultKind> {
    let existed = doc_exists(conn, &n.index_name, &n.doc_id)?;
    conn.execute(
        "INSERT INTO alerts (
            doc_id, index_name, ts_epoch_ms, ts_iso, agent_id, agent_name,
            rule_id, rule_level, rule_desc, syscheck_path, data_path,
            sha256, url, mitre_ids_json, searchable_text, source_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
        ON CONFLICT(index_name, doc_id) DO UPDATE SET
            ts_epoch_ms = excluded.ts_epoch_ms,
            ts_iso = excluded.ts_iso,
            agent_id = excluded.agent_id,
            agent_name = excluded.agent_name,
            rule_id = excluded.rule_id,
            rule_level = excluded.rule_level,
            rule_desc = excluded.rule_desc,
            syscheck_path = excluded.syscheck_path,
            data_path = excluded.data_path,
            sha256 = excluded.sha256,
            url = excluded.url,
            mitre_ids_json = excluded.mitre_ids_json,
            searchable_text = excluded.searchable_text,
            source_json = excluded.source_json",
        params![
            n.doc_id,
            n.index_name,
            n.ts_epoch_ms,
            n.ts_iso,
            n.agent_id,
            n.agent_name,
            n.rule_id,
            n.rule_level,
            n.rule_desc,
            n.syscheck_path,
            n.data_path,
            n.sha256,
            n.url,
            n.mitre_ids_json,
            n.searchable_text,
            n.source_json,
        ],
    )?;
    Ok(if existed {
        WriteResultKind::Updated
    } else {
        WriteResultKind::Created
    })
}

fn create_normalized(conn: &Connection, n: &NormalizedAlert) -> Result<WriteResultKind> {
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO alerts (
            doc_id, index_name, ts_epoch_ms, ts_iso, agent_id, agent_name,
            rule_id, rule_level, rule_desc, syscheck_path, data_path,
            sha256, url, mitre_ids_json, searchable_text, source_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            n.doc_id,
            n.index_name,
            n.ts_epoch_ms,
            n.ts_iso,
            n.agent_id,
            n.agent_name,
            n.rule_id,
            n.rule_level,
            n.rule_desc,
            n.syscheck_path,
            n.data_path,
            n.sha256,
            n.url,
            n.mitre_ids_json,
            n.searchable_text,
            n.source_json,
        ],
    )?;
    Ok(if inserted == 0 {
        WriteResultKind::Conflict
    } else {
        WriteResultKind::Created
    })
}

fn normalize_doc(doc: IngestDoc) -> NormalizedAlert {
    let now = Utc::now();
    let mut body = doc.body;
    if !body.is_object() {
        body = json!({ "raw": body });
    }

    let raw_ts = body
        .get("@timestamp")
        .or_else(|| body.get("timestamp"))
        .or_else(|| body.get("ts"))
        .and_then(|v| {
            v.as_str()
                .map(str::to_string)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
        .unwrap_or_else(|| now.to_rfc3339());

    let ts_ms = parse_opensearch_time(&raw_ts, now, false).unwrap_or_else(|| now.timestamp_millis());
    let ts_iso = DateTime::<Utc>::from_timestamp_millis(ts_ms)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| now.to_rfc3339());

    // Pastikan `@timestamp` selalu ada di `_source` agar kompatibel dengan `_indexer_map`
    if let Some(obj) = body.as_object_mut() {
        obj.entry("@timestamp").or_insert_with(|| json!(ts_iso.clone()));
    }

    let agent_id = body
        .pointer("/agent/id")
        .or_else(|| body.get("agent_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("-")
        .to_string();

    let agent_name = body
        .pointer("/agent/name")
        .and_then(|v| v.as_str())
        .or_else(|| body.get("agent").and_then(|v| v.as_str()))
        .or_else(|| body.get("agent_name").and_then(|v| v.as_str()))
        .unwrap_or("-")
        .to_string();

    let rule_id = body
        .pointer("/rule/id")
        .or_else(|| body.get("rule_id"))
        .map(val_to_string)
        .unwrap_or_default();

    let rule_level = body
        .pointer("/rule/level")
        .or_else(|| body.get("rule_level"))
        .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
        .unwrap_or(0);

    let rule_desc = body
        .pointer("/rule/description")
        .or_else(|| body.get("rule_desc"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let syscheck_path = body
        .pointer("/syscheck/path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "-")
        .map(str::to_string);

    let data_path = body
        .pointer("/data/path")
        .or_else(|| body.get("path"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let sha256 = body
        .pointer("/syscheck/sha256_after")
        .or_else(|| body.pointer("/syscheck/sha256_before"))
        .or_else(|| body.pointer("/data/sha256_after"))
        .or_else(|| body.pointer("/data/sha256"))
        .or_else(|| body.get("hash"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let url = body
        .pointer("/data/url")
        .or_else(|| body.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let win_image = body
        .pointer("/data/win/eventdata/image")
        .or_else(|| body.pointer("/data/win/eventdata/Image"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let win_cmd = body
        .pointer("/data/win/eventdata/commandLine")
        .or_else(|| body.pointer("/data/win/eventdata/CommandLine"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let mitre_ids = extract_mitre_ids(&body);
    let mitre_ids_json = serde_json::to_string(&mitre_ids).unwrap_or_else(|_| "[]".to_string());

    let searchable_text = [
        syscheck_path.as_deref().unwrap_or(""),
        &data_path,
        &sha256,
        &url,
        &agent_name,
        &rule_desc,
        &rule_id,
        win_image,
        win_cmd,
        &mitre_ids.join(" "),
    ]
    .join("\n")
    .to_lowercase();

    let source_json = serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_string());

    NormalizedAlert {
        doc_id: doc.id,
        index_name: doc.index_name,
        ts_epoch_ms: ts_ms,
        ts_iso,
        agent_id,
        agent_name,
        rule_id,
        rule_level,
        rule_desc,
        syscheck_path,
        data_path,
        sha256,
        url,
        mitre_ids_json,
        searchable_text,
        source_json,
    }
}

fn val_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// Ekstrak ID MITRE ATT&CK (`T1059.001`, `T1490`, dll) dari `rule.mitre.id` maupun `rule.groups` (`attack_T...`).
pub fn extract_mitre_ids(doc: &Value) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push_id = |raw: &str| {
        let trimmed = raw.trim().to_ascii_uppercase();
        let b = trimmed.as_bytes();
        if b.len() >= 5
            && b[0] == b'T'
            && b[1..5].iter().all(u8::is_ascii_digit)
            && seen.insert(trimmed.clone())
        {
            out.push(trimmed);
        }
    };

    if let Some(m) = doc.pointer("/rule/mitre/id") {
        match m {
            Value::Array(arr) => {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        push_id(s);
                    }
                }
            }
            Value::String(s) => push_id(s),
            _ => {}
        }
    }

    if let Some(groups) = doc.pointer("/rule/groups").and_then(|v| v.as_array()) {
        for g in groups {
            if let Some(s) = g.as_str() {
                let lower = s.to_ascii_lowercase();
                if let Some(rest) = lower.strip_prefix("attack_") {
                    push_id(rest);
                }
            }
        }
    }

    out
}

const MAX_QUERY_DEPTH: usize = 16;
const MAX_SQL_PARAMS: usize = 1000;
const MAX_DATE_HISTOGRAM_GAP_FILL_DAYS: i64 = 3660;

fn push_param(params: &mut Vec<SqlValue>, val: SqlValue) -> usize {
    params.push(val);
    params.len()
}

fn push_query_param(params: &mut Vec<SqlValue>, val: SqlValue) -> Result<usize> {
    if params.len() >= MAX_SQL_PARAMS {
        anyhow::bail!(
            "jumlah parameter query melebihi batas maksimum ({})",
            MAX_SQL_PARAMS
        );
    }
    params.push(val);
    Ok(params.len())
}

fn index_pattern_likes(pat: &str) -> Result<Option<Vec<String>>> {
    let trimmed = pat.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == "_all" {
        return Ok(None);
    }
    let mut out = Vec::new();
    for raw in trimmed.split(',') {
        let p = raw.trim();
        if p.is_empty() {
            anyhow::bail!("selector index kosong dalam daftar index: {}", pat);
        }
        if p == "*" || p == "_all" {
            return Ok(None);
        }
        let escaped = p
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
            .replace('*', "%")
            .replace('?', "_");
        out.push(escaped);
    }
    Ok(Some(out))
}

fn extract_search_after(body: &Value) -> Option<(i64, i64)> {
    let arr = body.get("search_after")?.as_array()?;
    let ts_ms = arr.first()?.as_i64()?;
    let rid = arr.get(1).and_then(|v| v.as_i64()).unwrap_or(0);
    Some((ts_ms, rid))
}

fn extract_sort_direction(body: &Value) -> &'static str {
    if let Some(arr) = body.get("sort").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(dir) = item
                .get("@timestamp")
                .or_else(|| item.get("timestamp"))
                .and_then(|v| {
                    v.as_str()
                        .or_else(|| v.get("order").and_then(|o| o.as_str()))
                })
            {
                if dir.eq_ignore_ascii_case("asc") {
                    return "ASC";
                }
            }
        }
    }
    "DESC"
}

fn extract_source_filter(body: &Value) -> Option<Vec<String>> {
    match body.get("_source") {
        Some(Value::Bool(false)) => Some(Vec::new()),
        Some(Value::Array(arr)) => {
            let fields: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            Some(fields)
        }
        _ => None,
    }
}

fn project_nested_path(src: &Value, dst: &mut Map<String, Value>, parts: &[&str]) {
    let Some((head, tail)) = parts.split_first() else {
        return;
    };
    let Some(src_obj) = src.as_object() else {
        return;
    };
    let Some(src_val) = src_obj.get(*head) else {
        return;
    };
    if tail.is_empty() {
        dst.insert((*head).to_string(), src_val.clone());
        return;
    }
    if src_val.is_object() {
        let entry = dst
            .entry((*head).to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(child_dst) = entry.as_object_mut() {
            project_nested_path(src_val, child_dst, tail);
        }
    }
}

fn project_source(src: &Value, fields: &[String]) -> Value {
    if !src.is_object() {
        return src.clone();
    }
    let mut out = Map::new();
    for f in fields {
        let parts: Vec<&str> = f.split('.').filter(|s| !s.is_empty()).collect();
        project_nested_path(src, &mut out, &parts);
    }
    Value::Object(out)
}

/// Kompilasi OpenSearch Query DSL ke ekspresi SQL parameter-bound yang aman.
fn compile_query(q: &Value, params: &mut Vec<SqlValue>, now: DateTime<Utc>) -> Result<String> {
    compile_query_depth(q, params, now, 0)
}

fn compile_query_depth(
    q: &Value,
    params: &mut Vec<SqlValue>,
    now: DateTime<Utc>,
    depth: usize,
) -> Result<String> {
    if depth > MAX_QUERY_DEPTH {
        anyhow::bail!(
            "kedalaman query melebihi batas maksimum ({})",
            MAX_QUERY_DEPTH
        );
    }
    if params.len() > MAX_SQL_PARAMS {
        anyhow::bail!(
            "jumlah parameter query melebihi batas maksimum ({})",
            MAX_SQL_PARAMS
        );
    }
    let Some(obj) = q.as_object() else {
        anyhow::bail!("query harus berupa objek JSON");
    };
    if obj.is_empty() || obj.contains_key("match_all") {
        return Ok("1 = 1".to_string());
    }
    if obj.contains_key("match_none") {
        return Ok("1 = 0".to_string());
    }
    if let Some(bool_val) = obj.get("bool").and_then(|v| v.as_object()) {
        return compile_bool(bool_val, params, now, depth + 1);
    }
    if let Some(range_val) = obj.get("range").and_then(|v| v.as_object()) {
        return compile_range(range_val, params, now);
    }
    if let Some(term_val) = obj.get("term").and_then(|v| v.as_object()) {
        return compile_term(term_val, params);
    }
    if let Some(terms_val) = obj.get("terms").and_then(|v| v.as_object()) {
        return compile_terms(terms_val, params);
    }
    if let Some(wc_val) = obj.get("wildcard").and_then(|v| v.as_object()) {
        return compile_wildcard(wc_val, params);
    }
    if let Some(qs_val) = obj.get("query_string").and_then(|v| v.as_object()) {
        if let Some(query_str) = qs_val.get("query").and_then(|v| v.as_str()) {
            return compile_fts_or_substr(query_str, params);
        }
        anyhow::bail!("query_string wajib memiliki field 'query'");
    }
    let keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    anyhow::bail!("operator query tidak didukung: {}", keys.join(", "))
}

fn compile_bool(
    bool_obj: &Map<String, Value>,
    params: &mut Vec<SqlValue>,
    now: DateTime<Utc>,
    depth: usize,
) -> Result<String> {
    let mut and_parts = Vec::new();
    let mut has_positive_clause = false;

    for key in ["filter", "must"] {
        if let Some(val) = bool_obj.get(key) {
            let items: Vec<&Value> = match val {
                Value::Array(arr) => arr.iter().collect(),
                v if v.is_object() => vec![v],
                _ => Vec::new(),
            };
            if !items.is_empty() {
                has_positive_clause = true;
            }
            for item in items {
                and_parts.push(format!("({})", compile_query_depth(item, params, now, depth)?));
            }
        }
    }

    if let Some(val) = bool_obj.get("must_not") {
        let items: Vec<&Value> = match val {
            Value::Array(arr) => arr.iter().collect(),
            v if v.is_object() => vec![v],
            _ => Vec::new(),
        };
        for item in items {
            and_parts.push(format!("NOT ({})", compile_query_depth(item, params, now, depth)?));
        }
    }

    if let Some(val) = bool_obj.get("should") {
        let items: Vec<&Value> = match val {
            Value::Array(arr) => arr.iter().collect(),
            v if v.is_object() => vec![v],
            _ => Vec::new(),
        };
        let min_should = bool_obj
            .get("minimum_should_match")
            .and_then(|v| v.as_i64())
            .unwrap_or_else(|| if !has_positive_clause { 1 } else { 0 });
        if min_should >= 1 {
            if (items.len() as i64) < min_should {
                and_parts.push("1 = 0".to_string());
            } else if min_should == 1 {
                let mut or_parts = Vec::with_capacity(items.len());
                for item in items {
                    or_parts.push(format!("({})", compile_query_depth(item, params, now, depth)?));
                }
                and_parts.push(format!("({})", or_parts.join(" OR ")));
            } else {
                let mut sum_terms = Vec::with_capacity(items.len());
                for item in items {
                    let compiled = compile_query_depth(item, params, now, depth)?;
                    sum_terms.push(format!("(CASE WHEN ({}) THEN 1 ELSE 0 END)", compiled));
                }
                let min_idx = push_query_param(params, SqlValue::Integer(min_should))?;
                and_parts.push(format!("(({}) >= ?{})", sum_terms.join(" + "), min_idx));
            }
        }
    }

    if and_parts.is_empty() {
        Ok("1 = 1".to_string())
    } else {
        Ok(and_parts.join(" AND "))
    }
}

fn compile_range(range_obj: &Map<String, Value>, params: &mut Vec<SqlValue>, now: DateTime<Utc>) -> Result<String> {
    let mut parts = Vec::new();
    for (field, cond_val) in range_obj {
        let Some(cond) = cond_val.as_object() else {
            continue;
        };
        let norm_field = field.trim_end_matches(".keyword");
        match norm_field {
            "@timestamp" | "timestamp" => {
                if let Some(v) = cond.get("gte").and_then(val_to_time_str) {
                    if let Some(ms) = parse_opensearch_time(&v, now, false) {
                        let idx = push_query_param(params, SqlValue::Integer(ms))?;
                        parts.push(format!("ts_epoch_ms >= ?{}", idx));
                    }
                }
                if let Some(v) = cond.get("gt").and_then(val_to_time_str) {
                    if let Some(ms) = parse_opensearch_time(&v, now, true) {
                        let idx = push_query_param(params, SqlValue::Integer(ms))?;
                        parts.push(format!("ts_epoch_ms > ?{}", idx));
                    }
                }
                if let Some(v) = cond.get("lte").and_then(val_to_time_str) {
                    if let Some(ms) = parse_opensearch_time(&v, now, true) {
                        let idx = push_query_param(params, SqlValue::Integer(ms))?;
                        parts.push(format!("ts_epoch_ms <= ?{}", idx));
                    }
                }
                if let Some(v) = cond.get("lt").and_then(val_to_time_str) {
                    if let Some(ms) = parse_opensearch_time(&v, now, false) {
                        let idx = push_query_param(params, SqlValue::Integer(ms))?;
                        parts.push(format!("ts_epoch_ms < ?{}", idx));
                    }
                }
            }
            "rule.level" | "rule_level" => {
                for (op_key, sql_op) in [("gte", ">="), ("gt", ">"), ("lte", "<="), ("lt", "<")] {
                    if let Some(n) = cond.get(op_key).and_then(|v| v.as_i64()) {
                        let idx = push_query_param(params, SqlValue::Integer(n))?;
                        parts.push(format!("rule_level {} ?{}", sql_op, idx));
                    }
                }
            }
            _ => {}
        }
    }
    if parts.is_empty() {
        Ok("1 = 1".to_string())
    } else {
        Ok(parts.join(" AND "))
    }
}

fn val_to_time_str(v: &Value) -> Option<String> {
    v.as_str()
        .map(str::to_string)
        .or_else(|| v.as_i64().map(|n| n.to_string()))
}

fn compile_term(term_obj: &Map<String, Value>, params: &mut Vec<SqlValue>) -> Result<String> {
    let mut parts = Vec::new();
    for (field, raw_val) in term_obj {
        let val = raw_val
            .get("value")
            .unwrap_or(raw_val);
        let text = match val {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => continue,
        };
        parts.push(compile_field_equals(field, &text, params)?);
    }
    if parts.is_empty() {
        Ok("1 = 1".to_string())
    } else {
        Ok(parts.join(" AND "))
    }
}

fn compile_terms(terms_obj: &Map<String, Value>, params: &mut Vec<SqlValue>) -> Result<String> {
    let mut parts = Vec::new();
    for (field, raw_arr) in terms_obj {
        let Some(arr) = raw_arr.as_array() else {
            continue;
        };
        if arr.is_empty() {
            parts.push("1 = 0".to_string());
            continue;
        }
        let mut or_parts = Vec::new();
        for item in arr {
            let text = val_to_string(item);
            if !text.is_empty() {
                or_parts.push(compile_field_equals(field, &text, params)?);
            }
        }
        if or_parts.is_empty() {
            parts.push("1 = 0".to_string());
        } else {
            parts.push(format!("({})", or_parts.join(" OR ")));
        }
    }
    if parts.is_empty() {
        Ok("1 = 1".to_string())
    } else {
        Ok(parts.join(" AND "))
    }
}

fn compile_field_equals(field: &str, value: &str, params: &mut Vec<SqlValue>) -> Result<String> {
    let norm = field.trim_end_matches(".keyword");
    match norm {
        "agent.id" | "agent_id" => {
            let idx = push_query_param(params, SqlValue::Text(value.to_string()))?;
            Ok(format!("agent_id = ?{}", idx))
        }
        "agent.name" | "agent_name" => {
            let idx = push_query_param(params, SqlValue::Text(value.to_string()))?;
            Ok(format!("agent_name = ?{}", idx))
        }
        "rule.id" | "rule_id" => {
            let idx = push_query_param(params, SqlValue::Text(value.to_string()))?;
            Ok(format!("rule_id = ?{}", idx))
        }
        "rule.level" | "rule_level" => {
            let lvl: i64 = value
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("nilai rule.level tidak valid: {}", value))?;
            let idx = push_query_param(params, SqlValue::Integer(lvl))?;
            Ok(format!("rule_level = ?{}", idx))
        }
        "rule.mitre.id" | "mitre.id" => {
            let needle = format!("\"{}\"", value.to_ascii_uppercase());
            let idx = push_query_param(params, SqlValue::Text(needle))?;
            Ok(format!("INSTR(mitre_ids_json, ?{}) > 0", idx))
        }
        "syscheck.path" => {
            let idx = push_query_param(params, SqlValue::Text(value.to_string()))?;
            // NULL syscheck_path harus bernilai false (0), bukan NULL, agar `must_not` tetap menyertakan non-FIM alert.
            Ok(format!("(syscheck_path IS NOT NULL AND syscheck_path = ?{})", idx))
        }
        _ => anyhow::bail!("field term tidak didukung: {}", field),
    }
}

fn compile_wildcard(wc_obj: &Map<String, Value>, params: &mut Vec<SqlValue>) -> Result<String> {
    let mut parts = Vec::new();
    for (field, spec) in wc_obj {
        let pattern = spec
            .as_str()
            .or_else(|| spec.get("value").and_then(|v| v.as_str()))
            .unwrap_or("");
        let case_insensitive = spec
            .get("case_insensitive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if pattern.is_empty() || pattern == "*" {
            continue;
        }
        let col_expr = map_wildcard_column(field);

        // Fast-path: hanya bila pola diawali DAN diakhiri wildcard `*` tak ter-escape (`*substr*`)
        if let Some(plain_sub) = extract_plain_substring_wildcard(pattern) {
            if plain_sub.is_empty() {
                continue;
            }
            if case_insensitive {
                let idx = push_query_param(params, SqlValue::Text(plain_sub.to_lowercase()))?;
                if col_expr == "searchable_text" {
                    parts.push(format!("INSTR(searchable_text, ?{}) > 0", idx));
                } else {
                    parts.push(format!("INSTR(LOWER(COALESCE({}, '')), ?{}) > 0", col_expr, idx));
                }
            } else {
                let idx = push_query_param(params, SqlValue::Text(plain_sub))?;
                parts.push(format!("INSTR(COALESCE({}, ''), ?{}) > 0", col_expr, idx));
            }
        } else if case_insensitive {
            let like_pat = opensearch_wildcard_to_sql_like(pattern);
            let idx = push_query_param(params, SqlValue::Text(like_pat.to_lowercase()))?;
            parts.push(format!(
                "LOWER(COALESCE({}, '')) LIKE ?{} ESCAPE '\\'",
                col_expr, idx
            ));
        } else {
            let glob_pat = opensearch_wildcard_to_sqlite_glob(pattern);
            let idx = push_query_param(params, SqlValue::Text(glob_pat))?;
            parts.push(format!("COALESCE({}, '') GLOB ?{}", col_expr, idx));
        }
    }
    if parts.is_empty() {
        Ok("1 = 1".to_string())
    } else {
        Ok(parts.join(" AND "))
    }
}

fn map_wildcard_column(field: &str) -> &'static str {
    match field.trim_end_matches(".keyword") {
        "syscheck.path" => "syscheck_path",
        "data.path" => "data_path",
        "data.sha256_after" | "data.sha256" | "syscheck.sha256_after" => "sha256",
        "data.url" | "url" => "url",
        "agent.name" => "agent_name",
        "rule.description" => "rule_desc",
        "rule.id" => "rule_id",
        _ => "searchable_text",
    }
}

/// Ekstrak literal jika pola wildcard benar-benar `*<literal tanpa * atau ?>*` (unescaped leading+trailing `*`).
fn extract_plain_substring_wildcard(pattern: &str) -> Option<String> {
    let inner = pattern.strip_prefix('*')?.strip_suffix('*')?;
    // Pastikan trailing `*` bukan hasil escape `\*`
    let mut backslashes = 0usize;
    for b in inner.as_bytes().iter().rev() {
        if *b == b'\\' {
            backslashes += 1;
        } else {
            break;
        }
    }
    if backslashes % 2 == 1 {
        return None;
    }
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(next) => out.push(next),
                None => out.push('\\'),
            },
            '*' | '?' => return None,
            _ => out.push(c),
        }
    }
    Some(out)
}

fn opensearch_wildcard_to_sqlite_glob(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('*') => out.push_str("[*]"),
                Some('?') => out.push_str("[?]"),
                Some('[') => out.push_str("[[]"),
                Some(other) => out.push(other),
                None => out.push('\\'),
            },
            '*' => out.push('*'),
            '?' => out.push('?'),
            '[' => out.push_str("[[]"),
            _ => out.push(c),
        }
    }
    out
}

fn opensearch_wildcard_to_sql_like(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('%') => out.push_str("\\%"),
                Some('_') => out.push_str("\\_"),
                Some('\\') => out.push_str("\\\\"),
                Some(other) => out.push(other),
                None => out.push_str("\\\\"),
            },
            '*' => out.push('%'),
            '?' => out.push('_'),
            '%' => out.push_str("\\%"),
            '_' => out.push_str("\\_"),
            _ => out.push(c),
        }
    }
    out
}

fn compile_fts_or_substr(raw_query: &str, params: &mut Vec<SqlValue>) -> Result<String> {
    let tokens: Vec<String> = raw_query
        .split_whitespace()
        .map(|t| t.trim_matches(|c: char| !c.is_alphanumeric()))
        .filter(|t| t.len() >= 2)
        .map(str::to_lowercase)
        .collect();
    if !tokens.is_empty() && tokens.iter().all(|t| t.chars().all(|c| c.is_alphanumeric())) {
        let fts_expr = tokens
            .iter()
            .map(|t| format!("\"{}\"*", t))
            .collect::<Vec<_>>()
            .join(" AND ");
        let idx = push_query_param(params, SqlValue::Text(fts_expr))?;
        return Ok(format!(
            "rowid IN (SELECT rowid FROM alerts_fts WHERE alerts_fts MATCH ?{})",
            idx
        ));
    }
    let idx = push_query_param(params, SqlValue::Text(raw_query.trim().to_lowercase()))?;
    Ok(format!("INSTR(searchable_text, ?{}) > 0", idx))
}

fn compute_aggregations(
    conn: &Connection,
    where_clause: &str,
    params: &[SqlValue],
    aggs_obj: &Map<String, Value>,
    now: DateTime<Utc>,
) -> Result<Map<String, Value>> {
    let mut out = Map::new();
    if aggs_obj.is_empty() {
        return Ok(out);
    }

    // Eksekusi agregasi langsung di SQLite agar memanfaatkan covering index tanpa alokasi per-baris di Rust.
    for (agg_name, agg_spec) in aggs_obj {
        if let Some(filters_spec) = agg_spec
            .get("filters")
            .and_then(|v| v.get("filters"))
            .and_then(|v| v.as_object())
        {
            let mut bucket_map = Map::new();
            if filters_spec.is_empty() {
                out.insert(agg_name.clone(), json!({ "buckets": bucket_map }));
                continue;
            }
            let mut agg_params = params.to_vec();
            let mut bucket_names = Vec::with_capacity(filters_spec.len());
            let mut select_exprs = Vec::with_capacity(filters_spec.len());
            for (bname, q) in filters_spec {
                let mut trial_params = agg_params.clone();
                let cond = match compile_query(q, &mut trial_params, now) {
                    Ok(sql) => {
                        agg_params = trial_params;
                        sql
                    }
                    Err(_) => "1 = 0".to_string(),
                };
                bucket_names.push(bname.as_str());
                select_exprs.push(format!("COALESCE(SUM(CASE WHEN ({}) THEN 1 ELSE 0 END), 0)", cond));
            }
            let sql = format!("SELECT {} FROM alerts WHERE ({})", select_exprs.join(", "), where_clause);
            let mut stmt = conn.prepare(&sql)?;
            let counts: Vec<u64> = stmt.query_row(rusqlite::params_from_iter(agg_params.iter()), |row| {
                let mut vals = Vec::with_capacity(bucket_names.len());
                for idx in 0..bucket_names.len() {
                    let c: i64 = row.get(idx)?;
                    vals.push(c.max(0) as u64);
                }
                Ok(vals)
            })?;
            for (bname, count) in bucket_names.into_iter().zip(counts) {
                bucket_map.insert(bname.to_string(), json!({ "doc_count": count }));
            }
            out.insert(agg_name.clone(), json!({ "buckets": bucket_map }));
        } else if let Some(dh_spec) = agg_spec.get("date_histogram").and_then(|v| v.as_object()) {
            let tz_str = dh_spec.get("time_zone").and_then(|v| v.as_str()).unwrap_or("+00:00");
            let offset = parse_tz_offset(tz_str).unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
            let min_doc_count = dh_spec.get("min_doc_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let offset_ms = i64::from(offset.local_minus_utc()) * 1000;

            let mut agg_params = params.to_vec();
            let off_idx = push_param(&mut agg_params, SqlValue::Integer(offset_ms));
            let sql = format!(
                "SELECT date(CASE WHEN (ts_epoch_ms + ?{off}) >= 0 THEN (ts_epoch_ms + ?{off}) / 1000 ELSE (ts_epoch_ms + ?{off} - 999) / 1000 END, 'unixepoch') AS day_key, COUNT(*) \
                 FROM alerts WHERE ({where_clause}) \
                 GROUP BY day_key ORDER BY day_key ASC",
                off = off_idx,
                where_clause = where_clause
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(agg_params.iter()), |r| {
                Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)?))
            })?;

            let mut filled: BTreeMap<String, (i64, u64)> = BTreeMap::new();
            for row in rows {
                let (day_opt, count_raw) = row?;
                let Some(day_key) = day_opt else {
                    continue;
                };
                let Ok(date) = NaiveDate::parse_from_str(&day_key, "%Y-%m-%d") else {
                    continue;
                };
                let day_start_ms = date
                    .and_hms_opt(0, 0, 0)
                    .and_then(|n| offset.from_local_datetime(&n).single())
                    .map(|dt| dt.timestamp_millis())
                    .unwrap_or(0);
                filled.insert(day_key, (day_start_ms, count_raw.max(0) as u64));
            }

            if min_doc_count == 0 && filled.len() >= 2 {
                if let (Some(first_key), Some(last_key)) = (
                    filled.keys().next().cloned(),
                    filled.keys().next_back().cloned(),
                ) {
                    if let (Ok(mut cur_d), Ok(end_d)) = (
                        NaiveDate::parse_from_str(&first_key, "%Y-%m-%d"),
                        NaiveDate::parse_from_str(&last_key, "%Y-%m-%d"),
                    ) {
                        let span_days = end_d.signed_duration_since(cur_d).num_days();
                        if span_days > 0 && span_days <= MAX_DATE_HISTOGRAM_GAP_FILL_DAYS {
                            let mut steps = 0i64;
                            while cur_d <= end_d && steps <= MAX_DATE_HISTOGRAM_GAP_FILL_DAYS {
                                let k = cur_d.format("%Y-%m-%d").to_string();
                                filled.entry(k).or_insert_with(|| {
                                    let ms = cur_d
                                        .and_hms_opt(0, 0, 0)
                                        .and_then(|n| offset.from_local_datetime(&n).single())
                                        .map(|dt| dt.timestamp_millis())
                                        .unwrap_or(0);
                                    (ms, 0)
                                });
                                steps += 1;
                                match cur_d.succ_opt() {
                                    Some(next_d) => cur_d = next_d,
                                    None => break,
                                }
                            }
                        }
                    }
                }
            }

            let buckets: Vec<Value> = filled
                .into_iter()
                .filter(|(_, (_, count))| *count >= min_doc_count)
                .map(|(day_str, (key_ms, doc_count))| {
                    json!({
                        "key_as_string": day_str,
                        "key": key_ms,
                        "doc_count": doc_count,
                    })
                })
                .collect();
            out.insert(agg_name.clone(), json!({ "buckets": buckets }));
        } else if let Some(terms_spec) = agg_spec.get("terms").and_then(|v| v.as_object()) {
            let field = terms_spec.get("field").and_then(|v| v.as_str()).unwrap_or("");
            let size = terms_spec
                .get("size")
                .and_then(|v| v.as_u64())
                .unwrap_or(10)
                .clamp(1, 500) as usize;
            let norm_field = field.trim_end_matches(".keyword");

            let buckets: Vec<Value> = match norm_field {
                "agent.name" | "agent_name" | "syscheck.path" | "rule.id" | "rule_id" => {
                    let col = match norm_field {
                        "agent.name" | "agent_name" => "agent_name",
                        "syscheck.path" => "syscheck_path",
                        _ => "rule_id",
                    };
                    let mut agg_params = params.to_vec();
                    let limit_idx = push_param(&mut agg_params, SqlValue::Integer(size as i64));
                    let sql = format!(
                        "SELECT {col} AS k, COUNT(*) AS c FROM alerts \
                         WHERE ({where_clause}) AND {col} IS NOT NULL AND {col} != '' \
                         GROUP BY k ORDER BY c DESC, k ASC LIMIT ?{limit_idx}",
                        col = col,
                        where_clause = where_clause,
                        limit_idx = limit_idx
                    );
                    let mut stmt = conn.prepare(&sql)?;
                    let rows = stmt.query_map(rusqlite::params_from_iter(agg_params.iter()), |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                    })?;
                    let mut out_buckets = Vec::new();
                    for row in rows {
                        let (k, c) = row?;
                        out_buckets.push(json!({ "key": k, "doc_count": c.max(0) as u64 }));
                    }
                    out_buckets
                }
                "rule.mitre.id" | "mitre.id" => {
                    let sql = format!(
                        "SELECT mitre_ids_json FROM alerts WHERE ({}) AND mitre_ids_json != '[]'",
                        where_clause
                    );
                    let mut stmt = conn.prepare(&sql)?;
                    let rows = stmt.query_map(rusqlite::params_from_iter(params.iter()), |r| {
                        r.get::<_, String>(0)
                    })?;
                    let mut counts: HashMap<String, u64> = HashMap::new();
                    for row in rows {
                        let mjson = row?;
                        let ids: Vec<String> = serde_json::from_str(&mjson).unwrap_or_default();
                        for m in ids {
                            *counts.entry(m).or_insert(0) += 1;
                        }
                    }
                    let mut pairs: Vec<(String, u64)> = counts.into_iter().collect();
                    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                    pairs.truncate(size);
                    pairs
                        .into_iter()
                        .map(|(k, c)| json!({ "key": k, "doc_count": c }))
                        .collect()
                }
                _ => Vec::new(),
            };
            out.insert(agg_name.clone(), json!({ "buckets": buckets }));
        }
    }

    Ok(out)
}

/// Parse timezone seperti `+08:00`, `-05:00`, `+0800`, atau `Z`/`UTC`.
pub fn parse_tz_offset(tz: &str) -> Option<FixedOffset> {
    let t = tz.trim();
    if t.eq_ignore_ascii_case("z") || t.eq_ignore_ascii_case("utc") {
        return FixedOffset::east_opt(0);
    }
    let sign = match t.as_bytes().first().copied() {
        Some(b'+') => 1,
        Some(b'-') => -1,
        _ => return None,
    };
    let rest = &t[1..];
    let (h_str, m_str) = if let Some((h, m)) = rest.split_once(':') {
        (h, m)
    } else if rest.len() == 4 && rest.as_bytes().iter().all(u8::is_ascii_digit) {
        (&rest[..2], &rest[2..])
    } else {
        return None;
    };
    let h: i32 = h_str.parse().ok()?;
    let m: i32 = m_str.parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    FixedOffset::east_opt(sign * (h * 3600 + m * 60))
}

fn round_utc_datetime(dt: DateTime<Utc>, unit: char, is_upper_bound: bool) -> Option<DateTime<Utc>> {
    match unit {
        'd' => {
            let d = dt.date_naive();
            let naive = if is_upper_bound {
                d.and_hms_milli_opt(23, 59, 59, 999)?
            } else {
                d.and_hms_opt(0, 0, 0)?
            };
            Some(Utc.from_utc_datetime(&naive))
        }
        'h' => {
            let d = dt.date_naive();
            let h = dt.hour();
            let naive = if is_upper_bound {
                d.and_hms_milli_opt(h, 59, 59, 999)?
            } else {
                d.and_hms_opt(h, 0, 0)?
            };
            Some(Utc.from_utc_datetime(&naive))
        }
        'm' => {
            let d = dt.date_naive();
            let naive = if is_upper_bound {
                d.and_hms_milli_opt(dt.hour(), dt.minute(), 59, 999)?
            } else {
                d.and_hms_opt(dt.hour(), dt.minute(), 0)?
            };
            Some(Utc.from_utc_datetime(&naive))
        }
        's' => {
            let d = dt.date_naive();
            let naive = if is_upper_bound {
                d.and_hms_milli_opt(dt.hour(), dt.minute(), dt.second(), 999)?
            } else {
                d.and_hms_opt(dt.hour(), dt.minute(), dt.second())?
            };
            Some(Utc.from_utc_datetime(&naive))
        }
        _ => None,
    }
}

/// Parse waktu OpenSearch: ISO-8601, epoch (detik/ms), `now`, dan `now-90d` / `now-24h/h`.
pub fn parse_opensearch_time(raw: &str, now: DateTime<Utc>, is_upper_bound: bool) -> Option<i64> {
    let v = raw.trim();
    if v.is_empty() {
        return None;
    }
    if v == "now" {
        return Some(now.timestamp_millis());
    }
    if let Some(rest) = v.strip_prefix("now") {
        let (expr, round_unit) = match rest.split_once('/') {
            Some((left, r)) => {
                let ru = r.chars().next()?;
                if r.len() != ru.len_utf8() {
                    return None;
                }
                (left, Some(ru))
            }
            None => (rest, None),
        };
        let target_dt = if expr.is_empty() {
            now
        } else {
            let sign = match expr.as_bytes().first().copied() {
                Some(b'-') => -1i64,
                Some(b'+') => 1i64,
                _ => return None,
            };
            let qty_unit = &expr[1..];
            let unit = qty_unit.chars().last()?;
            let num_str = &qty_unit[..qty_unit.len() - unit.len_utf8()];
            let qty: i64 = num_str.parse().ok()?;
            let signed_qty = sign.checked_mul(qty)?;
            let delta = match unit {
                's' => Duration::try_seconds(signed_qty)?,
                'm' => Duration::try_minutes(signed_qty)?,
                'h' => Duration::try_hours(signed_qty)?,
                'd' => Duration::try_days(signed_qty)?,
                'w' => Duration::try_weeks(signed_qty)?,
                _ => return None,
            };
            now.checked_add_signed(delta)?
        };
        let final_dt = if let Some(ru) = round_unit {
            round_utc_datetime(target_dt, ru, is_upper_bound)?
        } else {
            target_dt
        };
        return Some(final_dt.timestamp_millis());
    }

    if v.len() >= 10 && v.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(n) = v.parse::<i64>() {
            return if v.len() >= 13 { Some(n) } else { n.checked_mul(1000) };
        }
    }

    // Normalisasi offset `+0800` -> `+08:00` menggunakan cek byte ASCII aman (hindari panic boundary UTF-8)
    let mut normalized = v.to_string();
    let nlen = normalized.len();
    if nlen >= 5 {
        let tb = &normalized.as_bytes()[nlen - 5..];
        if (tb[0] == b'+' || tb[0] == b'-') && tb[1..].iter().all(u8::is_ascii_digit) {
            let formatted = format!(
                "{}{}:{}{}",
                tb[0] as char,
                std::str::from_utf8(&tb[1..3]).ok()?,
                "",
                std::str::from_utf8(&tb[3..5]).ok()?
            );
            normalized.replace_range(nlen - 5.., &formatted);
        }
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(&normalized) {
        return Some(dt.timestamp_millis());
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(v, "%Y-%m-%dT%H:%M:%S%.f") {
        return Some(Utc.from_utc_datetime(&naive).timestamp_millis());
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(v, "%Y-%m-%dT%H:%M:%S") {
        return Some(Utc.from_utc_datetime(&naive).timestamp_millis());
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(v, "%Y-%m-%d %H:%M:%S") {
        return Some(Utc.from_utc_datetime(&naive).timestamp_millis());
    }
    if let Ok(date) = NaiveDate::parse_from_str(v, "%Y-%m-%d") {
        let dt = if is_upper_bound {
            date.and_hms_milli_opt(23, 59, 59, 999)?
        } else {
            date.and_hms_opt(0, 0, 0)?
        };
        return Some(Utc.from_utc_datetime(&dt).timestamp_millis());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_plans_use_covering_and_partial_indexes() {
        let store = AlertStore::open_in_memory().unwrap();
        let conn = store.conn.lock().unwrap();

        let explain = |sql: &str| -> String {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {}", sql)).unwrap();
            let rows: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            rows.join(" | ")
        };

        let count_plan = explain(
            "SELECT COUNT(*) FROM alerts WHERE (index_name LIKE 'wazuh-alerts-%' ESCAPE '\\') AND ts_epoch_ms >= 1000 AND ts_epoch_ms <= 2000",
        );
        assert!(
            count_plan.contains("COVERING INDEX idx_alerts_covering"),
            "unexpected count plan: {}",
            count_plan
        );

        let filters_plan = explain(
            "SELECT COALESCE(SUM(CASE WHEN (rule_level >= 12) THEN 1 ELSE 0 END), 0) FROM alerts WHERE (index_name LIKE 'wazuh-alerts-%' ESCAPE '\\') AND ts_epoch_ms >= 1000 AND ts_epoch_ms <= 2000",
        );
        assert!(
            filters_plan.contains("COVERING INDEX idx_alerts_covering"),
            "unexpected filters plan: {}",
            filters_plan
        );

        let dh_plan = explain(
            "SELECT date((ts_epoch_ms + 28800000) / 1000, 'unixepoch') AS day_key, COUNT(*) FROM alerts WHERE (index_name LIKE 'wazuh-alerts-%' ESCAPE '\\') AND ts_epoch_ms >= 1000 AND ts_epoch_ms <= 2000 GROUP BY day_key ORDER BY day_key ASC",
        );
        assert!(
            dh_plan.contains("COVERING INDEX idx_alerts_covering"),
            "unexpected date_histogram plan: {}",
            dh_plan
        );

        let terms_plan = explain(
            "SELECT agent_name AS k, COUNT(*) AS c FROM alerts WHERE (index_name LIKE 'wazuh-alerts-%' ESCAPE '\\') AND ts_epoch_ms >= 1000 AND ts_epoch_ms <= 2000 AND agent_name IS NOT NULL AND agent_name != '' GROUP BY k ORDER BY c DESC, k ASC LIMIT 5",
        );
        assert!(
            terms_plan.contains("COVERING INDEX idx_alerts_covering"),
            "unexpected terms plan: {}",
            terms_plan
        );

        let crit_hits_plan = explain(
            "SELECT index_name, doc_id, source_json FROM alerts WHERE (index_name LIKE 'wazuh-alerts-%' ESCAPE '\\') AND ts_epoch_ms >= 1000 AND ts_epoch_ms <= 2000 AND rule_level >= 12 ORDER BY ts_epoch_ms DESC LIMIT 1000",
        );
        assert!(
            crit_hits_plan.contains("INDEX idx_alerts_covering"),
            "unexpected crit hits plan: {}",
            crit_hits_plan
        );

        let wildcard_plan = explain(
            "SELECT rowid FROM alerts WHERE ts_epoch_ms >= 1000 AND ts_epoch_ms <= 2000 AND (INSTR(LOWER(COALESCE(syscheck_path, '')), 'e2e-') > 0 OR INSTR(LOWER(COALESCE(data_path, '')), 'e2e-') > 0 OR INSTR(LOWER(COALESCE(sha256, '')), 'e2e-') > 0 OR INSTR(LOWER(COALESCE(url, '')), 'e2e-') > 0 OR INSTR(LOWER(COALESCE(agent_name, '')), 'e2e-') > 0 OR INSTR(LOWER(COALESCE(rule_desc, '')), 'e2e-') > 0) ORDER BY ts_epoch_ms DESC LIMIT 2001",
        );
        assert!(
            wildcard_plan.contains("COVERING INDEX idx_alerts_covering"),
            "unexpected wildcard plan: {}",
            wildcard_plan
        );

        let mitre_plan = explain(
            "SELECT mitre_ids_json, rule_id, rule_level, rule_desc, ts_iso, agent_id, agent_name FROM alerts WHERE mitre_ids_json != '[]' ORDER BY ts_epoch_ms DESC",
        );
        assert!(
            mitre_plan.contains("COVERING INDEX idx_alerts_mitre_partial"),
            "unexpected mitre plan: {}",
            mitre_plan
        );
    }

    #[test]
    fn legacy_covering_index_migrates_doc_count_tracks_and_timeout_aborts() {
        let dir = std::env::temp_dir().join(format!(
            "soar-indexer-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");

        // Buat DB bergaya lama dengan idx_alerts_covering tanpa rule_desc
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "
                CREATE TABLE alerts (
                    rowid INTEGER PRIMARY KEY AUTOINCREMENT,
                    doc_id TEXT NOT NULL,
                    index_name TEXT NOT NULL,
                    ts_epoch_ms INTEGER NOT NULL,
                    ts_iso TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    rule_level INTEGER NOT NULL,
                    rule_desc TEXT NOT NULL,
                    syscheck_path TEXT,
                    data_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    url TEXT NOT NULL,
                    mitre_ids_json TEXT NOT NULL,
                    searchable_text TEXT NOT NULL,
                    source_json TEXT NOT NULL,
                    UNIQUE(index_name, doc_id)
                );
                CREATE INDEX idx_alerts_covering ON alerts(ts_epoch_ms DESC, index_name, rule_level, agent_id, agent_name, syscheck_path, rule_id);
                ",
            )
            .unwrap();
        }

        let store = AlertStore::open(&db_path).unwrap();
        assert_eq!(store.count_docs().unwrap(), 0);

        // Pastikan idx_alerts_covering sudah bermigrasi menyertakan rule_desc
        {
            let conn = store.conn.lock().unwrap();
            let mut stmt = conn.prepare("PRAGMA index_info('idx_alerts_covering')").unwrap();
            let cols: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(2))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(cols.iter().any(|c| c == "rule_desc"), "cols: {:?}", cols);
        }

        // Test doc_count tracking pada index, update, conflict, dan prune
        let make_doc = |id: &str, ts: &str, desc: &str| IngestDoc {
            id: id.into(),
            index_name: "wazuh-alerts-4.x-2026.12.04".into(),
            body: json!({
                "@timestamp": ts,
                "rule": { "id": "100001", "level": 7, "description": desc },
                "agent": { "id": "003", "name": "e2e-check" },
                "data": { "path": "/tmp/e2e-file" }
            }),
        };
        let now_ts = Utc::now().to_rfc3339();
        let old_ts = "2020-01-01T00:00:00Z";
        store.index_doc(make_doc("d1", &now_ts, "first alert")).unwrap();
        store.index_doc(make_doc("d1", &now_ts, "updated alert")).unwrap();
        let bulk = store
            .bulk_index(vec![
                BulkOp {
                    action: BulkActionKind::Create,
                    doc: make_doc("d1", &now_ts, "conflict"),
                },
                BulkOp {
                    action: BulkActionKind::Create,
                    doc: make_doc("d2", &old_ts, "old e2e-drop"),
                },
            ])
            .unwrap();
        assert!(bulk[0].1.is_err());
        assert!(bulk[1].1.is_ok());
        assert_eq!(store.count_docs().unwrap(), 2);
        assert_eq!(store.exact_count_docs().unwrap(), 2);

        // Pencarian wildcard via read_conn melihat hasil & fast-path bekerja akurat
        let outcome = store
            .search(
                None,
                &json!({
                    "size": 10,
                    "query": {
                        "bool": {
                            "should": [
                                { "wildcard": { "rule.description": { "value": "*e2e-drop*", "case_insensitive": true } } },
                                { "wildcard": { "data.path": { "value": "*e2e-drop*", "case_insensitive": true } } }
                            ],
                            "minimum_should_match": 1
                        }
                    },
                    "aggs": {
                        "severity": {
                            "filters": { "filters": { "HIGH": { "range": { "rule.level": { "gte": 7, "lt": 12 } } } } }
                        }
                    }
                }),
            )
            .unwrap();
        assert_eq!(outcome.total_hits, 1);
        assert_eq!(outcome.hits.len(), 1);
        assert_eq!(outcome.aggregations["severity"]["buckets"]["HIGH"]["doc_count"], 1);

        let pruned = store.prune_older_than_days(90).unwrap();
        assert_eq!(pruned, 1);
        assert_eq!(store.count_docs().unwrap(), 1);
        assert_eq!(store.exact_count_docs().unwrap(), 1);

        // Test query timeout / progress_handler membatalkan tanpa meninggalkan handler kotor
        let filler: Vec<BulkOp> = (0..2200)
            .map(|i| BulkOp {
                action: BulkActionKind::Index,
                doc: make_doc(&format!("bulk-{}", i), &now_ts, "filler event for progress handler"),
            })
            .collect();
        store.bulk_index(filler).unwrap();
        let timed_out_store = store.clone().with_query_timeout(std::time::Duration::from_nanos(1));
        let err = timed_out_store
            .search(
                None,
                &json!({
                    "size": 10,
                    "query": { "wildcard": { "rule.description": { "value": "*filler*", "case_insensitive": true } } }
                }),
            )
            .unwrap_err();
        assert!(
            err.downcast_ref::<QueryTimeoutError>().is_some(),
            "expected QueryTimeoutError, got: {:?}",
            err
        );

        // Pastikan progress_handler sudah dibersihkan saat guard drop sehingga query normal sukses
        let ok_after = store
            .search(
                None,
                &json!({
                    "size": 5,
                    "query": { "wildcard": { "rule.description": { "value": "*filler*", "case_insensitive": true } } }
                }),
            )
            .unwrap();
        assert_eq!(ok_after.total_hits, 2200);

        // Test keyset pagination via search_after across >1000 documents without duplicates or skips
        let page1 = store
            .search(
                None,
                &json!({
                    "size": 1000,
                    "sort": [{ "@timestamp": { "order": "desc" } }],
                    "query": { "match_all": {} }
                }),
            )
            .unwrap();
        assert_eq!(page1.hits.len(), 1000);
        let cursor1 = page1.hits.last().unwrap()["sort"].clone();
        let page2 = store
            .search(
                None,
                &json!({
                    "size": 1000,
                    "sort": [{ "@timestamp": { "order": "desc" } }],
                    "search_after": cursor1,
                    "query": { "match_all": {} }
                }),
            )
            .unwrap();
        assert_eq!(page2.hits.len(), 1000);
        let cursor2 = page2.hits.last().unwrap()["sort"].clone();
        let page3 = store
            .search(
                None,
                &json!({
                    "size": 1000,
                    "sort": [{ "@timestamp": { "order": "desc" } }],
                    "search_after": cursor2,
                    "query": { "match_all": {} }
                }),
            )
            .unwrap();
        assert_eq!(page3.hits.len(), 201);
        let seen_ids: std::collections::HashSet<String> = page1
            .hits
            .iter()
            .chain(page2.hits.iter())
            .chain(page3.hits.iter())
            .filter_map(|h| h.get("_id").and_then(|v| v.as_str()).map(str::to_string))
            .collect();
        assert_eq!(seen_ids.len(), 2201);

        drop(timed_out_store);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compile_query_rejects_excessive_nesting_depth_and_sql_params() {
        let now = Utc::now();

        // Build deeply nested bool query exceeding MAX_QUERY_DEPTH (16)
        let mut deep = json!({ "term": { "agent.id": "001" } });
        for _ in 0..20 {
            deep = json!({ "bool": { "must": [deep] } });
        }
        let mut params = Vec::new();
        let depth_err = compile_query(&deep, &mut params, now).unwrap_err();
        assert!(
            depth_err.to_string().contains("kedalaman query"),
            "unexpected error: {depth_err}"
        );

        // Shallow nested query (depth 5) still succeeds
        let mut ok_nested = json!({ "term": { "agent.id": "001" } });
        for _ in 0..5 {
            ok_nested = json!({ "bool": { "must": [ok_nested] } });
        }
        let mut ok_params = Vec::new();
        assert!(compile_query(&ok_nested, &mut ok_params, now).is_ok());

        // Excessive SQL parameters (> MAX_SQL_PARAMS = 1000) must fail cleanly
        let many_ids: Vec<Value> = (0..1050).map(|i| json!(format!("agent-{i}"))).collect();
        let wide_query = json!({ "terms": { "agent.id": many_ids } });
        let mut wide_params = Vec::new();
        let param_err = compile_query(&wide_query, &mut wide_params, now).unwrap_err();
        assert!(
            param_err.to_string().contains("parameter query"),
            "unexpected error: {param_err}"
        );
    }

    #[test]
    fn date_histogram_caps_extreme_gap_fill_span() {
        let dir = std::env::temp_dir().join(format!(
            "soar-indexer-hist-cap-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("alerts.sqlite");
        let store = AlertStore::open(&db_path).unwrap();

        let make_doc = |id: &str, ts: &str| IngestDoc {
            id: id.into(),
            index_name: "wazuh-alerts-4.x-2026.12.04".into(),
            body: json!({
                "@timestamp": ts,
                "rule": { "id": "100001", "level": 7, "description": "span test" },
                "agent": { "id": "001", "name": "host-1" }
            }),
        };

        // Adversarial 129-year span (> 3660 days) must NOT gap-fill tens of thousands of days
        store
            .index_doc(make_doc("old", "1970-01-01T00:00:00Z"))
            .unwrap();
        store
            .index_doc(make_doc("future", "2099-01-01T00:00:00Z"))
            .unwrap();

        let outcome = store
            .search(
                None,
                &json!({
                    "size": 0,
                    "query": { "match_all": {} },
                    "aggs": {
                        "per_day": {
                            "date_histogram": {
                                "field": "@timestamp",
                                "calendar_interval": "day",
                                "min_doc_count": 0
                            }
                        }
                    }
                }),
            )
            .unwrap();
        let buckets = outcome.aggregations["per_day"]["buckets"]
            .as_array()
            .unwrap();
        assert_eq!(
            buckets.len(),
            2,
            "extreme >10y span must skip gap-fill and return only actual buckets"
        );

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
