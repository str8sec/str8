//! SQLite WAL-mode storage backend for lightweight single-node self-host deployments.

use crate::audit::{canonical_detail_string, compute_entry_hash, verify_chain, GENESIS_HASH};
use crate::models::{
    clean_str, valid_agent_id, valid_hash, validate_command, AckCommandReq, AgentHeartbeatReq,
    AgentSummary, AlertLogStats, AuditEntry, AuditVerifyResult, CommandRecord, DecisionRecord,
    DecisionStats, EventRecord, FleetMetricsSnapshot, IngestEventReq, QueueCommandReq,
    RegisterDecisionReq, ResolveDecisionReq, ResolveDecisionResp, AGENT_ONLINE_WINDOW_SECS,
    DECISION_ACTIONS, DECISION_ID_LEN, DEFAULT_DEADLINE_SECS, MAX_DEADLINE_SECS, MAX_HASH_LEN,
    MAX_STR_LEN, MIN_DEADLINE_SECS, MIN_PREFIX_LEN,
};
use crate::store::{StoreError, SQLITE_INIT_SQL};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
    decision_ttl_secs: i64,
}

impl SqliteStore {
    pub fn open(path: &str, decision_ttl_secs: i64) -> Result<Self> {
        let conn = if path == ":memory:" {
            Connection::open_in_memory()?
        } else {
            if let Some(parent) = Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .with_context(|| format!("failed to create db dir {}", parent.display()))?;
                }
            }
            Connection::open(path).with_context(|| format!("failed to open sqlite db {path}"))?
        };
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;",
        )?;
        conn.execute_batch(SQLITE_INIT_SQL)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            decision_ttl_secs: decision_ttl_secs.max(60),
        })
    }

    fn now_ts() -> (f64, String) {
        let now: DateTime<Utc> = Utc::now();
        let ts = now.timestamp() as f64 + (now.timestamp_subsec_millis() as f64 / 1000.0);
        let iso = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        (ts, iso)
    }

    fn decision_key(agent_id: &str, hash: &str, filepath: &str) -> String {
        if !filepath.is_empty() && !hash.starts_with("chain:") {
            format!("{agent_id}:{hash}:{filepath}")
        } else {
            format!("{agent_id}:{hash}")
        }
    }

    fn decision_did(dkey: &str) -> String {
        let digest = hex::encode(Sha256::digest(dkey.as_bytes()));
        digest.chars().take(DECISION_ID_LEN).collect()
    }

    fn gen_id(prefix: &str, seed: &str) -> String {
        let (ts, _) = Self::now_ts();
        let mut h = Sha256::new();
        h.update(prefix.as_bytes());
        h.update(seed.as_bytes());
        h.update(ts.to_be_bytes());
        let hex_str = hex::encode(h.finalize());
        format!("{prefix}-{}", &hex_str[..16])
    }

    fn prune_and_expire_locked(conn: &Connection, now: f64, now_iso: &str, ttl: i64) -> Result<()> {
        let drop_cutoff = now - (ttl as f64 * 4.0);
        conn.execute(
            "DELETE FROM hitl_decisions WHERE created_ts < ?1",
            params![drop_cutoff],
        )?;

        let expire_cutoff = now - (ttl as f64);
        let mut stmt = conn.prepare(
            "SELECT dkey, did, hash, agent_id, filepath FROM hitl_decisions
             WHERE created_ts < ?1 AND status IN ('pending', 'escalated')",
        )?;
        let expired_rows: Vec<(String, String, String, String, String)> = stmt
            .query_map(params![expire_cutoff], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        for (dkey, did, hash, agent_id, filepath) in expired_rows {
            conn.execute(
                "UPDATE hitl_decisions
                 SET status = 'expired', expired_ts = ?1, expired_at = ?2
                 WHERE dkey = ?3",
                params![now, now_iso, dkey],
            )?;
            let audit_payload = json!({
                "key": dkey,
                "did": did,
                "hash": hash,
                "agent_id": agent_id,
                "filepath": filepath,
                "status": "expired",
                "expired_ts": now,
                "expired_at": now_iso,
            });
            conn.execute(
                "INSERT INTO hitl_decision_audit (created_at, hash, did, status, payload_json)
                 VALUES (?1, ?2, ?3, 'expired', ?4)",
                params![now_iso, hash, did, audit_payload.to_string()],
            )?;
        }
        Ok(())
    }

    fn load_all_decisions_locked(conn: &Connection) -> Result<Vec<DecisionRecord>> {
        let mut stmt = conn.prepare(
            "SELECT dkey, did, hash, hitl, agent_id, agent_name, filepath, filename,
                    severity, tier, action_kind, title, workflow, status,
                    action, resolved_by, note, dst, created_ts, created_at,
                    deadline_secs, deadline_ts, escalated_ts, escalated_at,
                    resolved_ts, resolved_at, expired_ts, expired_at, response_secs
             FROM hitl_decisions
             ORDER BY created_ts ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(DecisionRecord {
                    key: r.get(0)?,
                    did: r.get(1)?,
                    hash: r.get(2)?,
                    hitl: r.get::<_, i64>(3)? != 0,
                    agent_id: r.get(4)?,
                    agent_name: r.get(5)?,
                    filepath: r.get(6)?,
                    filename: r.get(7)?,
                    severity: r.get(8)?,
                    tier: r.get(9)?,
                    action_kind: r.get(10)?,
                    title: r.get(11)?,
                    workflow: r.get(12)?,
                    status: r.get(13)?,
                    action: r.get(14)?,
                    by: r.get(15)?,
                    note: r.get(16)?,
                    dst: r.get::<_, i64>(17)? != 0,
                    created_ts: r.get(18)?,
                    created_at: r.get(19)?,
                    deadline_secs: r.get(20)?,
                    deadline_ts: r.get(21)?,
                    escalated_ts: r.get(22)?,
                    escalated_at: r.get(23)?,
                    resolved_ts: r.get(24)?,
                    resolved_at: r.get(25)?,
                    expired_ts: r.get(26)?,
                    expired_at: r.get(27)?,
                    response_secs: r.get(28)?,
                    age_secs: None,
                    overdue_secs: None,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn lookup_decision(
        decisions: &[DecisionRecord],
        key: &str,
        agent_id: &str,
    ) -> std::result::Result<DecisionRecord, StoreError> {
        if !agent_id.is_empty() {
            let copies: Vec<&DecisionRecord> = decisions
                .iter()
                .filter(|r| r.agent_id == agent_id && r.hash == key)
                .collect();
            let open: Vec<&DecisionRecord> = copies
                .iter()
                .copied()
                .filter(|r| r.status == "pending" || r.status == "escalated")
                .collect();
            if open.len() > 1 {
                return Err(StoreError::BadRequest("ambiguous decision id".into()));
            }
            if let Some(found) = open.last().or_else(|| copies.last()) {
                return Ok((*found).clone());
            }
        }
        if let Some(found) = decisions.iter().find(|r| r.key == key) {
            return Ok(found.clone());
        }
        let exact_did: Vec<&DecisionRecord> =
            decisions.iter().filter(|r| r.did == key).collect();
        if exact_did.len() == 1 {
            return Ok(exact_did[0].clone());
        }
        if exact_did.len() > 1 {
            return Err(StoreError::BadRequest("ambiguous decision id".into()));
        }
        let exact_hash: Vec<&DecisionRecord> =
            decisions.iter().filter(|r| r.hash == key).collect();
        if exact_hash.len() == 1 {
            return Ok(exact_hash[0].clone());
        }
        if exact_hash.len() > 1 {
            return Err(StoreError::BadRequest("ambiguous decision id".into()));
        }
        if key.len() < MIN_PREFIX_LEN {
            return Err(StoreError::NotFound("hash not registered".into()));
        }
        let prefix_matches: Vec<&DecisionRecord> = decisions
            .iter()
            .filter(|r| {
                r.key.starts_with(key) || r.hash.starts_with(key) || r.did.starts_with(key)
            })
            .collect();
        if prefix_matches.len() == 1 {
            return Ok(prefix_matches[0].clone());
        }
        if prefix_matches.len() > 1 {
            return Err(StoreError::BadRequest("ambiguous decision id".into()));
        }
        Err(StoreError::NotFound("hash not registered".into()))
    }

    pub fn append_alerts(&self, records: &[Value]) -> Result<usize> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let (_, now_iso) = Self::now_ts();
        let tx = conn.unchecked_transaction()?;
        for rec in records {
            let ts = rec
                .get("ts")
                .and_then(|v| v.as_str())
                .unwrap_or(&now_iso);
            let sev = rec
                .get("severity")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let wf = rec
                .get("workflow")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            tx.execute(
                "INSERT INTO alerts (ts, severity, workflow, payload_json) VALUES (?1, ?2, ?3, ?4)",
                params![ts, sev, wf, rec.to_string()],
            )?;
        }
        tx.commit()?;
        Ok(records.len())
    }

    pub fn list_alerts(&self, limit: usize) -> Result<Vec<Value>> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let safe_limit = limit.clamp(1, 1000) as i64;
        let mut stmt = conn.prepare(
            "SELECT payload_json FROM alerts ORDER BY id DESC LIMIT ?1",
        )?;
        let mut items: Vec<Value> = stmt
            .query_map(params![safe_limit], |r| r.get::<_, String>(0))?
            .filter_map(|r| r.ok())
            .filter_map(|raw| serde_json::from_str::<Value>(&raw).ok())
            .collect();
        items.reverse();
        Ok(items)
    }

    pub fn alert_stats(&self) -> Result<AlertLogStats> {
        let alerts = self.list_alerts(10_000)?;
        let mut by_severity = BTreeMap::new();
        let mut by_workflow = BTreeMap::new();
        let mut last_ts = None;
        for item in &alerts {
            if let Some(sev) = item.get("severity").and_then(|v| v.as_str()) {
                if !sev.is_empty() {
                    *by_severity.entry(sev.to_string()).or_insert(0) += 1;
                }
            }
            if let Some(wf) = item.get("workflow").and_then(|v| v.as_str()) {
                if !wf.is_empty() {
                    *by_workflow.entry(wf.to_string()).or_insert(0) += 1;
                }
            }
            if let Some(ts) = item.get("ts").and_then(|v| v.as_str()) {
                last_ts = Some(ts.to_string());
            }
        }
        let decisions = self.decision_stats()?;
        Ok(AlertLogStats {
            total: alerts.len(),
            by_severity,
            by_workflow,
            last_ts,
            backend: "sqlite".to_string(),
            decisions,
        })
    }

    pub fn register_decision(
        &self,
        req: &RegisterDecisionReq,
    ) -> std::result::Result<DecisionRecord, StoreError> {
        let hash = clean_str(req.hash.as_deref(), MAX_HASH_LEN).to_lowercase();
        if !valid_hash(&hash) {
            return Err(StoreError::BadRequest("invalid hash".into()));
        }
        let agent_id = clean_str(req.agent_id.as_deref(), 64);
        if !valid_agent_id(&agent_id) {
            return Err(StoreError::BadRequest("invalid agent_id".into()));
        }
        let filepath = clean_str(req.filepath.as_deref(), MAX_STR_LEN);
        if filepath.is_empty() {
            return Err(StoreError::BadRequest(
                "filepath is required (it is the target of the review action)".into(),
            ));
        }
        let severity = clean_str(req.severity.as_deref(), 32).to_uppercase();
        let hitl = req.hitl && severity != "INFO";
        let deadline_secs = if hitl {
            req.deadline_secs
                .unwrap_or(DEFAULT_DEADLINE_SECS)
                .clamp(MIN_DEADLINE_SECS, MAX_DEADLINE_SECS)
        } else {
            0
        };
        let dkey = Self::decision_key(&agent_id, &hash, &filepath);
        let (now, now_iso) = Self::now_ts();

        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        Self::prune_and_expire_locked(&conn, now, &now_iso, self.decision_ttl_secs)?;

        let prev: Option<DecisionRecord> = Self::load_all_decisions_locked(&conn)?
            .into_iter()
            .find(|r| r.key == dkey);

        let same_open = prev
            .as_ref()
            .map(|p| {
                p.filepath == filepath
                    && p.agent_id == agent_id
                    && (p.status == "pending" || p.status == "escalated")
            })
            .unwrap_or(false);
        let created_ts = if same_open {
            prev.as_ref().unwrap().created_ts
        } else {
            now
        };
        let created_at = if same_open {
            prev.as_ref().unwrap().created_at.clone()
        } else {
            now_iso.clone()
        };
        let keep_escalated =
            same_open && prev.as_ref().map(|p| p.status == "escalated").unwrap_or(false);
        let did = prev
            .as_ref()
            .map(|p| p.did.clone())
            .unwrap_or_else(|| Self::decision_did(&dkey));

        let pick = |val: Option<&str>, max_len: usize, fallback: Option<&str>| -> String {
            let cleaned = clean_str(val, max_len);
            if !cleaned.is_empty() {
                cleaned
            } else {
                fallback.unwrap_or("").to_string()
            }
        };

        let status = if hitl {
            if keep_escalated {
                "escalated"
            } else {
                "pending"
            }
        } else {
            "observed"
        }
        .to_string();

        let rec = DecisionRecord {
            key: dkey.clone(),
            did: did.clone(),
            hash,
            hitl,
            agent_id,
            agent_name: pick(
                req.agent_name.as_deref(),
                128,
                prev.as_ref().map(|p| p.agent_name.as_str()),
            ),
            filepath,
            filename: pick(
                req.filename.as_deref(),
                512,
                prev.as_ref().map(|p| p.filename.as_str()),
            ),
            severity: if !severity.is_empty() {
                severity
            } else {
                prev.as_ref().map(|p| p.severity.clone()).unwrap_or_default()
            },
            tier: pick(
                req.tier.as_deref(),
                32,
                prev.as_ref().map(|p| p.tier.as_str()),
            ),
            action_kind: pick(
                req.action_kind.as_deref(),
                32,
                prev.as_ref().map(|p| p.action_kind.as_str()),
            ),
            title: pick(
                req.title.as_deref(),
                256,
                prev.as_ref().map(|p| p.title.as_str()),
            ),
            workflow: pick(
                req.workflow.as_deref(),
                64,
                prev.as_ref().map(|p| p.workflow.as_str()),
            ),
            status,
            action: None,
            by: None,
            note: None,
            dst: false,
            created_ts,
            created_at,
            deadline_secs,
            deadline_ts: if deadline_secs > 0 {
                Some(created_ts + deadline_secs as f64)
            } else {
                None
            },
            escalated_ts: if keep_escalated {
                prev.as_ref().and_then(|p| p.escalated_ts)
            } else {
                None
            },
            escalated_at: if keep_escalated {
                prev.as_ref().and_then(|p| p.escalated_at.clone())
            } else {
                None
            },
            resolved_ts: None,
            resolved_at: None,
            expired_ts: None,
            expired_at: None,
            response_secs: None,
            age_secs: None,
            overdue_secs: None,
        };

        conn.execute(
            "INSERT INTO hitl_decisions (
                dkey, did, hash, agent_id, agent_name, filepath, filename,
                severity, tier, action_kind, title, workflow, hitl, status,
                action, resolved_by, note, dst, created_ts, created_at,
                deadline_secs, deadline_ts, escalated_ts, escalated_at,
                resolved_ts, resolved_at, expired_ts, expired_at, response_secs
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                NULL, NULL, NULL, 0, ?15, ?16,
                ?17, ?18, ?19, ?20,
                NULL, NULL, NULL, NULL, NULL
             )
             ON CONFLICT(dkey) DO UPDATE SET
                agent_name = excluded.agent_name,
                filename = excluded.filename,
                severity = excluded.severity,
                tier = excluded.tier,
                action_kind = excluded.action_kind,
                title = excluded.title,
                workflow = excluded.workflow,
                hitl = excluded.hitl,
                status = excluded.status,
                created_ts = excluded.created_ts,
                created_at = excluded.created_at,
                deadline_secs = excluded.deadline_secs,
                deadline_ts = excluded.deadline_ts,
                escalated_ts = excluded.escalated_ts,
                escalated_at = excluded.escalated_at,
                resolved_ts = NULL,
                resolved_at = NULL",
            params![
                rec.key,
                rec.did,
                rec.hash,
                rec.agent_id,
                rec.agent_name,
                rec.filepath,
                rec.filename,
                rec.severity,
                rec.tier,
                rec.action_kind,
                rec.title,
                rec.workflow,
                if rec.hitl { 1 } else { 0 },
                rec.status,
                rec.created_ts,
                rec.created_at,
                rec.deadline_secs,
                rec.deadline_ts,
                rec.escalated_ts,
                rec.escalated_at,
            ],
        )
        .map_err(|e| StoreError::Internal(e.into()))?;

        Ok(rec)
    }

    pub fn list_pending_decisions(
        &self,
        overdue_only: bool,
        include_all: bool,
        limit: usize,
    ) -> Result<Vec<DecisionRecord>> {
        let (now, now_iso) = Self::now_ts();
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        Self::prune_and_expire_locked(&conn, now, &now_iso, self.decision_ttl_secs)?;
        let items = Self::load_all_decisions_locked(&conn)?;

        let mut out = Vec::new();
        for mut rec in items {
            let is_hitl = rec.hitl && rec.severity.to_uppercase() != "INFO";
            if !include_all
                && (!is_hitl || (rec.status != "pending" && rec.status != "escalated"))
            {
                continue;
            }
            if overdue_only {
                if rec.status != "pending" || !is_hitl {
                    continue;
                }
                let Some(dl) = rec.deadline_ts else {
                    continue;
                };
                if dl > now {
                    continue;
                }
            }
            rec.age_secs = Some((now - rec.created_ts).max(0.0) as i64);
            let dl = rec.deadline_ts.unwrap_or(now);
            rec.overdue_secs = Some((now - dl).max(0.0) as i64);
            out.push(rec);
        }
        out.truncate(limit.clamp(1, 1000));
        Ok(out)
    }

    pub fn resolve_decision(
        &self,
        req: &ResolveDecisionReq,
    ) -> std::result::Result<ResolveDecisionResp, StoreError> {
        let key = clean_str(req.did.as_deref().or(req.hash.as_deref()), MAX_HASH_LEN)
            .to_lowercase();
        let agent_id = clean_str(req.agent_id.as_deref(), 64);
        let action = clean_str(req.action.as_deref(), 32).to_lowercase();
        let by = {
            let b = clean_str(req.by.as_deref(), 128);
            if b.is_empty() {
                "analyst".to_string()
            } else {
                b
            }
        };
        if !valid_hash(&key) || !DECISION_ACTIONS.contains(&action.as_str()) {
            return Err(StoreError::BadRequest("invalid hash or action".into()));
        }

        let (now, now_iso) = Self::now_ts();
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        Self::prune_and_expire_locked(&conn, now, &now_iso, self.decision_ttl_secs)?;
        let all = Self::load_all_decisions_locked(&conn)?;
        let rec = Self::lookup_decision(&all, &key, &agent_id)?;

        if rec.status == "expired" {
            return Err(StoreError::BadRequest("the review has expired".into()));
        }
        if rec.status == "resolved" {
            return Ok(ResolveDecisionResp {
                ok: true,
                found: true,
                duplicate: true,
                hash: Some(rec.hash),
                did: Some(rec.did),
                filepath: rec.filepath,
                agent_id: rec.agent_id,
                severity: rec.severity,
                tier: None,
                action: None,
                by: None,
                response_secs: None,
            });
        }

        let mut targets = vec![rec.clone()];
        if action == "false_positive" {
            for other in &all {
                if other.key != rec.key
                    && other.agent_id == rec.agent_id
                    && other.hash == rec.hash
                    && (other.status == "pending" || other.status == "escalated")
                {
                    targets.push(other.clone());
                }
            }
        }

        let note = clean_str(req.note.as_deref(), 512);
        let mut primary_resp_secs = 0i64;
        for item in &targets {
            let resp_secs = (now - item.created_ts).max(0.0) as i64;
            if item.key == rec.key {
                primary_resp_secs = resp_secs;
            }
            conn.execute(
                "UPDATE hitl_decisions
                 SET status = 'resolved', action = ?1, resolved_by = ?2, note = ?3,
                     dst = ?4, resolved_ts = ?5, resolved_at = ?6, response_secs = ?7
                 WHERE dkey = ?8",
                params![
                    action,
                    by,
                    note,
                    if req.dst { 1 } else { 0 },
                    now,
                    now_iso,
                    resp_secs,
                    item.key,
                ],
            )
            .map_err(|e| StoreError::Internal(e.into()))?;

            let audit_payload = json!({
                "key": item.key,
                "did": item.did,
                "hash": item.hash,
                "agent_id": item.agent_id,
                "filepath": item.filepath,
                "status": "resolved",
                "action": action,
                "by": by,
                "note": note,
                "resolved_ts": now,
                "resolved_at": now_iso,
                "response_secs": resp_secs,
                "dst": req.dst,
            });
            conn.execute(
                "INSERT INTO hitl_decision_audit (created_at, hash, did, status, payload_json)
                 VALUES (?1, ?2, ?3, 'resolved', ?4)",
                params![now_iso, item.hash, item.did, audit_payload.to_string()],
            )
            .map_err(|e| StoreError::Internal(e.into()))?;
        }

        Ok(ResolveDecisionResp {
            ok: true,
            found: true,
            duplicate: false,
            hash: Some(rec.hash),
            did: Some(rec.did),
            filepath: rec.filepath,
            agent_id: rec.agent_id,
            severity: rec.severity,
            tier: Some(rec.tier),
            action: Some(action),
            by: Some(by),
            response_secs: Some(primary_resp_secs),
        })
    }

    pub fn escalate_decision(&self, key: &str, agent_id: &str) -> Result<Option<DecisionRecord>> {
        let (now, now_iso) = Self::now_ts();
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        Self::prune_and_expire_locked(&conn, now, &now_iso, self.decision_ttl_secs)?;
        let all = Self::load_all_decisions_locked(&conn)?;
        let Ok(mut rec) = Self::lookup_decision(&all, key, agent_id) else {
            return Ok(None);
        };
        if rec.status != "pending" {
            return Ok(None);
        }
        rec.status = "escalated".to_string();
        rec.escalated_ts = Some(now);
        rec.escalated_at = Some(now_iso.clone());
        conn.execute(
            "UPDATE hitl_decisions
             SET status = 'escalated', escalated_ts = ?1, escalated_at = ?2
             WHERE dkey = ?3",
            params![now, now_iso, rec.key],
        )?;
        let audit_payload = serde_json::to_string(&rec)?;
        conn.execute(
            "INSERT INTO hitl_decision_audit (created_at, hash, did, status, payload_json)
             VALUES (?1, ?2, ?3, 'escalated', ?4)",
            params![now_iso, rec.hash, rec.did, audit_payload],
        )?;
        Ok(Some(rec))
    }

    pub fn decision_stats(&self) -> Result<DecisionStats> {
        let (now, now_iso) = Self::now_ts();
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        Self::prune_and_expire_locked(&conn, now, &now_iso, self.decision_ttl_secs)?;
        let items = Self::load_all_decisions_locked(&conn)?;

        let mut by_status = BTreeMap::new();
        let mut by_action = BTreeMap::new();
        let mut by_tier = BTreeMap::new();
        let mut responses = Vec::new();
        let mut hitl_responses = Vec::new();
        let mut hitl_count = 0usize;

        for r in &items {
            *by_status.entry(r.status.clone()).or_insert(0) += 1;
            if !r.tier.is_empty() {
                *by_tier.entry(r.tier.clone()).or_insert(0) += 1;
            }
            if r.hitl {
                hitl_count += 1;
            }
            if r.status == "resolved" {
                if let Some(act) = &r.action {
                    *by_action.entry(act.clone()).or_insert(0) += 1;
                }
                if let Some(secs) = r.response_secs {
                    responses.push(secs);
                    if r.hitl {
                        hitl_responses.push(secs);
                    }
                }
            }
        }

        let mean = |xs: &[i64]| -> Option<f64> {
            if xs.is_empty() {
                None
            } else {
                let sum: i64 = xs.iter().sum();
                Some(((sum as f64 / xs.len() as f64) * 10.0).round() / 10.0)
            }
        };

        Ok(DecisionStats {
            total: items.len(),
            by_status,
            by_action,
            by_tier,
            hitl: hitl_count,
            auto: items.len().saturating_sub(hitl_count),
            mean_response_secs: mean(&responses),
            min_response_secs: responses.iter().copied().min(),
            max_response_secs: responses.iter().copied().max(),
            hitl_response_secs: mean(&hitl_responses),
            deadline_secs_default: DEFAULT_DEADLINE_SECS,
            ttl_secs: self.decision_ttl_secs,
        })
    }

    pub fn list_decision_audit(
        &self,
        hash_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let safe_limit = limit.clamp(1, 1000) as i64;
        let mut out = Vec::new();
        if let Some(h) = hash_filter.filter(|s| !s.is_empty()) {
            let mut stmt = conn.prepare(
                "SELECT payload_json FROM hitl_decision_audit
                 WHERE hash = ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            for raw in stmt
                .query_map(params![h.to_lowercase(), safe_limit], |r| {
                    r.get::<_, String>(0)
                })?
                .flatten()
            {
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    out.push(val);
                }
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT payload_json FROM hitl_decision_audit ORDER BY id DESC LIMIT ?1",
            )?;
            for raw in stmt
                .query_map(params![safe_limit], |r| r.get::<_, String>(0))?
                .flatten()
            {
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    out.push(val);
                }
            }
        }
        out.reverse();
        Ok(out)
    }

    pub fn upsert_heartbeat(&self, req: &AgentHeartbeatReq) -> Result<AgentSummary> {
        let (now, now_iso) = Self::now_ts();
        let meta = if req.meta.is_null() {
            json!({})
        } else {
            req.meta.clone()
        };
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "INSERT INTO fleet_agents (
                agent_id, hostname, ip, os, version, cpu_pct, mem_pct, disk_pct,
                ebpf_active, last_seen_ts, last_seen_at, meta_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(agent_id) DO UPDATE SET
                hostname = excluded.hostname,
                ip = excluded.ip,
                os = excluded.os,
                version = excluded.version,
                cpu_pct = excluded.cpu_pct,
                mem_pct = excluded.mem_pct,
                disk_pct = excluded.disk_pct,
                ebpf_active = excluded.ebpf_active,
                last_seen_ts = excluded.last_seen_ts,
                last_seen_at = excluded.last_seen_at,
                meta_json = excluded.meta_json",
            params![
                req.agent_id,
                req.hostname,
                req.ip,
                req.os,
                req.version,
                req.cpu_pct,
                req.mem_pct,
                req.disk_pct,
                if req.ebpf_active { 1 } else { 0 },
                now,
                now_iso,
                meta.to_string(),
            ],
        )?;
        Ok(AgentSummary {
            agent_id: req.agent_id.clone(),
            hostname: req.hostname.clone(),
            ip: req.ip.clone(),
            os: req.os.clone(),
            version: req.version.clone(),
            cpu_pct: req.cpu_pct,
            mem_pct: req.mem_pct,
            disk_pct: req.disk_pct,
            ebpf_active: req.ebpf_active,
            status: "online".to_string(),
            last_seen_ts: now,
            last_seen_at: now_iso,
            meta,
        })
    }

    pub fn list_agents(&self) -> Result<Vec<AgentSummary>> {
        let (now, _) = Self::now_ts();
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT agent_id, hostname, ip, os, version, cpu_pct, mem_pct, disk_pct,
                    ebpf_active, last_seen_ts, last_seen_at, meta_json
             FROM fleet_agents ORDER BY agent_id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let last_seen_ts: f64 = r.get(9)?;
                let meta_raw: String = r.get(11)?;
                let meta = serde_json::from_str(&meta_raw).unwrap_or_else(|_| json!({}));
                let online = (now - last_seen_ts) <= AGENT_ONLINE_WINDOW_SECS;
                Ok(AgentSummary {
                    agent_id: r.get(0)?,
                    hostname: r.get(1)?,
                    ip: r.get(2)?,
                    os: r.get(3)?,
                    version: r.get(4)?,
                    cpu_pct: r.get(5)?,
                    mem_pct: r.get(6)?,
                    disk_pct: r.get(7)?,
                    ebpf_active: r.get::<_, i64>(8)? != 0,
                    status: if online {
                        "online".to_string()
                    } else {
                        "offline".to_string()
                    },
                    last_seen_ts,
                    last_seen_at: r.get(10)?,
                    meta,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn queue_command(
        &self,
        req: &QueueCommandReq,
    ) -> std::result::Result<CommandRecord, StoreError> {
        let agent_id = clean_str(Some(&req.agent_id), 64);
        if !valid_agent_id(&agent_id) {
            return Err(StoreError::BadRequest("invalid agent_id".into()));
        }
        let (action, target) =
            validate_command(&req.action, &req.target).map_err(StoreError::BadRequest)?;
        let requested_by = {
            let r = clean_str(Some(&req.requested_by), 128);
            if r.is_empty() {
                "soar".to_string()
            } else {
                r
            }
        };
        let (now, now_iso) = Self::now_ts();
        let cmd_id = Self::gen_id("cmd", &format!("{agent_id}:{action}:{target}"));
        let rec = CommandRecord {
            id: cmd_id.clone(),
            command_id: cmd_id,
            agent_id,
            action,
            target,
            reason: clean_str(Some(&req.reason), 512),
            requested_by,
            status: "pending".to_string(),
            result_message: None,
            created_ts: now,
            created_at: now_iso,
            acked_ts: None,
            acked_at: None,
        };
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "INSERT INTO agent_commands (
                command_id, agent_id, action, target, reason, requested_by,
                status, result_message, created_ts, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', NULL, ?7, ?8)",
            params![
                rec.command_id,
                rec.agent_id,
                rec.action,
                rec.target,
                rec.reason,
                rec.requested_by,
                rec.created_ts,
                rec.created_at,
            ],
        )
        .map_err(|e| StoreError::Internal(e.into()))?;
        Ok(rec)
    }

    pub fn poll_commands(&self, agent_id: &str, limit: usize) -> Result<Vec<CommandRecord>> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let safe_limit = limit.clamp(1, 100) as i64;
        let mut rows = {
            let mut stmt = conn.prepare(
                "SELECT command_id, agent_id, action, target, reason, requested_by,
                        status, result_message, created_ts, created_at, acked_ts, acked_at
                 FROM agent_commands
                 WHERE agent_id = ?1 AND status = 'pending'
                 ORDER BY created_ts ASC
                 LIMIT ?2",
            )?;
            let mapped = stmt
                .query_map(params![agent_id, safe_limit], |r| {
                    let command_id: String = r.get(0)?;
                    Ok(CommandRecord {
                        id: command_id.clone(),
                        command_id,
                        agent_id: r.get(1)?,
                        action: r.get(2)?,
                        target: r.get(3)?,
                        reason: r.get(4)?,
                        requested_by: r.get(5)?,
                        status: "delivered".to_string(),
                        result_message: r.get(7)?,
                        created_ts: r.get(8)?,
                        created_at: r.get(9)?,
                        acked_ts: r.get(10)?,
                        acked_at: r.get(11)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            mapped
        };
        if !rows.is_empty() {
            let mut upd = conn.prepare(
                "UPDATE agent_commands SET status = 'delivered' WHERE command_id = ?1 AND status = 'pending'",
            )?;
            for rec in &mut rows {
                upd.execute(params![rec.command_id])?;
            }
        }
        Ok(rows)
    }

    pub fn ack_command(&self, req: &AckCommandReq) -> Result<Option<CommandRecord>> {
        let (now, now_iso) = Self::now_ts();
        let status = match req.status.trim().to_lowercase().as_str() {
            "ok" | "completed" | "success" | "succeeded" => "completed",
            "failed" | "error" => "failed",
            _ => "acked",
        };
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let updated = conn.execute(
            "UPDATE agent_commands
             SET status = ?1, result_message = ?2, acked_ts = ?3, acked_at = ?4
             WHERE command_id = ?5 AND agent_id = ?6",
            params![
                status,
                clean_str(Some(&req.message), 1024),
                now,
                now_iso,
                req.command_id,
                req.agent_id,
            ],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        let rec = conn
            .query_row(
                "SELECT command_id, agent_id, action, target, reason, requested_by,
                        status, result_message, created_ts, created_at, acked_ts, acked_at
                 FROM agent_commands WHERE command_id = ?1",
                params![req.command_id],
                |r| {
                    let command_id: String = r.get(0)?;
                    Ok(CommandRecord {
                        id: command_id.clone(),
                        command_id,
                        agent_id: r.get(1)?,
                        action: r.get(2)?,
                        target: r.get(3)?,
                        reason: r.get(4)?,
                        requested_by: r.get(5)?,
                        status: r.get(6)?,
                        result_message: r.get(7)?,
                        created_ts: r.get(8)?,
                        created_at: r.get(9)?,
                        acked_ts: r.get(10)?,
                        acked_at: r.get(11)?,
                    })
                },
            )
            .optional()?;
        Ok(rec)
    }

    pub fn ingest_event(&self, req: &IngestEventReq) -> Result<EventRecord> {
        let (now, now_iso) = Self::now_ts();
        let event_id = req
            .event_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                Self::gen_id("evt", &format!("{}:{}:{}", req.agent_id, req.rule_id, req.title))
            });
        let severity = if req.severity.trim().is_empty() {
            "INFO".to_string()
        } else {
            req.severity.trim().to_uppercase()
        };
        let payload = if req.payload.is_null() {
            json!({})
        } else {
            req.payload.clone()
        };
        let rec = EventRecord {
            event_id,
            agent_id: clean_str(Some(&req.agent_id), 64),
            agent_name: clean_str(Some(&req.agent_name), 128),
            severity,
            rule_id: clean_str(Some(&req.rule_id), 64),
            title: clean_str(Some(&req.title), 512),
            created_ts: now,
            created_at: now_iso,
            payload,
        };
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO events (
                event_id, agent_id, agent_name, severity, rule_id, title,
                created_ts, created_at, payload_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                rec.event_id,
                rec.agent_id,
                rec.agent_name,
                rec.severity,
                rec.rule_id,
                rec.title,
                rec.created_ts,
                rec.created_at,
                rec.payload.to_string(),
            ],
        )?;
        Ok(rec)
    }

    pub fn list_events(
        &self,
        severity: Option<&str>,
        agent_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<EventRecord>> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let safe_limit = limit.clamp(1, 500) as i64;
        let sev_filter = severity.map(|s| s.trim().to_uppercase()).unwrap_or_default();
        let aid_filter = agent_id.map(|s| s.trim().to_string()).unwrap_or_default();

        let mut stmt = conn.prepare(
            "SELECT event_id, agent_id, agent_name, severity, rule_id, title,
                    created_ts, created_at, payload_json
             FROM events
             WHERE (?1 = '' OR severity = ?1)
               AND (?2 = '' OR agent_id = ?2)
             ORDER BY created_ts DESC
             LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(params![sev_filter, aid_filter, safe_limit], |r| {
                let raw: String = r.get(8)?;
                let payload = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
                Ok(EventRecord {
                    event_id: r.get(0)?,
                    agent_id: r.get(1)?,
                    agent_name: r.get(2)?,
                    severity: r.get(3)?,
                    rule_id: r.get(4)?,
                    title: r.get(5)?,
                    created_ts: r.get(6)?,
                    created_at: r.get(7)?,
                    payload,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn append_audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: &Value,
    ) -> Result<AuditEntry> {
        let (_, ts) = Self::now_ts();
        let detail_str = canonical_detail_string(detail);
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let prev_hash: String = conn
            .query_row(
                "SELECT entry_hash FROM audit_chain ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let entry_hash = compute_entry_hash(&ts, actor, action, target, &detail_str, &prev_hash);
        conn.execute(
            "INSERT INTO audit_chain (ts, actor, action, target, detail_json, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![ts, actor, action, target, detail_str, prev_hash, entry_hash],
        )?;
        let seq = conn.last_insert_rowid();
        Ok(AuditEntry {
            seq,
            ts,
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            detail: detail.clone(),
            prev_hash,
            entry_hash,
        })
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let safe_limit = limit.clamp(1, 1000) as i64;
        let mut stmt = conn.prepare(
            "SELECT seq, ts, actor, action, target, detail_json, prev_hash, entry_hash
             FROM audit_chain ORDER BY seq DESC LIMIT ?1",
        )?;
        let mut rows: Vec<AuditEntry> = stmt
            .query_map(params![safe_limit], |r| {
                let raw: String = r.get(5)?;
                let detail = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
                Ok(AuditEntry {
                    seq: r.get(0)?,
                    ts: r.get(1)?,
                    actor: r.get(2)?,
                    action: r.get(3)?,
                    target: r.get(4)?,
                    detail,
                    prev_hash: r.get(6)?,
                    entry_hash: r.get(7)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows.reverse();
        Ok(rows)
    }

    pub fn verify_audit(&self) -> Result<AuditVerifyResult> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT seq, ts, actor, action, target, detail_json, prev_hash, entry_hash
             FROM audit_chain ORDER BY seq ASC",
        )?;
        let entries: Vec<AuditEntry> = stmt
            .query_map([], |r| {
                let raw: String = r.get(5)?;
                let detail = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
                Ok(AuditEntry {
                    seq: r.get(0)?,
                    ts: r.get(1)?,
                    actor: r.get(2)?,
                    action: r.get(3)?,
                    target: r.get(4)?,
                    detail,
                    prev_hash: r.get(6)?,
                    entry_hash: r.get(7)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(verify_chain(&entries))
    }

    pub fn metrics_snapshot(&self) -> Result<FleetMetricsSnapshot> {
        let agents = self.list_agents()?;
        let agents_online = agents.iter().filter(|a| a.status == "online").count();
        let agents_ebpf = agents.iter().filter(|a| a.ebpf_active).count();

        let (events_total, events_by_severity, commands_pending, commands_acked, audit_entries) = {
            let conn = self.conn.lock().expect("sqlite mutex poisoned");
            let events_total: i64 =
                conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
            let mut sev_stmt =
                conn.prepare("SELECT severity, COUNT(*) FROM events GROUP BY severity")?;
            let mut sev_map = BTreeMap::new();
            for pair in sev_stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                .flatten()
            {
                sev_map.insert(pair.0, pair.1.max(0) as usize);
            }
            let commands_pending: i64 = conn.query_row(
                "SELECT COUNT(*) FROM agent_commands WHERE status = 'pending'",
                [],
                |r| r.get(0),
            )?;
            let commands_acked: i64 = conn.query_row(
                "SELECT COUNT(*) FROM agent_commands WHERE status != 'pending'",
                [],
                |r| r.get(0),
            )?;
            let audit_entries: i64 =
                conn.query_row("SELECT COUNT(*) FROM audit_chain", [], |r| r.get(0))?;
            (
                events_total.max(0) as usize,
                sev_map,
                commands_pending.max(0) as usize,
                commands_acked.max(0) as usize,
                audit_entries.max(0) as usize,
            )
        };

        let alerts = self.alert_stats()?;
        Ok(FleetMetricsSnapshot {
            backend: "sqlite".to_string(),
            agents_total: agents.len(),
            agents_online,
            agents_ebpf,
            events_total,
            events_by_severity,
            commands_pending,
            commands_acked,
            audit_entries,
            alerts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::DEFAULT_DECISION_TTL_SECS;

    #[test]
    fn sqlite_hitl_decision_lifecycle_and_false_positive_sibling_close() {
        let store = SqliteStore::open(":memory:", DEFAULT_DECISION_TTL_SECS).unwrap();
        let req1 = RegisterDecisionReq {
            hash: Some("a".repeat(64)),
            agent_id: Some("009".into()),
            agent_name: Some("nixbox".into()),
            filepath: Some("/tmp/copy1.exe".into()),
            filename: Some("copy1.exe".into()),
            severity: Some("MEDIUM".into()),
            tier: Some("hitl-review".into()),
            action_kind: Some("quarantine".into()),
            title: Some("Suspicious PE".into()),
            workflow: Some("deteksi-malware".into()),
            hitl: true,
            deadline_secs: Some(600),
        };
        let req2 = RegisterDecisionReq {
            filepath: Some("/tmp/copy2.exe".into()),
            filename: Some("copy2.exe".into()),
            ..req1.clone()
        };
        let d1 = store.register_decision(&req1).unwrap();
        let d2 = store.register_decision(&req2).unwrap();
        assert_ne!(d1.did, d2.did);
        assert_eq!(d1.status, "pending");

        let pending = store.list_pending_decisions(false, false, 50).unwrap();
        assert_eq!(pending.len(), 2);

        // Escalate d1
        let esc = store.escalate_decision(&d1.did, "").unwrap().unwrap();
        assert_eq!(esc.status, "escalated");

        // False positive on d1 closes both d1 and sibling copy d2 on same agent+hash
        let resolved = store
            .resolve_decision(&ResolveDecisionReq {
                did: Some(d1.did.clone()),
                hash: None,
                agent_id: None,
                action: Some("false_positive".into()),
                by: Some("ravi".into()),
                note: Some("verified internal tool".into()),
                dst: false,
            })
            .unwrap();
        assert!(resolved.ok);
        assert!(!resolved.duplicate);
        assert_eq!(store.list_pending_decisions(false, false, 50).unwrap().len(), 0);

        // Duplicate resolve is idempotent
        let dup = store
            .resolve_decision(&ResolveDecisionReq {
                did: Some(d1.did),
                hash: None,
                agent_id: None,
                action: Some("quarantine".into()),
                by: Some("ravi".into()),
                note: None,
                dst: false,
            })
            .unwrap();
        assert!(dup.duplicate);
    }

    #[test]
    fn sqlite_fleet_commands_events_and_audit_chain() {
        let store = SqliteStore::open(":memory:", DEFAULT_DECISION_TTL_SECS).unwrap();
        let hb = store
            .upsert_heartbeat(&AgentHeartbeatReq {
                agent_id: "agent-01".into(),
                hostname: "workstation-1".into(),
                ip: "10.0.0.5".into(),
                os: "linux".into(),
                version: "0.4.0".into(),
                cpu_pct: 12.5,
                mem_pct: 41.2,
                disk_pct: 55.0,
                ebpf_active: true,
                meta: json!({"kernel": "6.12"}),
            })
            .unwrap();
        assert_eq!(hb.status, "online");
        assert!(hb.ebpf_active);

        let cmd = store
            .queue_command(&QueueCommandReq {
                agent_id: "agent-01".into(),
                action: "quarantine".into(),
                target: "/tmp/eicar.com".into(),
                reason: "eicar static hit".into(),
                requested_by: "soar-flow".into(),
            })
            .unwrap();
        let polled = store.poll_commands("agent-01", 10).unwrap();
        assert_eq!(polled.len(), 1);
        assert_eq!(polled[0].command_id, cmd.command_id);

        let acked = store
            .ack_command(&AckCommandReq {
                command_id: cmd.command_id.clone(),
                agent_id: "agent-01".into(),
                status: "ok".into(),
                message: "quarantined to vault".into(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(acked.status, "completed");
        assert_eq!(store.poll_commands("agent-01", 10).unwrap().len(), 0);

        store
            .ingest_event(&IngestEventReq {
                event_id: None,
                agent_id: "agent-01".into(),
                agent_name: "workstation-1".into(),
                severity: "HIGH".into(),
                rule_id: "110060".into(),
                title: "Fileless memfd_create execution".into(),
                payload: json!({"mitre": ["T1620"]}),
            })
            .unwrap();
        let events = store.list_events(Some("HIGH"), Some("agent-01"), 10).unwrap();
        assert_eq!(events.len(), 1);

        store
            .append_audit("soar", "command.queue", &cmd.command_id, &json!({"target": "/tmp/eicar.com"}))
            .unwrap();
        store
            .append_audit("agent-01", "command.ack", &cmd.command_id, &json!({"status": "completed"}))
            .unwrap();
        let verify = store.verify_audit().unwrap();
        assert!(verify.ok);
        assert_eq!(verify.total, 2);
    }
}
