//! PostgreSQL storage backend (`--features postgres`) for multi-node HA and str8-cloud.

#![cfg(feature = "postgres")]

use crate::audit::{canonical_detail_string, compute_entry_hash, verify_chain, GENESIS_HASH};
use crate::models::{
    clean_str, valid_agent_id, valid_hash, validate_command, AckCommandReq, AgentHeartbeatReq,
    AgentSummary, AlertLogStats, AuditEntry, AuditVerifyResult, CommandRecord, DecisionRecord,
    DecisionStats, EventRecord, FleetMetricsSnapshot, IngestEventReq, QueueCommandReq,
    RegisterDecisionReq, ResolveDecisionReq, ResolveDecisionResp, AGENT_ONLINE_WINDOW_SECS,
    DECISION_ACTIONS, DECISION_ID_LEN, DEFAULT_DEADLINE_SECS, MAX_DEADLINE_SECS, MAX_HASH_LEN,
    MAX_STR_LEN, MIN_DEADLINE_SECS, MIN_PREFIX_LEN,
};
use crate::store::{StoreError, POSTGRES_INIT_SQL};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio_postgres::{Client, NoTls};

#[derive(Clone)]
pub struct PostgresStore {
    client: Arc<Client>,
    decision_ttl_secs: i64,
}

impl PostgresStore {
    pub async fn connect(database_url: &str, decision_ttl_secs: i64) -> Result<Self> {
        let (client, connection) = tokio_postgres::connect(database_url, NoTls)
            .await
            .context("failed to connect to PostgreSQL")?;
        tokio::spawn(async move {
            if let Err(err) = connection.await {
                tracing::error!(error = %err, "postgres connection background task terminated");
            }
        });
        client
            .batch_execute(POSTGRES_INIT_SQL)
            .await
            .context("failed to apply PostgreSQL init migration")?;
        Ok(Self {
            client: Arc::new(client),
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

    async fn prune_and_expire(&self, now: f64, now_iso: &str) -> Result<()> {
        let drop_cutoff = now - (self.decision_ttl_secs as f64 * 4.0);
        self.client
            .execute(
                "DELETE FROM hitl_decisions WHERE created_ts < $1",
                &[&drop_cutoff],
            )
            .await?;
        let expire_cutoff = now - (self.decision_ttl_secs as f64);
        let rows = self
            .client
            .query(
                "UPDATE hitl_decisions
                 SET status = 'expired', expired_ts = $1, expired_at = $2
                 WHERE created_ts < $3 AND status IN ('pending', 'escalated')
                 RETURNING dkey, did, hash, agent_id, filepath",
                &[&now, &now_iso, &expire_cutoff],
            )
            .await?;
        for row in rows {
            let dkey: String = row.get(0);
            let did: String = row.get(1);
            let hash: String = row.get(2);
            let agent_id: String = row.get(3);
            let filepath: String = row.get(4);
            let audit = json!({
                "key": dkey,
                "did": did,
                "hash": hash,
                "agent_id": agent_id,
                "filepath": filepath,
                "status": "expired",
                "expired_ts": now,
                "expired_at": now_iso,
            });
            self.client
                .execute(
                    "INSERT INTO hitl_decision_audit (created_at, hash, did, status, payload_json)
                     VALUES ($1, $2, $3, 'expired', $4)",
                    &[&now_iso, &hash, &did, &audit],
                )
                .await?;
        }
        Ok(())
    }

    async fn load_all_decisions(&self) -> Result<Vec<DecisionRecord>> {
        let rows = self
            .client
            .query(
                "SELECT dkey, did, hash, hitl, agent_id, agent_name, filepath, filename,
                        severity, tier, action_kind, title, workflow, status,
                        action, resolved_by, note, dst, created_ts, created_at,
                        deadline_secs, deadline_ts, escalated_ts, escalated_at,
                        resolved_ts, resolved_at, expired_ts, expired_at, response_secs
                 FROM hitl_decisions ORDER BY created_ts ASC",
                &[],
            )
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| DecisionRecord {
                key: r.get(0),
                did: r.get(1),
                hash: r.get(2),
                hitl: r.get(3),
                agent_id: r.get(4),
                agent_name: r.get(5),
                filepath: r.get(6),
                filename: r.get(7),
                severity: r.get(8),
                tier: r.get(9),
                action_kind: r.get(10),
                title: r.get(11),
                workflow: r.get(12),
                status: r.get(13),
                action: r.get(14),
                by: r.get(15),
                note: r.get(16),
                dst: r.get(17),
                created_ts: r.get(18),
                created_at: r.get(19),
                deadline_secs: r.get(20),
                deadline_ts: r.get(21),
                escalated_ts: r.get(22),
                escalated_at: r.get(23),
                resolved_ts: r.get(24),
                resolved_at: r.get(25),
                expired_ts: r.get(26),
                expired_at: r.get(27),
                response_secs: r.get(28),
                age_secs: None,
                overdue_secs: None,
            })
            .collect())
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
        let exact_did: Vec<&DecisionRecord> = decisions.iter().filter(|r| r.did == key).collect();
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
        let matches: Vec<&DecisionRecord> = decisions
            .iter()
            .filter(|r| {
                r.key.starts_with(key) || r.hash.starts_with(key) || r.did.starts_with(key)
            })
            .collect();
        if matches.len() == 1 {
            return Ok(matches[0].clone());
        }
        if matches.len() > 1 {
            return Err(StoreError::BadRequest("ambiguous decision id".into()));
        }
        Err(StoreError::NotFound("hash not registered".into()))
    }

    pub async fn append_alerts(&self, records: &[Value]) -> Result<usize> {
        let (_, now_iso) = Self::now_ts();
        for rec in records {
            let ts = rec.get("ts").and_then(|v| v.as_str()).unwrap_or(&now_iso);
            let sev = rec.get("severity").and_then(|v| v.as_str()).unwrap_or("");
            let wf = rec.get("workflow").and_then(|v| v.as_str()).unwrap_or("");
            self.client
                .execute(
                    "INSERT INTO alerts (ts, severity, workflow, payload_json) VALUES ($1, $2, $3, $4)",
                    &[&ts, &sev, &wf, rec],
                )
                .await?;
        }
        Ok(records.len())
    }

    pub async fn list_alerts(&self, limit: usize) -> Result<Vec<Value>> {
        let safe_limit = limit.clamp(1, 1000) as i64;
        let rows = self
            .client
            .query(
                "SELECT payload_json FROM alerts ORDER BY id DESC LIMIT $1",
                &[&safe_limit],
            )
            .await?;
        let mut items: Vec<Value> = rows.into_iter().map(|r| r.get(0)).collect();
        items.reverse();
        Ok(items)
    }

    pub async fn alert_stats(&self) -> Result<AlertLogStats> {
        let alerts = self.list_alerts(10_000).await?;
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
        let decisions = self.decision_stats().await?;
        Ok(AlertLogStats {
            total: alerts.len(),
            by_severity,
            by_workflow,
            last_ts,
            backend: "postgres".to_string(),
            decisions,
        })
    }

    pub async fn register_decision(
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
            return Err(StoreError::BadRequest("filepath is required".into()));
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
        self.prune_and_expire(now, &now_iso).await?;
        let did = Self::decision_did(&dkey);
        let status = if hitl { "pending" } else { "observed" }.to_string();
        let deadline_ts = if deadline_secs > 0 {
            Some(now + deadline_secs as f64)
        } else {
            None
        };
        let rec = DecisionRecord {
            key: dkey.clone(),
            did: did.clone(),
            hash,
            hitl,
            agent_id,
            agent_name: clean_str(req.agent_name.as_deref(), 128),
            filepath,
            filename: clean_str(req.filename.as_deref(), 512),
            severity,
            tier: clean_str(req.tier.as_deref(), 32),
            action_kind: clean_str(req.action_kind.as_deref(), 32),
            title: clean_str(req.title.as_deref(), 256),
            workflow: clean_str(req.workflow.as_deref(), 64),
            status,
            action: None,
            by: None,
            note: None,
            dst: false,
            created_ts: now,
            created_at: now_iso,
            deadline_secs,
            deadline_ts,
            escalated_ts: None,
            escalated_at: None,
            resolved_ts: None,
            resolved_at: None,
            expired_ts: None,
            expired_at: None,
            response_secs: None,
            age_secs: None,
            overdue_secs: None,
        };
        self.client
            .execute(
                "INSERT INTO hitl_decisions (
                    dkey, did, hash, agent_id, agent_name, filepath, filename,
                    severity, tier, action_kind, title, workflow, hitl, status,
                    created_ts, created_at, deadline_secs, deadline_ts
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
                 ON CONFLICT(dkey) DO UPDATE SET
                    severity = EXCLUDED.severity,
                    tier = EXCLUDED.tier,
                    hitl = EXCLUDED.hitl,
                    status = EXCLUDED.status,
                    deadline_secs = EXCLUDED.deadline_secs,
                    deadline_ts = EXCLUDED.deadline_ts",
                &[
                    &rec.key,
                    &rec.did,
                    &rec.hash,
                    &rec.agent_id,
                    &rec.agent_name,
                    &rec.filepath,
                    &rec.filename,
                    &rec.severity,
                    &rec.tier,
                    &rec.action_kind,
                    &rec.title,
                    &rec.workflow,
                    &rec.hitl,
                    &rec.status,
                    &rec.created_ts,
                    &rec.created_at,
                    &rec.deadline_secs,
                    &rec.deadline_ts,
                ],
            )
            .await
            .map_err(|e| StoreError::Internal(e.into()))?;
        Ok(rec)
    }

    pub async fn list_pending_decisions(
        &self,
        overdue_only: bool,
        include_all: bool,
        limit: usize,
    ) -> Result<Vec<DecisionRecord>> {
        let (now, now_iso) = Self::now_ts();
        self.prune_and_expire(now, &now_iso).await?;
        let items = self.load_all_decisions().await?;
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

    pub async fn resolve_decision(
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
        self.prune_and_expire(now, &now_iso).await?;
        let all = self.load_all_decisions().await?;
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
        let note = clean_str(req.note.as_deref(), 512);
        let resp_secs = (now - rec.created_ts).max(0.0) as i64;
        self.client
            .execute(
                "UPDATE hitl_decisions
                 SET status='resolved', action=$1, resolved_by=$2, note=$3, dst=$4,
                     resolved_ts=$5, resolved_at=$6, response_secs=$7
                 WHERE dkey=$8",
                &[
                    &action,
                    &by,
                    &note,
                    &req.dst,
                    &now,
                    &now_iso,
                    &resp_secs,
                    &rec.key,
                ],
            )
            .await
            .map_err(|e| StoreError::Internal(e.into()))?;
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
            response_secs: Some(resp_secs),
        })
    }

    pub async fn escalate_decision(
        &self,
        key: &str,
        agent_id: &str,
    ) -> Result<Option<DecisionRecord>> {
        let (now, now_iso) = Self::now_ts();
        self.prune_and_expire(now, &now_iso).await?;
        let all = self.load_all_decisions().await?;
        let Ok(mut rec) = Self::lookup_decision(&all, key, agent_id) else {
            return Ok(None);
        };
        if rec.status != "pending" {
            return Ok(None);
        }
        rec.status = "escalated".to_string();
        rec.escalated_ts = Some(now);
        rec.escalated_at = Some(now_iso.clone());
        self.client
            .execute(
                "UPDATE hitl_decisions SET status='escalated', escalated_ts=$1, escalated_at=$2 WHERE dkey=$3",
                &[&now, &now_iso, &rec.key],
            )
            .await?;
        Ok(Some(rec))
    }

    pub async fn decision_stats(&self) -> Result<DecisionStats> {
        let (now, now_iso) = Self::now_ts();
        self.prune_and_expire(now, &now_iso).await?;
        let items = self.load_all_decisions().await?;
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
                if let Some(a) = &r.action {
                    *by_action.entry(a.clone()).or_insert(0) += 1;
                }
                if let Some(s) = r.response_secs {
                    responses.push(s);
                    if r.hitl {
                        hitl_responses.push(s);
                    }
                }
            }
        }
        let mean = |xs: &[i64]| -> Option<f64> {
            if xs.is_empty() {
                None
            } else {
                Some(((xs.iter().sum::<i64>() as f64 / xs.len() as f64) * 10.0).round() / 10.0)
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

    pub async fn list_decision_audit(
        &self,
        hash_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let safe_limit = limit.clamp(1, 1000) as i64;
        let rows = if let Some(h) = hash_filter.filter(|s| !s.is_empty()) {
            let hl = h.to_lowercase();
            self.client
                .query(
                    "SELECT payload_json FROM hitl_decision_audit WHERE hash=$1 ORDER BY id DESC LIMIT $2",
                    &[&hl, &safe_limit],
                )
                .await?
        } else {
            self.client
                .query(
                    "SELECT payload_json FROM hitl_decision_audit ORDER BY id DESC LIMIT $1",
                    &[&safe_limit],
                )
                .await?
        };
        let mut out: Vec<Value> = rows.into_iter().map(|r| r.get(0)).collect();
        out.reverse();
        Ok(out)
    }

    pub async fn upsert_heartbeat(&self, req: &AgentHeartbeatReq) -> Result<AgentSummary> {
        let (now, now_iso) = Self::now_ts();
        let meta = if req.meta.is_null() {
            json!({})
        } else {
            req.meta.clone()
        };
        self.client
            .execute(
                "INSERT INTO fleet_agents (
                    agent_id, hostname, ip, os, version, cpu_pct, mem_pct, disk_pct,
                    ebpf_active, last_seen_ts, last_seen_at, meta_json
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
                 ON CONFLICT(agent_id) DO UPDATE SET
                    hostname=EXCLUDED.hostname, ip=EXCLUDED.ip, os=EXCLUDED.os,
                    version=EXCLUDED.version, cpu_pct=EXCLUDED.cpu_pct, mem_pct=EXCLUDED.mem_pct,
                    disk_pct=EXCLUDED.disk_pct, ebpf_active=EXCLUDED.ebpf_active,
                    last_seen_ts=EXCLUDED.last_seen_ts, last_seen_at=EXCLUDED.last_seen_at,
                    meta_json=EXCLUDED.meta_json",
                &[
                    &req.agent_id,
                    &req.hostname,
                    &req.ip,
                    &req.os,
                    &req.version,
                    &req.cpu_pct,
                    &req.mem_pct,
                    &req.disk_pct,
                    &req.ebpf_active,
                    &now,
                    &now_iso,
                    &meta,
                ],
            )
            .await?;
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

    pub async fn list_agents(&self) -> Result<Vec<AgentSummary>> {
        let (now, _) = Self::now_ts();
        let rows = self
            .client
            .query(
                "SELECT agent_id, hostname, ip, os, version, cpu_pct, mem_pct, disk_pct,
                        ebpf_active, last_seen_ts, last_seen_at, meta_json
                 FROM fleet_agents ORDER BY agent_id ASC",
                &[],
            )
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let last_seen_ts: f64 = r.get(9);
                AgentSummary {
                    agent_id: r.get(0),
                    hostname: r.get(1),
                    ip: r.get(2),
                    os: r.get(3),
                    version: r.get(4),
                    cpu_pct: r.get(5),
                    mem_pct: r.get(6),
                    disk_pct: r.get(7),
                    ebpf_active: r.get(8),
                    status: if (now - last_seen_ts) <= AGENT_ONLINE_WINDOW_SECS {
                        "online".into()
                    } else {
                        "offline".into()
                    },
                    last_seen_ts,
                    last_seen_at: r.get(10),
                    meta: r.get(11),
                }
            })
            .collect())
    }

    pub async fn queue_command(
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
        self.client
            .execute(
                "INSERT INTO agent_commands (
                    command_id, agent_id, action, target, reason, requested_by,
                    status, created_ts, created_at
                 ) VALUES ($1,$2,$3,$4,$5,$6,'pending',$7,$8)",
                &[
                    &rec.command_id,
                    &rec.agent_id,
                    &rec.action,
                    &rec.target,
                    &rec.reason,
                    &rec.requested_by,
                    &rec.created_ts,
                    &rec.created_at,
                ],
            )
            .await
            .map_err(|e| StoreError::Internal(e.into()))?;
        Ok(rec)
    }

    pub async fn poll_commands(&self, agent_id: &str, limit: usize) -> Result<Vec<CommandRecord>> {
        let safe_limit = limit.clamp(1, 100) as i64;
        let rows = self
            .client
            .query(
                "WITH picked AS (
                    SELECT command_id
                    FROM agent_commands
                    WHERE agent_id = $1 AND status = 'pending'
                    ORDER BY created_ts ASC
                    LIMIT $2
                    FOR UPDATE SKIP LOCKED
                 )
                 UPDATE agent_commands c
                 SET status = 'delivered'
                 FROM picked
                 WHERE c.command_id = picked.command_id
                 RETURNING c.command_id, c.agent_id, c.action, c.target, c.reason, c.requested_by,
                           c.status, c.result_message, c.created_ts, c.created_at, c.acked_ts, c.acked_at",
                &[&agent_id, &safe_limit],
            )
            .await?;
        let mut out: Vec<CommandRecord> = rows
            .into_iter()
            .map(|r| {
                let command_id: String = r.get(0);
                CommandRecord {
                    id: command_id.clone(),
                    command_id,
                    agent_id: r.get(1),
                    action: r.get(2),
                    target: r.get(3),
                    reason: r.get(4),
                    requested_by: r.get(5),
                    status: r.get(6),
                    result_message: r.get(7),
                    created_ts: r.get(8),
                    created_at: r.get(9),
                    acked_ts: r.get(10),
                    acked_at: r.get(11),
                }
            })
            .collect();
        out.sort_by(|a, b| a.created_ts.total_cmp(&b.created_ts));
        Ok(out)
    }

    pub async fn ack_command(&self, req: &AckCommandReq) -> Result<Option<CommandRecord>> {
        let (now, now_iso) = Self::now_ts();
        let status = match req.status.trim().to_lowercase().as_str() {
            "ok" | "completed" | "success" | "succeeded" => "completed",
            "failed" | "error" => "failed",
            _ => "acked",
        };
        let msg = clean_str(Some(&req.message), 1024);
        let row = self
            .client
            .query_opt(
                "UPDATE agent_commands
                 SET status=$1, result_message=$2, acked_ts=$3, acked_at=$4
                 WHERE command_id=$5 AND agent_id=$6
                 RETURNING command_id, agent_id, action, target, reason, requested_by,
                           status, result_message, created_ts, created_at, acked_ts, acked_at",
                &[&status, &msg, &now, &now_iso, &req.command_id, &req.agent_id],
            )
            .await?;
        Ok(row.map(|r| {
            let command_id: String = r.get(0);
            CommandRecord {
                id: command_id.clone(),
                command_id,
                agent_id: r.get(1),
                action: r.get(2),
                target: r.get(3),
                reason: r.get(4),
                requested_by: r.get(5),
                status: r.get(6),
                result_message: r.get(7),
                created_ts: r.get(8),
                created_at: r.get(9),
                acked_ts: r.get(10),
                acked_at: r.get(11),
            }
        }))
    }

    pub async fn ingest_event(&self, req: &IngestEventReq) -> Result<EventRecord> {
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
        self.client
            .execute(
                "INSERT INTO events (
                    event_id, agent_id, agent_name, severity, rule_id, title,
                    created_ts, created_at, payload_json
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
                 ON CONFLICT(event_id) DO UPDATE SET payload_json=EXCLUDED.payload_json",
                &[
                    &rec.event_id,
                    &rec.agent_id,
                    &rec.agent_name,
                    &rec.severity,
                    &rec.rule_id,
                    &rec.title,
                    &rec.created_ts,
                    &rec.created_at,
                    &rec.payload,
                ],
            )
            .await?;
        Ok(rec)
    }

    pub async fn list_events(
        &self,
        severity: Option<&str>,
        agent_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<EventRecord>> {
        let safe_limit = limit.clamp(1, 500) as i64;
        let sev = severity.map(|s| s.trim().to_uppercase()).unwrap_or_default();
        let aid = agent_id.map(|s| s.trim().to_string()).unwrap_or_default();
        let rows = self
            .client
            .query(
                "SELECT event_id, agent_id, agent_name, severity, rule_id, title,
                        created_ts, created_at, payload_json
                 FROM events
                 WHERE ($1 = '' OR severity = $1) AND ($2 = '' OR agent_id = $2)
                 ORDER BY created_ts DESC LIMIT $3",
                &[&sev, &aid, &safe_limit],
            )
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| EventRecord {
                event_id: r.get(0),
                agent_id: r.get(1),
                agent_name: r.get(2),
                severity: r.get(3),
                rule_id: r.get(4),
                title: r.get(5),
                created_ts: r.get(6),
                created_at: r.get(7),
                payload: r.get(8),
            })
            .collect())
    }

    pub async fn append_audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: &Value,
    ) -> Result<AuditEntry> {
        let (_, ts) = Self::now_ts();
        let detail_str = canonical_detail_string(detail);
        let prev_hash: String = self
            .client
            .query_opt("SELECT entry_hash FROM audit_chain ORDER BY seq DESC LIMIT 1", &[])
            .await?
            .map(|r| r.get(0))
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let entry_hash = compute_entry_hash(&ts, actor, action, target, &detail_str, &prev_hash);
        let row = self
            .client
            .query_one(
                "INSERT INTO audit_chain (ts, actor, action, target, detail_json, prev_hash, entry_hash)
                 VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING seq",
                &[&ts, &actor, &action, &target, detail, &prev_hash, &entry_hash],
            )
            .await?;
        Ok(AuditEntry {
            seq: row.get(0),
            ts,
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            detail: detail.clone(),
            prev_hash,
            entry_hash,
        })
    }

    pub async fn list_audit(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        let safe_limit = limit.clamp(1, 1000) as i64;
        let rows = self
            .client
            .query(
                "SELECT seq, ts, actor, action, target, detail_json, prev_hash, entry_hash
                 FROM audit_chain ORDER BY seq DESC LIMIT $1",
                &[&safe_limit],
            )
            .await?;
        let mut out: Vec<AuditEntry> = rows
            .into_iter()
            .map(|r| AuditEntry {
                seq: r.get(0),
                ts: r.get(1),
                actor: r.get(2),
                action: r.get(3),
                target: r.get(4),
                detail: r.get(5),
                prev_hash: r.get(6),
                entry_hash: r.get(7),
            })
            .collect();
        out.reverse();
        Ok(out)
    }

    pub async fn verify_audit(&self) -> Result<AuditVerifyResult> {
        let rows = self
            .client
            .query(
                "SELECT seq, ts, actor, action, target, detail_json, prev_hash, entry_hash
                 FROM audit_chain ORDER BY seq ASC",
                &[],
            )
            .await?;
        let entries: Vec<AuditEntry> = rows
            .into_iter()
            .map(|r| AuditEntry {
                seq: r.get(0),
                ts: r.get(1),
                actor: r.get(2),
                action: r.get(3),
                target: r.get(4),
                detail: r.get(5),
                prev_hash: r.get(6),
                entry_hash: r.get(7),
            })
            .collect();
        Ok(verify_chain(&entries))
    }

    pub async fn metrics_snapshot(&self) -> Result<FleetMetricsSnapshot> {
        let agents = self.list_agents().await?;
        let agents_online = agents.iter().filter(|a| a.status == "online").count();
        let agents_ebpf = agents.iter().filter(|a| a.ebpf_active).count();
        let events_total: i64 = self
            .client
            .query_one("SELECT COUNT(*) FROM events", &[])
            .await?
            .get(0);
        let sev_rows = self
            .client
            .query("SELECT severity, COUNT(*) FROM events GROUP BY severity", &[])
            .await?;
        let mut events_by_severity = BTreeMap::new();
        for r in sev_rows {
            events_by_severity.insert(r.get::<_, String>(0), r.get::<_, i64>(1).max(0) as usize);
        }
        let commands_pending: i64 = self
            .client
            .query_one(
                "SELECT COUNT(*) FROM agent_commands WHERE status = 'pending'",
                &[],
            )
            .await?
            .get(0);
        let commands_acked: i64 = self
            .client
            .query_one(
                "SELECT COUNT(*) FROM agent_commands WHERE status != 'pending'",
                &[],
            )
            .await?
            .get(0);
        let audit_entries: i64 = self
            .client
            .query_one("SELECT COUNT(*) FROM audit_chain", &[])
            .await?
            .get(0);
        let alerts = self.alert_stats().await?;
        Ok(FleetMetricsSnapshot {
            backend: "postgres".to_string(),
            agents_total: agents.len(),
            agents_online,
            agents_ebpf,
            events_total: events_total.max(0) as usize,
            events_by_severity,
            commands_pending: commands_pending.max(0) as usize,
            commands_acked: commands_acked.max(0) as usize,
            audit_entries: audit_entries.max(0) as usize,
            alerts,
        })
    }
}
