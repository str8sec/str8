pub mod sqlite;

#[cfg(feature = "postgres")]
pub mod postgres;

use crate::models::{
    AckCommandReq, AgentHeartbeatReq, AgentSummary, AlertLogStats, AuditEntry, AuditVerifyResult,
    CommandRecord, DecisionRecord, DecisionStats, EventRecord, FleetMetricsSnapshot,
    IngestEventReq, QueueCommandReq, RegisterDecisionReq, ResolveDecisionReq, ResolveDecisionResp,
};
#[cfg(not(feature = "postgres"))]
use anyhow::bail;
use anyhow::Result;
use serde_json::Value;
use std::fmt;

pub const SQLITE_INIT_SQL: &str = include_str!("../../migrations/sqlite/001_init.sql");
pub const POSTGRES_INIT_SQL: &str = include_str!("../../migrations/postgres/001_init.sql");

#[derive(Debug)]
pub enum StoreError {
    BadRequest(String),
    NotFound(String),
    Internal(anyhow::Error),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::BadRequest(msg) => write!(f, "{msg}"),
            StoreError::NotFound(msg) => write!(f, "{msg}"),
            StoreError::Internal(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<anyhow::Error> for StoreError {
    fn from(value: anyhow::Error) -> Self {
        StoreError::Internal(value)
    }
}

#[derive(Clone)]
pub enum Store {
    Sqlite(sqlite::SqliteStore),
    #[cfg(feature = "postgres")]
    Postgres(postgres::PostgresStore),
}

impl Store {
    pub async fn open(database_url: &str, decision_ttl_secs: i64) -> Result<Self> {
        let trimmed = database_url.trim();
        if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
            #[cfg(feature = "postgres")]
            {
                let pg = postgres::PostgresStore::connect(trimmed, decision_ttl_secs).await?;
                return Ok(Store::Postgres(pg));
            }
            #[cfg(not(feature = "postgres"))]
            {
                bail!(
                    "PostgreSQL URL configured, but this binary was compiled without `--features postgres`. Rebuild `control-plane-rs` with `--features postgres`."
                );
            }
        }
        let path = trimmed
            .strip_prefix("sqlite://")
            .unwrap_or(trimmed);
        let sq = sqlite::SqliteStore::open(path, decision_ttl_secs)?;
        Ok(Store::Sqlite(sq))
    }

    pub fn backend_name(&self) -> &'static str {
        match self {
            Store::Sqlite(_) => "sqlite",
            #[cfg(feature = "postgres")]
            Store::Postgres(_) => "postgres",
        }
    }

    pub async fn append_alerts(&self, records: &[Value]) -> Result<usize> {
        match self {
            Store::Sqlite(s) => s.append_alerts(records),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.append_alerts(records).await,
        }
    }

    pub async fn list_alerts(&self, limit: usize) -> Result<Vec<Value>> {
        match self {
            Store::Sqlite(s) => s.list_alerts(limit),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.list_alerts(limit).await,
        }
    }

    pub async fn alert_stats(&self) -> Result<AlertLogStats> {
        match self {
            Store::Sqlite(s) => s.alert_stats(),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.alert_stats().await,
        }
    }

    pub async fn register_decision(
        &self,
        req: &RegisterDecisionReq,
    ) -> std::result::Result<DecisionRecord, StoreError> {
        match self {
            Store::Sqlite(s) => s.register_decision(req),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.register_decision(req).await,
        }
    }

    pub async fn list_pending_decisions(
        &self,
        overdue_only: bool,
        include_all: bool,
        limit: usize,
    ) -> Result<Vec<DecisionRecord>> {
        match self {
            Store::Sqlite(s) => s.list_pending_decisions(overdue_only, include_all, limit),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.list_pending_decisions(overdue_only, include_all, limit).await,
        }
    }

    pub async fn resolve_decision(
        &self,
        req: &ResolveDecisionReq,
    ) -> std::result::Result<ResolveDecisionResp, StoreError> {
        match self {
            Store::Sqlite(s) => s.resolve_decision(req),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.resolve_decision(req).await,
        }
    }

    pub async fn escalate_decision(
        &self,
        key: &str,
        agent_id: &str,
    ) -> Result<Option<DecisionRecord>> {
        match self {
            Store::Sqlite(s) => s.escalate_decision(key, agent_id),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.escalate_decision(key, agent_id).await,
        }
    }

    pub async fn decision_stats(&self) -> Result<DecisionStats> {
        match self {
            Store::Sqlite(s) => s.decision_stats(),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.decision_stats().await,
        }
    }

    pub async fn list_decision_audit(
        &self,
        hash_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Value>> {
        match self {
            Store::Sqlite(s) => s.list_decision_audit(hash_filter, limit),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.list_decision_audit(hash_filter, limit).await,
        }
    }

    pub async fn upsert_heartbeat(&self, req: &AgentHeartbeatReq) -> Result<AgentSummary> {
        match self {
            Store::Sqlite(s) => s.upsert_heartbeat(req),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.upsert_heartbeat(req).await,
        }
    }

    pub async fn list_agents(&self) -> Result<Vec<AgentSummary>> {
        match self {
            Store::Sqlite(s) => s.list_agents(),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.list_agents().await,
        }
    }

    pub async fn queue_command(
        &self,
        req: &QueueCommandReq,
    ) -> std::result::Result<CommandRecord, StoreError> {
        match self {
            Store::Sqlite(s) => s.queue_command(req),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.queue_command(req).await,
        }
    }

    pub async fn poll_commands(&self, agent_id: &str, limit: usize) -> Result<Vec<CommandRecord>> {
        match self {
            Store::Sqlite(s) => s.poll_commands(agent_id, limit),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.poll_commands(agent_id, limit).await,
        }
    }

    pub async fn ack_command(&self, req: &AckCommandReq) -> Result<Option<CommandRecord>> {
        match self {
            Store::Sqlite(s) => s.ack_command(req),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.ack_command(req).await,
        }
    }

    pub async fn ingest_event(&self, req: &IngestEventReq) -> Result<EventRecord> {
        match self {
            Store::Sqlite(s) => s.ingest_event(req),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.ingest_event(req).await,
        }
    }

    pub async fn list_events(
        &self,
        severity: Option<&str>,
        agent_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<EventRecord>> {
        match self {
            Store::Sqlite(s) => s.list_events(severity, agent_id, limit),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.list_events(severity, agent_id, limit).await,
        }
    }

    pub async fn append_audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: &Value,
    ) -> Result<AuditEntry> {
        match self {
            Store::Sqlite(s) => s.append_audit(actor, action, target, detail),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.append_audit(actor, action, target, detail).await,
        }
    }

    pub async fn list_audit(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        match self {
            Store::Sqlite(s) => s.list_audit(limit),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.list_audit(limit).await,
        }
    }

    pub async fn verify_audit(&self) -> Result<AuditVerifyResult> {
        match self {
            Store::Sqlite(s) => s.verify_audit(),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.verify_audit().await,
        }
    }

    pub async fn metrics_snapshot(&self) -> Result<FleetMetricsSnapshot> {
        match self {
            Store::Sqlite(s) => s.metrics_snapshot(),
            #[cfg(feature = "postgres")]
            Store::Postgres(p) => p.metrics_snapshot().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_and_postgres_migrations_define_identical_tables() {
        let required_tables = [
            "CREATE TABLE IF NOT EXISTS alerts",
            "CREATE TABLE IF NOT EXISTS hitl_decisions",
            "CREATE TABLE IF NOT EXISTS hitl_decision_audit",
            "CREATE TABLE IF NOT EXISTS fleet_agents",
            "CREATE TABLE IF NOT EXISTS agent_commands",
            "CREATE TABLE IF NOT EXISTS events",
            "CREATE TABLE IF NOT EXISTS audit_chain",
        ];
        for tbl in required_tables {
            assert!(
                SQLITE_INIT_SQL.contains(tbl),
                "SQLite schema missing {tbl}"
            );
            assert!(
                POSTGRES_INIT_SQL.contains(tbl),
                "PostgreSQL schema missing {tbl}"
            );
        }
    }
}
