use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const DEFAULT_DEADLINE_SECS: i64 = 900;
pub const MIN_DEADLINE_SECS: i64 = 30;
pub const MAX_DEADLINE_SECS: i64 = 86_400;
pub const DEFAULT_DECISION_TTL_SECS: i64 = 21_600;
pub const DECISION_ID_LEN: usize = 16;
pub const MIN_PREFIX_LEN: usize = 8;
pub const MAX_HASH_LEN: usize = 128;
pub const MAX_STR_LEN: usize = 4096;
pub const AGENT_ONLINE_WINDOW_SECS: f64 = 120.0;

pub const DECISION_ACTIONS: &[&str] = &[
    "quarantine",
    "sinkhole",
    "false_positive",
    "acknowledged",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub key: String,
    pub did: String,
    pub hash: String,
    pub hitl: bool,
    pub agent_id: String,
    pub agent_name: String,
    pub filepath: String,
    pub filename: String,
    pub severity: String,
    pub tier: String,
    pub action_kind: String,
    pub title: String,
    pub workflow: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default)]
    pub dst: bool,
    pub created_ts: f64,
    pub created_at: String,
    pub deadline_secs: i64,
    pub deadline_ts: Option<f64>,
    pub escalated_ts: Option<f64>,
    pub escalated_at: Option<String>,
    pub resolved_ts: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expired_ts: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expired_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_secs: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_secs: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overdue_secs: Option<i64>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RegisterDecisionReq {
    pub hash: Option<String>,
    pub agent_id: Option<String>,
    pub agent_name: Option<String>,
    pub filepath: Option<String>,
    pub filename: Option<String>,
    pub severity: Option<String>,
    pub tier: Option<String>,
    pub action_kind: Option<String>,
    pub title: Option<String>,
    pub workflow: Option<String>,
    #[serde(default)]
    pub hitl: bool,
    pub deadline_secs: Option<i64>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ResolveDecisionReq {
    pub did: Option<String>,
    pub hash: Option<String>,
    pub agent_id: Option<String>,
    pub action: Option<String>,
    pub by: Option<String>,
    pub note: Option<String>,
    #[serde(default)]
    pub dst: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ResolveDecisionResp {
    pub ok: bool,
    pub found: bool,
    pub duplicate: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub did: Option<String>,
    pub filepath: String,
    pub agent_id: String,
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_secs: Option<i64>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct EscalateDecisionReq {
    pub did: Option<String>,
    pub hash: Option<String>,
    pub agent_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DecisionStats {
    pub total: usize,
    pub by_status: BTreeMap<String, usize>,
    pub by_action: BTreeMap<String, usize>,
    pub by_tier: BTreeMap<String, usize>,
    pub hitl: usize,
    pub auto: usize,
    pub mean_response_secs: Option<f64>,
    pub min_response_secs: Option<i64>,
    pub max_response_secs: Option<i64>,
    pub hitl_response_secs: Option<f64>,
    pub deadline_secs_default: i64,
    pub ttl_secs: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct AlertLogStats {
    pub total: usize,
    pub by_severity: BTreeMap<String, usize>,
    pub by_workflow: BTreeMap<String, usize>,
    pub last_ts: Option<String>,
    pub backend: String,
    pub decisions: DecisionStats,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AgentHeartbeatReq {
    pub agent_id: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub cpu_pct: f64,
    #[serde(default)]
    pub mem_pct: f64,
    #[serde(default)]
    pub disk_pct: f64,
    #[serde(default)]
    pub ebpf_active: bool,
    #[serde(default)]
    pub meta: Value,
}

#[derive(Clone, Debug, Serialize)]
pub struct AgentSummary {
    pub agent_id: String,
    pub hostname: String,
    pub ip: String,
    pub os: String,
    pub version: String,
    pub cpu_pct: f64,
    pub mem_pct: f64,
    pub disk_pct: f64,
    pub ebpf_active: bool,
    pub status: String,
    pub last_seen_ts: f64,
    pub last_seen_at: String,
    pub meta: Value,
}

#[derive(Clone, Debug, Deserialize)]
pub struct QueueCommandReq {
    pub agent_id: String,
    pub action: String,
    pub target: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub requested_by: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct CommandRecord {
    pub command_id: String,
    pub agent_id: String,
    pub action: String,
    pub target: String,
    pub reason: String,
    pub requested_by: String,
    pub status: String,
    pub result_message: Option<String>,
    pub created_ts: f64,
    pub created_at: String,
    pub acked_ts: Option<f64>,
    pub acked_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AckCommandReq {
    pub command_id: String,
    pub agent_id: String,
    pub status: String,
    #[serde(default)]
    pub message: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct IngestEventReq {
    pub event_id: Option<String>,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub agent_name: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub payload: Value,
}

#[derive(Clone, Debug, Serialize)]
pub struct EventRecord {
    pub event_id: String,
    pub agent_id: String,
    pub agent_name: String,
    pub severity: String,
    pub rule_id: String,
    pub title: String,
    pub created_ts: f64,
    pub created_at: String,
    pub payload: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: i64,
    pub ts: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: Value,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditVerifyResult {
    pub ok: bool,
    pub total: usize,
    pub broken_at_seq: Option<i64>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct FleetMetricsSnapshot {
    pub backend: String,
    pub agents_total: usize,
    pub agents_online: usize,
    pub agents_ebpf: usize,
    pub events_total: usize,
    pub events_by_severity: BTreeMap<String, usize>,
    pub commands_pending: usize,
    pub commands_acked: usize,
    pub audit_entries: usize,
    pub alerts: AlertLogStats,
}

pub fn clean_str(val: Option<&str>, max_len: usize) -> String {
    val.unwrap_or("")
        .trim()
        .chars()
        .take(max_len)
        .collect()
}

pub fn valid_hash(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= MAX_HASH_LEN
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

pub fn valid_agent_id(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 64
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
