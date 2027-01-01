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
    #[serde(alias = "id")]
    pub agent_id: String,
    #[serde(default, alias = "name")]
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
    pub id: String,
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
    #[serde(alias = "id")]
    pub command_id: String,
    pub agent_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, alias = "output", alias = "result")]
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

fn is_disallowed_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_link_local()
        || o[0] == 0
}

fn validate_ip_target(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.contains('%') {
        return Err(format!("invalid IP target '{raw}'"));
    }
    let ip: std::net::IpAddr = trimmed
        .parse()
        .map_err(|_| format!("invalid IP target '{raw}'"))?;
    let disallowed = match ip {
        std::net::IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        std::net::IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xffc0) == 0xfe80
                || v6.to_ipv4_mapped().map(is_disallowed_ipv4).unwrap_or(false)
        }
    };
    if disallowed {
        return Err(format!("protected or non-routable IP target '{ip}'"));
    }
    Ok(ip.to_string())
}

fn validate_domain_target(raw: &str) -> Result<String, String> {
    let dom = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if dom.is_empty()
        || dom.len() > 253
        || dom.starts_with('.')
        || dom.starts_with('-')
        || dom.contains("..")
        || !dom.contains('.')
        || dom.chars().any(|c| c.is_whitespace() || c.is_control())
        || dom.parse::<std::net::IpAddr>().is_ok()
    {
        return Err(format!("invalid domain target '{raw}'"));
    }
    for label in dom.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid domain target '{raw}'"));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric()
            || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(format!("invalid domain target '{raw}'"));
        }
    }
    const PROTECTED_DOMAINS: &[&str] = &[
        "localhost",
        "localdomain",
        "local",
        "internal",
        "lan",
        "github.com",
        "cloudflare.com",
        "tailscale.com",
        "google.com",
        "googleapis.com",
        "microsoft.com",
        "apple.com",
        "wazuh.com",
        "virustotal.com",
        "telegram.org",
    ];
    if PROTECTED_DOMAINS
        .iter()
        .any(|p| dom == *p || dom.ends_with(&format!(".{p}")))
    {
        return Err(format!("protected domain target '{dom}'"));
    }
    Ok(dom)
}

fn validate_path_target(raw: &str, action: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > MAX_STR_LEN || raw.chars().any(|c| c.is_control()) {
        return Err("invalid path target".into());
    }
    if raw.starts_with("\\\\") || raw.starts_with("//") {
        return Err("UNC/network path targets are not allowed".into());
    }
    let bytes = raw.as_bytes();
    let is_unix_abs = raw.starts_with('/');
    let is_win_abs = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    if !is_unix_abs && !is_win_abs {
        return Err("path target must be absolute".into());
    }

    let rest = if is_unix_abs { &raw[1..] } else { &raw[3..] };
    let mut segments: Vec<&str> = Vec::new();
    for seg in rest.split(['/', '\\']) {
        if seg == ".." || seg == "." {
            return Err("path traversal segments ('.' or '..') are not allowed".into());
        }
        if !seg.is_empty() {
            segments.push(seg);
        }
    }

    if is_unix_abs {
        if segments.is_empty() {
            return Err("protected system root path '/' is not allowed".into());
        }
        const PROTECTED_UNIX: &[&str] = &[
            "etc", "usr", "bin", "sbin", "boot", "lib", "lib64", "proc", "sys", "dev",
        ];
        if PROTECTED_UNIX.contains(&segments[0]) {
            return Err(format!("protected system path '/{}' is not allowed", segments[0]));
        }
    } else {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        if segments.is_empty() {
            if drive == 'c' || action != "scan" {
                return Err("protected or bare drive root target is not allowed".into());
            }
        } else if drive == 'c' && segments[0].eq_ignore_ascii_case("windows") {
            return Err("protected system path 'C:\\Windows' is not allowed".into());
        }
    }

    Ok(raw.to_string())
}

/// Shared command validation enforced by both SQLite and PostgreSQL stores.
pub fn validate_command(raw_action: &str, raw_target: &str) -> Result<(String, String), String> {
    let action = clean_str(Some(raw_action), 32).to_ascii_lowercase();
    let target = clean_str(Some(raw_target), MAX_STR_LEN);
    if target.is_empty() {
        return Err("target is required".into());
    }
    if target.chars().any(|c| c.is_control()) {
        return Err("target contains control characters".into());
    }
    let normalized_target = match action.as_str() {
        "quarantine" | "restore" | "unquarantine" | "scan" => {
            validate_path_target(&target, &action)?
        }
        "block_ip" | "unblock_ip" => validate_ip_target(&target)?,
        "sinkhole" | "unsinkhole" => validate_domain_target(&target)?,
        "isolate" => {
            if target.len() > 128
                || !target
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
            {
                return Err(format!("invalid isolate target '{target}'"));
            }
            target
        }
        _ => return Err(format!("unsupported action '{action}'")),
    };
    Ok((action, normalized_target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_command_enforces_allowlist_and_per_action_targets() {
        // Valid commands
        assert_eq!(
            validate_command("quarantine", "/tmp/eicar.com").unwrap(),
            ("quarantine".into(), "/tmp/eicar.com".into())
        );
        assert_eq!(
            validate_command("unquarantine", "/home/user/Downloads/a.bin").unwrap(),
            ("unquarantine".into(), "/home/user/Downloads/a.bin".into())
        );
        assert_eq!(
            validate_command("block_ip", "198.51.100.42").unwrap(),
            ("block_ip".into(), "198.51.100.42".into())
        );
        assert_eq!(
            validate_command("sinkhole", "Evil-C2.Example.Test.").unwrap(),
            ("sinkhole".into(), "evil-c2.example.test".into())
        );
        assert!(validate_command("scan", "G:\\").is_ok());

        // Unsupported action
        assert!(validate_command("exec_shell", "rm -rf /").is_err());

        // Bad IP targets
        for bad_ip in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "0.1.2.3",
            "169.254.169.254",
            "fe80::1",
            "fe80::1%eth0",
            "2001:db8::1%eth0",
            "not-an-ip",
        ] {
            assert!(
                validate_command("block_ip", bad_ip).is_err(),
                "must reject IP {bad_ip}"
            );
        }

        // Bad domain targets
        for bad_dom in [
            "localhost",
            "github.com",
            "bad domain.com",
            "evil.com\n127.0.0.1 x",
            "-bad.example.test",
            "198.51.100.1",
        ] {
            assert!(
                validate_command("sinkhole", bad_dom).is_err(),
                "must reject domain {bad_dom}"
            );
        }

        // Bad path targets
        for bad_path in [
            "relative/path.bin",
            "/tmp/../etc/passwd",
            "/tmp/./file.bin",
            "/etc/shadow",
            "/usr/bin/bash",
            "/bin/sh",
            "/sbin/init",
            "/boot/vmlinuz",
            "/lib/libc.so",
            "/proc/1/mem",
            "/sys/kernel",
            "C:\\Windows\\System32\\cmd.exe",
            "\\\\server\\share\\file.exe",
        ] {
            assert!(
                validate_command("quarantine", bad_path).is_err(),
                "must reject path {bad_path}"
            );
        }
    }
}
