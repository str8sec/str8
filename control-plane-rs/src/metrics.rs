//! Prometheus 0.0.4 metrics rendering for str8-control-plane.

use crate::models::{FleetMetricsSnapshot, DECISION_ACTIONS};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

pub struct RuntimeCounters {
    pub started_at: Instant,
    pub requests_total: AtomicU64,
    pub auth_failures_total: AtomicU64,
    pub legacy_proxied_total: AtomicU64,
}

impl RuntimeCounters {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            requests_total: AtomicU64::new(0),
            auth_failures_total: AtomicU64::new(0),
            legacy_proxied_total: AtomicU64::new(0),
        }
    }
}

fn esc_label(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('"', "\\\"")
}

pub fn render_prometheus(counters: &RuntimeCounters, snap: &FleetMetricsSnapshot) -> String {
    let uptime = counters.started_at.elapsed().as_secs_f64();
    let reqs = counters.requests_total.load(Ordering::Relaxed);
    let auth_fail = counters.auth_failures_total.load(Ordering::Relaxed);
    let proxied = counters.legacy_proxied_total.load(Ordering::Relaxed);

    let mut out = String::with_capacity(2048);
    out.push_str("# HELP str8_control_plane_uptime_seconds Seconds since str8-control-plane started.\n");
    out.push_str("# TYPE str8_control_plane_uptime_seconds gauge\n");
    out.push_str(&format!(
        "str8_control_plane_uptime_seconds{{backend=\"{}\"}} {:.3}\n",
        esc_label(&snap.backend),
        uptime
    ));

    out.push_str("# HELP str8_control_plane_requests_total Total HTTP requests handled by str8-control-plane.\n");
    out.push_str("# TYPE str8_control_plane_requests_total counter\n");
    out.push_str(&format!("str8_control_plane_requests_total {reqs}\n"));

    out.push_str("# HELP str8_control_plane_auth_failures_total Rejected unauthenticated HTTP requests.\n");
    out.push_str("# TYPE str8_control_plane_auth_failures_total counter\n");
    out.push_str(&format!("str8_control_plane_auth_failures_total {auth_fail}\n"));

    out.push_str("# HELP str8_control_plane_legacy_proxied_total Requests forwarded via strangler-fig legacy proxy.\n");
    out.push_str("# TYPE str8_control_plane_legacy_proxied_total counter\n");
    out.push_str(&format!("str8_control_plane_legacy_proxied_total {proxied}\n"));

    out.push_str("# HELP str8_fleet_agents_total Total enrolled fleet agents registered in control plane.\n");
    out.push_str("# TYPE str8_fleet_agents_total gauge\n");
    out.push_str(&format!("str8_fleet_agents_total {}\n", snap.agents_total));

    out.push_str("# HELP str8_fleet_agents_online Currently online fleet agents.\n");
    out.push_str("# TYPE str8_fleet_agents_online gauge\n");
    out.push_str(&format!("str8_fleet_agents_online {}\n", snap.agents_online));

    out.push_str("# HELP str8_fleet_agents_ebpf_active Fleet agents reporting active Linux eBPF kernel telemetry.\n");
    out.push_str("# TYPE str8_fleet_agents_ebpf_active gauge\n");
    out.push_str(&format!("str8_fleet_agents_ebpf_active {}\n", snap.agents_ebpf));

    out.push_str("# HELP str8_fleet_events_total Stored security events in control plane.\n");
    out.push_str("# TYPE str8_fleet_events_total gauge\n");
    out.push_str(&format!("str8_fleet_events_total {}\n", snap.events_total));

    out.push_str("# HELP str8_fleet_events_by_severity Stored security events grouped by severity.\n");
    out.push_str("# TYPE str8_fleet_events_by_severity gauge\n");
    for (sev, cnt) in &snap.events_by_severity {
        out.push_str(&format!(
            "str8_fleet_events_by_severity{{severity=\"{}\"}} {cnt}\n",
            esc_label(sev)
        ));
    }

    out.push_str("# HELP str8_fleet_commands_total Active Response commands by status bucket.\n");
    out.push_str("# TYPE str8_fleet_commands_total gauge\n");
    out.push_str(&format!(
        "str8_fleet_commands_total{{state=\"pending\"}} {}\n",
        snap.commands_pending
    ));
    out.push_str(&format!(
        "str8_fleet_commands_total{{state=\"acked\"}} {}\n",
        snap.commands_acked
    ));

    out.push_str("# HELP str8_audit_chain_entries_total Total SHA-256 hash-chained audit entries.\n");
    out.push_str("# TYPE str8_audit_chain_entries_total gauge\n");
    out.push_str(&format!("str8_audit_chain_entries_total {}\n", snap.audit_entries));

    out.push_str("# HELP str8_alert_log_records_total Total outbound alert records stored.\n");
    out.push_str("# TYPE str8_alert_log_records_total gauge\n");
    out.push_str(&format!("str8_alert_log_records_total {}\n", snap.alerts.total));

    out.push_str("# HELP str8_hitl_decisions_total Registered HITL decisions grouped by status.\n");
    out.push_str("# TYPE str8_hitl_decisions_total gauge\n");
    for status in ["pending", "escalated", "resolved", "expired", "observed"] {
        let cnt = snap
            .alerts
            .decisions
            .by_status
            .get(status)
            .copied()
            .unwrap_or(0);
        out.push_str(&format!(
            "str8_hitl_decisions_total{{status=\"{status}\"}} {cnt}\n"
        ));
    }

    out.push_str("# HELP str8_hitl_decisions_by_action Resolved HITL decisions grouped by analyst action.\n");
    out.push_str("# TYPE str8_hitl_decisions_by_action gauge\n");
    for action in DECISION_ACTIONS {
        let cnt = snap
            .alerts
            .decisions
            .by_action
            .get(*action)
            .copied()
            .unwrap_or(0);
        out.push_str(&format!(
            "str8_hitl_decisions_by_action{{action=\"{action}\"}} {cnt}\n"
        ));
    }

    if let Some(mean) = snap.alerts.decisions.hitl_response_secs {
        out.push_str("# HELP str8_hitl_response_seconds_mean Mean HITL analyst response latency in seconds.\n");
        out.push_str("# TYPE str8_hitl_response_seconds_mean gauge\n");
        out.push_str(&format!("str8_hitl_response_seconds_mean {mean:.1}\n"));
    }

    out
}
