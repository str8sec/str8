-- str8-control-plane SQLite schema (WAL mode)

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT '',
    workflow TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);

CREATE TABLE IF NOT EXISTS hitl_decisions (
    dkey TEXT PRIMARY KEY,
    did TEXT NOT NULL,
    hash TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    agent_name TEXT NOT NULL DEFAULT '',
    filepath TEXT NOT NULL,
    filename TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    tier TEXT NOT NULL DEFAULT '',
    action_kind TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    workflow TEXT NOT NULL DEFAULT '',
    hitl INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    action TEXT,
    resolved_by TEXT,
    note TEXT,
    dst INTEGER NOT NULL DEFAULT 0,
    created_ts REAL NOT NULL,
    created_at TEXT NOT NULL,
    deadline_secs INTEGER NOT NULL DEFAULT 0,
    deadline_ts REAL,
    escalated_ts REAL,
    escalated_at TEXT,
    resolved_ts REAL,
    resolved_at TEXT,
    expired_ts REAL,
    expired_at TEXT,
    response_secs INTEGER
);
CREATE INDEX IF NOT EXISTS idx_hitl_did ON hitl_decisions(did);
CREATE INDEX IF NOT EXISTS idx_hitl_hash ON hitl_decisions(hash);
CREATE INDEX IF NOT EXISTS idx_hitl_status ON hitl_decisions(status);

CREATE TABLE IF NOT EXISTS hitl_decision_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    hash TEXT NOT NULL,
    did TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hitl_audit_hash ON hitl_decision_audit(hash);

CREATE TABLE IF NOT EXISTS fleet_agents (
    agent_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    os TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    cpu_pct REAL NOT NULL DEFAULT 0.0,
    mem_pct REAL NOT NULL DEFAULT 0.0,
    disk_pct REAL NOT NULL DEFAULT 0.0,
    ebpf_active INTEGER NOT NULL DEFAULT 0,
    last_seen_ts REAL NOT NULL,
    last_seen_at TEXT NOT NULL,
    meta_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS agent_commands (
    command_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    requested_by TEXT NOT NULL DEFAULT 'soar',
    status TEXT NOT NULL DEFAULT 'pending',
    result_message TEXT,
    created_ts REAL NOT NULL,
    created_at TEXT NOT NULL,
    acked_ts REAL,
    acked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_commands_agent_status ON agent_commands(agent_id, status);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL DEFAULT '',
    agent_name TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'INFO',
    rule_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    created_ts REAL NOT NULL,
    created_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_created_ts ON events(created_ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);

CREATE TABLE IF NOT EXISTS audit_chain (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
