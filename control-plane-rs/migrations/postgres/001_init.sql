-- str8-control-plane PostgreSQL schema (multi-node HA & str8-cloud)

CREATE TABLE IF NOT EXISTS alerts (
    id BIGSERIAL PRIMARY KEY,
    ts TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT '',
    workflow TEXT NOT NULL DEFAULT '',
    payload_json JSONB NOT NULL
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
    hitl BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'pending',
    action TEXT,
    resolved_by TEXT,
    note TEXT,
    dst BOOLEAN NOT NULL DEFAULT FALSE,
    created_ts DOUBLE PRECISION NOT NULL,
    created_at TEXT NOT NULL,
    deadline_secs BIGINT NOT NULL DEFAULT 0,
    deadline_ts DOUBLE PRECISION,
    escalated_ts DOUBLE PRECISION,
    escalated_at TEXT,
    resolved_ts DOUBLE PRECISION,
    resolved_at TEXT,
    expired_ts DOUBLE PRECISION,
    expired_at TEXT,
    response_secs BIGINT
);
CREATE INDEX IF NOT EXISTS idx_hitl_did ON hitl_decisions(did);
CREATE INDEX IF NOT EXISTS idx_hitl_hash ON hitl_decisions(hash);
CREATE INDEX IF NOT EXISTS idx_hitl_status ON hitl_decisions(status);

CREATE TABLE IF NOT EXISTS hitl_decision_audit (
    id BIGSERIAL PRIMARY KEY,
    created_at TEXT NOT NULL,
    hash TEXT NOT NULL,
    did TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hitl_audit_hash ON hitl_decision_audit(hash);

CREATE TABLE IF NOT EXISTS fleet_agents (
    agent_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    os TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    cpu_pct DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    mem_pct DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    disk_pct DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    ebpf_active BOOLEAN NOT NULL DEFAULT FALSE,
    last_seen_ts DOUBLE PRECISION NOT NULL,
    last_seen_at TEXT NOT NULL,
    meta_json JSONB NOT NULL DEFAULT '{}'::jsonb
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
    created_ts DOUBLE PRECISION NOT NULL,
    created_at TEXT NOT NULL,
    acked_ts DOUBLE PRECISION,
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
    created_ts DOUBLE PRECISION NOT NULL,
    created_at TEXT NOT NULL,
    payload_json JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_created_ts ON events(created_ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);

CREATE TABLE IF NOT EXISTS audit_chain (
    seq BIGSERIAL PRIMARY KEY,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
