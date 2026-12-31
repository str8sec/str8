# `str8-control-plane` (`control-plane-rs`)

Unified Rust control plane for **str8 v2.0**, consolidating the Python `alert-log.py` HITL decision registry and hot-path `fleet-monitor.py` agent/event/command/audit endpoints into a single low-footprint Axum binary with pluggable storage.

## Capabilities

- **Pluggable Storage Backend**:
  - **SQLite (`sqlite:///path/to/db`)** (default): zero external dependencies, WAL journal mode, ideal for single-node self-host deployments.
  - **PostgreSQL (`postgres://...`)** (`--features postgres`): multi-node HA and `str8-cloud` deployments backed by [`migrations/postgres/001_init.sql`](migrations/postgres/001_init.sql).
- **100% Alert-Log & HITL API Parity**:
  - `GET /log`, `POST /log`, `GET /stats`, `GET /metrics`
  - `GET /decision/pending`, `POST /decision/pending`, `POST /decision/resolve`, `POST /decision/escalate`, `GET /decision/audit`
- **Core Fleet & Active Response API**:
  - `GET /api/fleet`, `POST /api/heartbeat` (`/api/agents/heartbeat`)
  - `POST /api/commands`, `GET /api/agents/commands`, `POST /api/agents/ack`
  - `POST /api/events`, `GET /api/events`
  - `GET /api/audit`, `POST /api/audit/verify` (SHA-256 hash-chained audit trail)
- **Strangler-Fig Migration Proxy**:
  - Set `STR8_CP_LEGACY_UPSTREAM=http://127.0.0.1:8080` to transparently forward unmigrated `/api/*` routes (such as WUI settings/SSO routes) to `fleet-monitor.py` during staged rollouts.
- **Security & Observability**:
  - Fail-closed constant-time Bearer token validation (`STR8_CP_TOKEN`, `FLEET_COMMAND_TOKEN`, or `ALERT_LOG_TOKEN`), per-agent poll tokens (`FLEET_AGENT_POLL_TOKENS_JSON`), and Prometheus 0.0.4 `/metrics`.

## Build & Test

```bash
# Default SQLite build & tests
cargo test --manifest-path control-plane-rs/Cargo.toml

# Build with PostgreSQL backend enabled
cargo build --release --manifest-path control-plane-rs/Cargo.toml --features postgres
```
