# Architecture Overview

Technical architecture of the **Agentic-Driven Open-Source SOAR** platform (`v1.1.0+`).

## 1. High-Level Layers

The platform separates endpoint telemetry, workflow orchestration, control-plane state, and analyst governance into four decoupled layers:

1. **Endpoint Fleet (`agent-rs` v0.4.0 + optional Wazuh Agent)**
   - **`soar-agent` (Rust)**: Lightweight cross-platform binary (Linux static musl, Windows, macOS) watching `~/Downloads`, `~/Desktop`, and removable USB media, plus native Windows/Linux Sysmon Event ID 1 process-chain detection (`process_chain.rs`, rules `110001-110044`). Computes streaming SHA-256 hashes (metadata only; file bytes never leave the host), filters benign exported chat media, monitors ransomware decoy canary files (`EventKind::Modify` and `EventKind::Remove`), executes local Active Response (`quarantine`, `restore`, `sinkhole`, `unsinkhole`, `scan`) with `14-20 ms` ACK reporting, and synchronizes `~/.soar-quarantine/manifest.json` (`Quarantine Vault`) via heartbeat.
   - **Wazuh Agent (Optional Legacy Mode)**: Enabled when `WAZUH_ENABLED=true` for traditional Wazuh Manager log collection and SIEM correlation.
2. **Agentic Orchestration & AI (`soar-flow` Rust Orchestrator / legacy `n8n` + `soar_mcp_server.py`)**
   - **`soar-flow` (Native Rust, `native-core` profile)** and legacy **`n8n` (`2.48.8`)**: Execute declarative playbooks in [`soar-flow-workflows/`](../../soar-flow-workflows/) (or [`legacy/n8n-workflows/`](../../legacy/n8n-workflows/)) for malware detection (including Sysmon/process-chain routing), phishing analysis, proactive URLhaus feeds, Telegram callback resolution, and SLA HITL escalation using native Rust nodes + SQLite WAL (`5.49 MiB` idle RAM vs `~455 MiB` in `n8n`).
   - **Multi-Provider AI Engine**: Runtime-configurable primary and fallback LLM routing (`Google Gemini`, `OpenAI GPT` with `max_completion_tokens` compatibility, `Anthropic Claude`, `Pollinations`, `Experiential Labs`, or custom OpenAI-compatible endpoints such as `Ollama`, `Groq`, or `vLLM`) via Dashboard Settings without restarting containers.
   - **External AI Agent MCP Server ([`scripts/soar_mcp_server.py`](../../scripts/soar_mcp_server.py))**: Pure Python stdlib JSON-RPC 2.0 server over stdio exposing fleet health, IoC reputation, and gated Active Response actions to external AI coding/SOC agents using least-privilege scoped API keys (`read:fleet`, `read:intel`, `write:actions`).
3. **Control Plane, Native Indexer & Threat Intelligence (`fleet-monitor` + `soar-indexer-rs` + `misp-index` + `alert-log`)**
   - **`fleet-monitor` (`scripts/fleet-monitor.py` + `scripts/fleet/`)**: Pure Python stdlib HTTP control plane backed by SQLite WAL (`state/events.db`) with modular packages (`ai_providers.py`, `users_cf.py`, `enrollment.py`, `soc_ops.py`, `scan_enrichment.py`, `security.py`, `totp.py`, `installers.py`). Owns differential-TTL verdict caching (malicious 7d, clean 24h, unknown 6h), persistent Active Response command queue with execution ACKs, Quarantine Vault manifest storage (`agent_quarantine_manifest`), alert triage lifecycle (`new`, `investigating`, `contained`, `false_positive`, `resolved`) with server-side filtering and ACK auto-sync, RBAC users with `token_version` session revalidation, scoped M2M API keys, encrypted AI/TI settings, and a SHA-256 hash-chained `audit_logs` table.
   - **`soar-indexer-rs` (`soar-indexer-rs/`)**: Native Rust Axum + SQLite WAL/FTS5 OpenSearch-compatible indexer (`:9200`) serving `/wazuh-alerts-*/_search` and `/api/mitre/hits` in `39.57 MiB` RAM for `441,132` documents (`WAZUH_ENABLED=false` cutover saves ~2.6-2.7 GiB server RAM compared to JVM OpenSearch + Wazuh Manager).
   - **`misp-index` (`scripts/misp-feed-sync.py`)**: Syncs CIRCL OSINT MISP feeds every 12h into local SQLite (`state/misp.db`) for zero-key IoC lookups.
   - **`alert-log` (`scripts/alert-log.py`)**: Tracks outbound Telegram delivery observability and stores pending/resolved HITL analyst decisions with SLA escalation support.
   - **External OSINT Sources**: VirusTotal, MalwareBazaar, AlienVault OTX, Google Safe Browsing, and URLScan.io.
4. **Dashboard & HITL Interfaces (`dashboard/` + Telegram + TUI)**
   - **Next.js 16.5 Web UI (`dashboard/`)**: Wazuh/OUI-styled SOC console with Overview Hub, Security Events, Threat Intel, Integrity Monitoring (FIM), Agents Management (with Quarantine Vault), Deploy Portal (`/install`), MITRE ATT&CK Matrix, Network Map, Web HITL Approval Queue, RBAC Users, and Settings.
   - **Telegram HITL (`tg-callback-poller.py`)**: Long-polling bot bridge (`getUpdates` -> n8n webhook) allowing analysts to approve or dismiss medium/high-confidence detections directly from Telegram inline buttons without exposing n8n webhooks publicly.
   - **Terminal UI (`scripts/fleet-tui.py`)**: SSH-friendly Python `curses` TUI reading the same `/api/fleet` and `/api/events` endpoints.

## 2. Confidence-Based Tiered Response Model

Instead of binary blocking or noisy rule-only alerting, every incident is evaluated through multi-source consensus and routed to one of three operational tiers:

| Tier | Trigger Criteria | Automated Action | Analyst Interaction |
|------|------------------|------------------|---------------------|
| **CRITICAL (Autonomous Containment)** | High-confidence consensus (e.g., VirusTotal >= 20 detections or confirmed GSB/URLhaus phishing) | Immediate `quarantine` or domain `sinkhole` | Real-time notification sent to Telegram and logged in Dashboard |
| **HIGH / AMBIGUOUS (HITL Gated)** | Moderate detections (`1-19` VT), MalwareBazaar/MISP hit with low VT, suspicious LOLBin/process chains, or unverified executables | Context synthesis + MITRE mapping prepared; no destructive OS action taken automatically | Analyst approves (`Quarantine` / `Block`) or marks `False Positive` via Telegram inline buttons or Dashboard HITL Queue; SLA auto-escalates overdue items |
| **INFO / BENIGN (Noise Suppression)** | Benign chat-export media, `0`-byte/temporary download files, or verified clean baseline files | Suppressed from Telegram and HITL queues | Recorded silently in `fleet-monitor` for audit and baseline visibility |

## 3. Security & Tamper-Evident Controls

- **Zero-Trust Ingress**: Cloudflare Access JWT (`cf-access-jwt-assertion`) verified cryptographically via RS256 JWKS (`CF_ACCESS_TEAM_DOMAIN` + `CF_ACCESS_AUD`), paired with signed HMAC session cookies (`soar_session`) revalidated against SQLite `active=1` & `token_version`, PBKDF2-HMAC-SHA256 (600,000 iterations), strict `DASHBOARD_ALLOWED_ORIGINS` CSRF validation, and HTTP security headers.
- **Active Response Safety**: Symlink rejection, canonicalized OS path denylists, protected infrastructure domain denylists (`localhost`, gateway/API domains), manifest-only file restoration (`Quarantine Vault`), and Windows cross-drive + `icacls` ACL hardening.
- **Tamper-Evident Audit Chain**: Sensitive control-plane mutations append to `audit_logs` with `prev_hash` + `entry_hash` (SHA-256) and automatic secret redaction, verifiable live via `GET /api/audit?verify=1`.
- **Container & Host Hardening**: Services in [`docker-compose.yml`](../../docker-compose.yml) run with `no-new-privileges:true`, dropped capabilities (`cap_drop: [ALL]`), bounded memory limits, log rotation, local loopback bindings (`127.0.0.1`), and `scripts/firewall-soar.sh` (`SOAR-HOST`, `SOAR-DOCKER`, `SOAR-HOST6`) dropping legacy Wazuh ports (`1514/1515/514/55000`) from non-loopback ingress when `WAZUH_ENABLED=false`.

## 4. Native Rust Core (`H6`) Cutover Mode

Setting `WAZUH_ENABLED=false` switches the stack from Wazuh Manager + JVM OpenSearch (`4,562 MiB` host RAM) to the Native Rust Core (`1,844-1,977 MiB` host RAM), routing process-chain telemetry from `soar-agent` v0.4.0 (`process_chain.rs`) directly through `fleet-monitor` and `n8n` while querying `soar-indexer-rs` (`:9200`, `39.57 MiB` RSS on `441,132` documents). See [`docs/evaluasi/EVALUASI-METRIK.md`](../evaluasi/EVALUASI-METRIK.md) (§14) for full empirical measurements.
