<div align="center">

<img src="dashboard/public/images/str8-brand.jpeg" alt="str8 - Security Threat Response" width="680" />

# str8 (Security Threat Response)

**Autonomous AI-Driven Security Orchestration, Automation, and Response Platform Built on Native Rust Core (`soar-agent` + `soar-indexer-rs` + `soar-flow`), Legacy Compatibility, and Human-in-the-Loop Governance**

[![Status](https://img.shields.io/badge/status-active-success)](#)
[![Docs](https://img.shields.io/badge/docs-docs.str8sec.id-1D6FEA)](https://docs.str8sec.id)
[![Release](https://img.shields.io/badge/release-v2.1.0-006BB4)](https://github.com/str8sec/str8/releases/tag/v2.1.0)
[![CI](https://github.com/str8sec/str8/actions/workflows/ci.yml/badge.svg)](https://github.com/str8sec/str8/actions/workflows/ci.yml)
[![Architecture](https://img.shields.io/badge/architecture-Rust_Native_SOAR-006BB4)](#architecture)
[![Orchestrator](https://img.shields.io/badge/str8--flow-Rust-000000?logo=rust&logoColor=white)](https://github.com/str8sec/str8-flow)
[![Legacy](https://img.shields.io/badge/n8n_baseline-2.48.8-EA4B71?logo=n8n&logoColor=white)](legacy/n8n-workflows/)
[![Agent](https://img.shields.io/badge/soar--agent-Rust-000000?logo=rust&logoColor=white)](agent-rs/)
[![MCP](https://img.shields.io/badge/MCP-JSON--RPC_2.0-017D73)](scripts/soar_mcp_server.py)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://www.docker.com)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org)

Autonomous threat reasoning, multi-source threat intelligence consensus, external AI agent integration over MCP, and tiered containment (Autonomous + Human-in-the-Loop).

**Documentation:** [docs.str8sec.id](https://docs.str8sec.id) | **Website:** [str8sec.id](https://str8sec.id) | **Quick Start:** [1-Command Self-Host](https://docs.str8sec.id/getting-started/quickstart/) | **Sandbox:** [2-Minute Zero-Key Demo](https://docs.str8sec.id/getting-started/sandbox-demo/) | **Compare:** [How str8 Compares](https://docs.str8sec.id/getting-started/comparison/)

</div>

str8 is an open-source Security Threat Response (SOAR) platform for automated threat detection, AI-assisted triage, and active endpoint containment across Linux, Windows, and macOS workloads.

The platform combines a lightweight Rust endpoint agent (`soar-agent`), a native Rust workflow orchestrator (`str8-flow`) with n8n compatibility, an OpenSearch-compatible SQLite WAL/FTS5 indexer (`soar-indexer-rs`), a Python control plane (`fleet-monitor`), and a modern Web User Interface (`WUI`) for real-time observability and analyst governance.

---

## str8 capabilities

A brief overview of the core security and orchestration capabilities built into str8.

**Autonomous AI triage & multi-provider reasoning**

Every incident passing noise pre-filters is analyzed by an AI agent to produce structured reasoning, **MITRE ATT&CK** technique mapping, and containment recommendations. Primary and fallback providers (`Google Gemini`, `OpenAI GPT`, `Anthropic Claude`, `Pollinations`, `Experiential Labs`, and OpenAI-compatible custom endpoints such as `Ollama`, `Groq`, or `vLLM`), along with **Saved API Keys** and live model discovery, are configurable at runtime through the Dashboard Settings UI without restarting services.

**Endpoint detection, YARA/Sigma rules & process-chain telemetry**

Endpoints run the lightweight cross-platform Rust agent ([`agent-rs/`](agent-rs/)) supporting Linux, Windows, and macOS with pure-Rust local static inspection (`--static-rules` supporting `.json` and `.yar`/`.yara` YARA rules), Sigma YAML `process_creation` rules (`--sigma-rules`, rule `110100`), built-in Sysmon & Linux `/proc` `process_chain.rs` behavioral detection (`110001-110055`), optional Linux `aya` eBPF probes (`110060-110062`), and `14-20 ms` ACK reporting. Only file metadata and SHA-256 hashes leave the endpoint; raw file contents are never uploaded.

**File integrity monitoring (FIM)**

str8 monitors designated directories (`~/Downloads`, `~/Desktop`, USB mounts, and canary decoys), tracking changes in content hashes (`MD5`, `SHA1`, `SHA256`), permissions, ownership, inode, and timestamps. Each file event pairs host forensics with OSINT reputation pivots and one-click Active Response controls.

**Multi-source threat intelligence consensus**

Suspicious hashes and URLs are checked against a differential-TTL SQLite verdict cache (7 days malicious, 24 hours clean, 6 hours unknown), then evaluated via multi-source consensus across VirusTotal, MalwareBazaar, local MISP OSINT feeds, AlienVault OTX, Google Safe Browsing, and URLScan.io. Routine OS and baseline artifacts are suppressed cleanly to eliminate alert fatigue.

**Active response, Quarantine Vault & Firewall Blocking**

Autonomous and analyst-approved countermeasures isolate malicious files into a locked **Quarantine Vault** (`chmod 0000` / Windows ACLs), sinkhole phishing domains at the host level, and block malicious remote IPs via native OS firewalls (`block_ip` / `unblock_ip` over Linux `iptables`/`ip6tables`, Windows `netsh advfirewall`, and macOS `pfctl`, protected by an infrastructure IP allowlist). Endpoint state stays synchronized for reversible one-click restoration and full auditability.

**Universal external alert ingestion**

Ingest external detections directly into str8's SQLite event store and SHA-256 audit chain via `POST /api/ingest/{falco,suricata,generic}` (supported in both `fleet-monitor` and `control-plane-rs`, gated by Bearer/M2M `write:investigations` auth).

**Human-in-the-Loop (HITL) governance**

Confidence-based escalation ensures `CRITICAL` high-confidence threats are contained instantaneously, while `HIGH` or ambiguous incidents prepare full AI reasoning and mitigation context for human analyst approval via interactive Telegram callbacks or the Web Console HITL queue.

**Native Rust core (`str8-flow` + `soar-indexer-rs`)**

[`soar-indexer-rs`](soar-indexer-rs/) provides OpenSearch-compatible indexing over SQLite WAL/FTS5 in `39.57 MiB` RAM (eliminating ~2.6 GiB JVM/Wazuh overhead when `WAZUH_ENABLED=false`), paired with [`str8-flow`](https://github.com/str8sec/str8-flow) for sub-millisecond Rust workflow orchestration (`5.49 MiB` idle RAM) while retaining full legacy `n8n` and `Wazuh` compatibility.

**External AI agent integration (MCP & Scoped API Keys)**

Includes a pure Python stdlib **SOAR MCP Server** ([`scripts/soar_mcp_server.py`](scripts/soar_mcp_server.py)) implementing JSON-RPC 2.0 over stdio, paired with dual-channel 2FA-gated scoped API keys (`read:fleet`, `read:intel`, `write:actions`) and a copy-ready **Agent Setup Prompt** for Antigravity (`agy`), Claude Code, Codex, Cursor, and OpenCode.

---

## WUI

The str8 Web User Interface (`WUI`) provides a unified security console for alert investigation, endpoint forensics, MITRE ATT&CK coverage, fleet topology, and active containment.

**Authentication & Zero Trust Gate**

![str8 Login](docs/screenshots/str8-login.png)

**Modules overview**

![Modules overview](docs/screenshots/str8-overview.png)

**Security events**

![Security events](docs/screenshots/str8-events.png)

**Integrity monitoring**

![Integrity monitoring](docs/screenshots/str8-fim.png)

**Threat intelligence & AI reasoning**

![Threat Intel](docs/screenshots/str8-threat-intel.png)

**MITRE ATT&CK Matrix**

![MITRE ATT&CK](docs/screenshots/str8-mitre.png)

**Network map**

![Network map](docs/screenshots/str8-network-map.png)

**Fleet agents**

![Fleet agents](docs/screenshots/str8-agents.png)

---

## Architecture

![SOAR Architecture](docs/diagrams/arsitektur-soar.png)

Four core architectural layers:

| Layer | Components & Responsibilities |
|-------|-------------------------------|
| **Endpoint Fleet** | `soar-agent` v0.4.0 (Rust: FIM for `~/Downloads`, `~/Desktop`, USB; cross-platform `process_chain.rs` Sysmon & Linux `/proc` rules `110001-110055`; SHA-256 hashing; local Quarantine Vault + manifest heartbeat sync; on-demand scan; command ACKs) and optional `Wazuh Agent` (legacy/hybrid mode when `WAZUH_ENABLED=true`). |
| **Agentic Orchestration & AI** | `str8-flow` (Native Rust orchestrator, `5.49 MiB` idle RAM) / `n8n` (legacy compatibility), Multi-Provider AI Engine (dynamic Primary + Fallback LLM routing), and `soar_mcp_server.py` (MCP interface for external AI agents). |
| **Control Plane & Threat Intel** | `fleet-monitor` (Python stdlib + modular [`scripts/fleet/`](scripts/fleet/): SQLite durable event store, differential TTL verdict cache, Active Response command queue, RBAC with `token_version` revalidation, M2M API keys), `soar-indexer-rs` (Rust Axum + SQLite WAL/FTS5 `:9200` indexer), `misp-index` (CIRCL OSINT feed), VirusTotal, MalwareBazaar, AlienVault OTX, Google Safe Browsing, and URLScan.io. |
| **Dashboard & HITL Interface** | Next.js 16.5 `str8` Web UI (`WUI`), public zero-config agent installer portal (`/install`), `fleet-tui.py` (SSH curses TUI), and bidirectional Telegram Bot (`tg-callback-poller.py` + `alert-log.py`). |

Detailed architecture and flow references: [`docs/arsitektur/ARCHITECTURE.md`](docs/arsitektur/ARCHITECTURE.md), [`docs/arsitektur/FLOW.md`](docs/arsitektur/FLOW.md), [`docs/panduan/PANDUAN-DIAGRAM.md`](docs/panduan/PANDUAN-DIAGRAM.md).

---

## End-to-End Workflow

1. **Endpoint Detection**: A new or modified file is detected on an endpoint; `soar-agent` computes its SHA-256 hash and sends a lightweight payload (1-2 KB) to the `str8-flow` (or `n8n`) orchestrator webhook.
2. **Noise Filtering & Deduplication**: Temporary browser artifacts (`*.part`, `*.crdownload`), 0-byte files, post-quarantine delete events, and 5-minute duplicates are dropped before consuming external API quota.
3. **Threat Intel Synthesis**: Hashes are checked against the SQLite verdict cache (differential TTL: 7 days malicious, 24 hours clean, 6 hours unknown), then evaluated via multi-source consensus across VirusTotal, MalwareBazaar, MISP OSINT, and AlienVault OTX (or Google Safe Browsing + URLScan.io for phishing URLs).
4. **AI Agent Triage**: The active LLM generates contextual reasoning, MITRE ATT&CK mapping, and response recommendations, automatically failing over to the fallback provider if needed.
5. **Tiered Execution**: Autonomous containment for `CRITICAL` threats, analyst HITL approval via Telegram/Dashboard for `HIGH` threats, and silent baseline logging for `INFO`/`BENIGN` artifacts.
6. **Observability & Forensics**: All telemetry persists in SQLite (`events.db`), mirrors asynchronously to `soar-indexer-rs` (or Wazuh Indexer when `WAZUH_ENABLED=true`), and keeps endpoint quarantine state synchronized in the **Quarantine Vault** (`agent_quarantine_manifest`) with automatic triage updates upon ACK.

---

## Dashboard Module Separation

To avoid operational overlap across the SOC workflow, the three primary investigation views serve distinct purposes:

| Module | Perspective | Operational Goal |
|--------|-------------|------------------|
| **Security events** | Alert timeline & fleet aggregation | Track daily alert trends, top 5 active agents, server-side search and filtering (`q`, `severity`, `agent_id`, `24h`-`90d` or custom time ranges), pagination (`10`, `25`, `50`, `100`, `All`), CSV export, and quick Active Response on non-`INFO` alerts. |
| **Threat Intel** | IoC reputation & AI reasoning | Inspect AI verdict (`MALICIOUS`, `SUSPICIOUS`, `BENIGN`), active model reasoning, **MITRE ATT&CK** mapping, mitigation guidance, and OSINT pivots/quarantine controls for non-`INFO` artifacts. |
| **Integrity monitoring (FIM)** | Per-file inventory & host forensics | Audit monitored files by path with full metadata (`User`, `Group`, `Size`, `Inode`, `MD5`, `SHA1`, `SHA256`, `Permissions`), per-file change history, and Syscheck baseline assessment. |

Additional modules: **Overview Hub**, **Agents Management & Detail** (with host risk indicators, per-agent **Command Execution ACK History**, **Quarantine Vault** manifest sync & one-click restore, and **Poll Token Rotation / Revocation**), **Deploy agent** (and public `/install` portal with SHA-256 verification and one-time `claim_secret` pickup), **MITRE ATT&CK Matrix** (live 30-day rule telemetry backed by `soar-indexer-rs`), **Network map** (with host risk indicators), **Users (RBAC)**, **API Keys (Step-Up 2FA + one-click AI Agent Onboarding Prompt)**, **Settings (AI Engine with auto-persisted Saved API Keys, per-key diagnostics & OpenAI `max_completion_tokens` compatibility, Threat Intel Policy, Persistent Command Queue, and SHA-256 Hash-Chained Audit Trail)**, **Alert Triage Lifecycle** (`new`, `investigating`, `contained`, `false_positive`, `resolved` with server-side filtering and auto-triage sync), **Web Dashboard HITL Approval Queue**, and **URL Deep-Linking**.

---

## Technology Stack

| Component | Role | Baseline |
|-----------|------|----------|
| **str8-flow** | Native Rust SOAR workflow engine (`native-core` profile, Axum + SQLite WAL + React Flow) | Rust ([`str8sec/str8-flow`](https://github.com/str8sec/str8-flow)) |
| **soar-indexer-rs** | Native Rust Core (`H6`): Axum + SQLite WAL/FTS5 OpenSearch-compatible indexer (`:9200`) | Rust (`soar-indexer-rs/`) |
| **Wazuh Manager & Indexer** | Optional legacy SIEM / OpenSearch backend (`WAZUH_ENABLED=true`) | 4.14.10 |
| **n8n** | Optional legacy playbook orchestration engine | 2.48.8 |
| **soar-agent** | Lightweight endpoint agent v0.4.0: FIM, `process_chain.rs`, SHA-256, Quarantine Vault, scan | Rust (`agent-rs/`) |
| **fleet-monitor** | Control plane API, SQLite store, VT/OSINT cache, RBAC (`token_version`) & M2M keys | Python 3.12 stdlib (`scripts/fleet/`) |
| **dashboard** | `str8` Web UI, `/install` portal, auth & RBAC API proxy | Next.js 16.5 (App Router) |
| **soar_mcp_server.py** | JSON-RPC 2.0 stdio MCP server for external AI agents | Python 3 stdlib |
| **misp-index & alert-log** | CIRCL OSINT MISP feed sync and outbound Telegram alert observability | Python 3.12 stdlib |
| **Cloudflare Zero Trust** | Tunnel ingress + Cloudflare Access SSO and session logout (`/cdn-cgi/access/logout`) | Cloudflare Access |

---

## Setup & Quick Start

### 1. Self-Host Quick Start (1-Command, Native Rust Core)

Deploy the full Native Rust Core stack (`str8-flow` + `soar-indexer-rs` + `fleet-monitor` + `dashboard`) with pre-built GHCR images and auto-generated internal secrets:

```bash
# Local / internal server (HTTP on http://localhost:3000)
curl -fsSL https://raw.githubusercontent.com/str8sec/str8/main/deploy/selfhost/install.sh | bash

# Production VPS with automatic HTTPS via Caddy
curl -fsSL https://raw.githubusercontent.com/str8sec/str8/main/deploy/selfhost/install.sh | sudo bash -s -- --domain str8.yourcompany.com
```

To enable Telegram HITL alerts and health monitoring, append `--with-telegram` and configure `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` in `.env` (or configure Slack Block Kit HITL, Discord, Microsoft Teams, PagerDuty, and signed webhooks in Dashboard **Settings -> Alert Channels**). To pin a specific SemVer release instead of `latest`, pass `--version 2.1.0` (multi-arch `linux/amd64` and `linux/arm64`, with bundled Linux, Windows, and macOS endpoint binaries, `SHA256SUMS.txt`, and GitHub build provenance attestations). Day-2 updates run with:

```bash
docker compose pull && docker compose up -d
```

### 2. Legacy / Source Development Bootstrap (Wazuh + n8n)
```bash
# Copy .env.example to .env and populate required tokens and API keys
cp .env.example .env

# Run idempotent server bootstrap (Docker Compose, Native Rust Core / legacy n8n workflow sync)
bash deploy/setup-server.sh
```

> Required `.env` secrets for full operation: `FLEET_COMMAND_TOKEN`, `FLEET_AGENT_POLL_TOKENS_JSON`, and `DASHBOARD_LOGIN_TOKEN` (minimum 32 random characters, no placeholder prefixes).

### 3. Zero-Config Endpoint Enrollment
Open the installer portal at **`https://str8.yourcompany.com/install`** (or **Deploy agent** inside the dashboard) and choose your target platform:
- **Linux**: single-line installer `curl -sSL https://str8.yourcompany.com/api/enroll/script/linux | sudo bash`, `.deb` package, or NixOS module ([`deploy/nixos/`](deploy/nixos/)).
- **Windows**: PowerShell enrollment script (`deploy/install-agent-windows.ps1`) or portal one-liner.
- **macOS**: Darwin installer script from `/install`.
- **Wazuh Agent / Other OS**: standard Wazuh Agent commands for FreeBSD/Solaris/AIX/Source and fleet-wide Ansible rollout ([`deploy/ansible/`](deploy/ansible/)).

Newly enrolled hosts enter **Pending Approvals** and activate immediately once approved by an Admin in the dashboard.

### 4. External AI Agent Integration (MCP & API Keys)
1. Navigate to **Settings -> API Keys & Agent Access** in the dashboard (gated by dual-channel Email + Telegram 2FA).
2. Generate an API key with least-privilege scopes (`read:fleet`, `read:intel`, `write:actions`).
3. Copy the built-in **AI Agent Setup Prompt** and cURL snippets from the guide, or register `scripts/soar_mcp_server.py` as an MCP server in your AI client.

---

## Security & Governance

- **Cryptographic Zero-Trust & RBAC**: Verifies **Cloudflare Access** JWTs (`cf-access-jwt-assertion`) cryptographically via RS256 JWKS (`CF_ACCESS_TEAM_DOMAIN` + `CF_ACCESS_AUD`) and rejects unverified raw identity headers. Supports signed HMAC session cookies (`soar_session`), PBKDF2-HMAC-SHA256 (600,000 iterations), CSRF Origin validation, and strict HTTP security headers (CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) across `admin`, `analyst`, and `viewer` roles.
- **Persistent Command Queue & Execution ACK**: Active Response commands (`quarantine`, `restore`, `sinkhole`, `unsinkhole`, `block_ip`, `unblock_ip`, `scan`) persist in SQLite (`commands` table) across restarts and track end-to-end execution status (`queued -> delivered -> succeeded / failed / expired`) via authenticated agent ACKs (`POST /api/commands/ack`).
- **Tamper-Evident SHA-256 Audit Trail**: Every sensitive control-plane action (logins, RBAC user changes, API key creation/revocation, agent enrollment/rotation/revocation, command dispatch/ACK, triage updates, HITL resolution, and AI/TI settings changes) is recorded in a SHA-256 hash-chained `audit_logs` table with live chain verification (`GET /api/audit?verify=1`).
- **Active Response Safety & Cross-Platform Parity**: Symlink rejection, canonicalized OS path denylists, protected infrastructure domain denylists, manifest-bound file restoration, Windows cross-drive (`ERROR_NOT_SAME_DEVICE=17`) and `icacls` ACL hardening, and ransomware decoy canary monitoring (`EventKind::Modify` & `EventKind::Remove`, rule `100004`).
- **Credential Hygiene & At-Rest Encryption**: Runtime secrets remain strictly in `.env` (gitignored), stored AI/TI provider keys are encrypted at rest (`SOAR_SETTINGS_ENCRYPTION_KEY`), and endpoint file contents never leave the host.

---

## Benchmarks & Empirical Evaluation

All metrics below are measured directly against live deployments (`scripts/benchmark-soar.py` and `scripts/benchmark-llm-consistency.py`), with raw JSON datasets stored in [`docs/evaluasi/`](docs/evaluasi/).

| Metric | Measured Result | Sample / Scope | Source |
|--------|-----------------|----------------|--------|
| **Malware Auto-Containment MTTR (Rust stack)** | **3.00s** mean (median `2.89s`, range `1.21-4.23s`, P95 `4.17s`) | `N=30`, EICAR file dropped -> quarantined by `soar-agent`, `30/30` contained | [`bench-mttr-drop-20261225.json`](docs/evaluasi/bench-mttr-drop-20261225.json) |
| **Malware Auto-Containment MTTR (Wazuh-era stack)** | **1.68s** mean (median `1.42s`, range `1.21-2.42s`) | `N=15`, warm VT cache, Wazuh FIM -> quarantine | [`EVALUASI-METRIK.md`](docs/evaluasi/EVALUASI-METRIK.md) |
| **Webhook ACK Latency (`rust-agent-ravi` run)** | **0.04s** mean (median `0.03s`, P95 `0.05s`) | `N=30`, n8n accepts the alert (`Workflow was started`); **not** containment time | [`bench-rust-mttr-malware.json`](docs/evaluasi/bench-rust-mttr-malware.json) |
| **Phishing Domain Sinkhole MTTR (Wazuh-era stack)** | **2.13s** mean (range `1.83-2.44s`) | `N=5`, Google Safe Browsing fast path | [`EVALUASI-METRIK.md`](docs/evaluasi/EVALUASI-METRIK.md) |
| **End-to-End Verdict Pipeline Latency** | **3.00s** mean (P95 `4.09s`, `0/30` timeouts) | `N=30`, live VT + OTX lookup -> `fleet-log` | [`bench-mttr-fleet-20260915-N30.json`](docs/evaluasi/bench-mttr-fleet-20260915-N30.json) |
| **Phishing Pipeline Latency (Native Rust Core)** | **10.25s** mean (P95 `12.67s`, `0/10` timeouts) | `N=10`, injection -> GSB -> `fleet-log` | [`bench-phishing-e2e-20261205.json`](docs/evaluasi/bench-phishing-e2e-20261205.json) |
| **HITL Automated Dispatch Overhead** | **21.05s** Telegram prep + **0.07s** Wazuh AR dispatch | `N=5` (automated portion; ~18s is cloud LLM call) | [`bench-mttr-hitl-20261008.json`](docs/evaluasi/bench-mttr-hitl-20261008.json) |
| **False-Positive Suppression** | **8/8** benign files suppressed (95% CI `63-100%`) | `N=8` mixed extensions vs `8` raw Wazuh FIM alerts; small sample | [`EVALUASI-METRIK.md`](docs/evaluasi/EVALUASI-METRIK.md) |
| **False-Negative Rate (labelled malware)** | **10.0%**, `3/30` missed (95% CI `2.1-26.5%`); `25/30` auto-quarantined, `2/30` sent to analyst review | `N=30` hashes from Unit 42 and Sophos reports. Unknown documents and archives are logged without review (`30/30`) | [`bench-fn-rate-20261225.json`](docs/evaluasi/bench-fn-rate-20261225.json) |
| **Webhook Intake Rate (short burst)** | **34.11 req/s** (`142.12 ms` avg) / **29.49 req/s** (second run) | `N=20`, concurrency `5`, under 1s total; counts accepted requests, not completed verdicts | [`bench-load.json`](docs/evaluasi/bench-load.json), [`bench-rust-load.json`](docs/evaluasi/bench-rust-load.json) |
| **VT Verdict Cache Hit Rate** | **41.7%** (`10/24` lookups, saves free-tier 4 req/min quota) | `N=12` cold/hot runs | [`bench-vt-cold-vs-cache-20261008.json`](docs/evaluasi/bench-vt-cold-vs-cache-20261008.json) |
| **LLM Guardrail & Prompt-Injection Resilience** | **100%** rule adherence (`34/35` API successes, Jaccard `0.450`) | `7` scenarios x `N=5` (incl. malicious filename injection) | [`bench-llm-consistency-20261022.json`](docs/evaluasi/bench-llm-consistency-20261022.json) |
| **Rust Endpoint Agent Footprint** | **~5.4 MB** Linux / **~12 MB** Windows binary, **~7-10 MB** RSS | >90% RAM reduction vs traditional Wazuh agent (~80-150 MB) | [`PERBANDINGAN-PENELITIAN.md`](docs/ilmiah/PERBANDINGAN-PENELITIAN.md) |
| **Native Rust SOAR Core (`H6`)** | Server RAM **1,844-1,977 MiB** (down from `4,562 MiB`); `soar-indexer-rs` **39.57 MiB** (`441,132` docs, `4.92 ms` 30d agg, `12.34 queries/s`, `0` errors); **14-20 ms** quarantine/restore ACK | `N=30` (`concurrency=5`), `WAZUH_ENABLED=false` cutover | [`bench-native-core-20261203.json`](docs/evaluasi/bench-native-core-20261203.json) |

---

## Platform & Research Comparison

Detailed empirical comparisons are documented in [`docs/ilmiah/N8N-VS-SHUFFLE.md`](docs/ilmiah/N8N-VS-SHUFFLE.md) and [`docs/ilmiah/PERBANDINGAN-PENELITIAN.md`](docs/ilmiah/PERBANDINGAN-PENELITIAN.md).

### n8n vs Shuffle SOAR (Empirical Architecture Selection)

| Dimension | Weight | n8n (This Project) | Shuffle SOAR |
|-----------|--------|--------------------|--------------|
| **Code Execution Flexibility** | High | **4/5** (JS/TS Code nodes, HTTP + parse + cache in one node) | 2/5 (requires custom Python Shuffle Apps per logic block) |
| **State & Cache Persistence** | High | **5/5** (built-in `staticData` + paired `fleet-monitor` SQLite cache) | 1/5 (no built-in workflow state persistence) |
| **Built-In Security Integrations** | Medium | 2/5 (custom HTTP integrations for Wazuh/VT/GSB/MISP) | **4/5** (built-in security apps out of the box) |
| **Observability & Debugging** | Medium | **4/5** (execution history, pin data, `/metrics`) | 3/5 (execution history, no native Prometheus endpoint) |
| **Deployment & Memory Overhead** | Medium | **4/5** (~370 MB RAM, single container + SQLite) | 2/5 (~800 MB RAM, Elasticsearch/PostgreSQL + multi-container) |
| **Human-in-the-Loop (HITL)** | Medium | **4/5** (Telegram inline callbacks + Web Dashboard queue + SLA) | 3/5 (app-based callback handling) |
| **Weighted Overall Score** | | **3.8 / 5** | **2.5 / 5** |

### Positioning vs Existing Open-Source & Commercial SOAR

- **vs Rule-Only Wazuh / 1-Way Alerting**: Raw FIM rules alert on every new file; VT/MalwareBazaar/MISP gating suppressed all 8 benign test files (`N=8`) while isolating high-confidence threats autonomously.
- **vs Commercial SOAR (Cortex XSOAR, Splunk SOAR)**: Commercial platforms target large enterprise SOCs with broad SaaS/IAM/cloud connectors at high licensing cost. This project targets SMEs and research labs with zero software license cost, transparent self-hosted workflows, reversible containment (`quarantine` + `restore`, `sinkhole` + `unsinkhole`), and native MCP agent access.
- **MITRE ATT&CK Coverage**: Covers endpoint malware execution (`T1204.002`, `T1059`, `T1027`, `T1036`), phishing initial access (`T1566.002`, `T1189`), LOLBin & pre-encryption ransomware chains (`T1059.001`, `T1059.006`, `T1105`, `T1140`, `T1197`, `T1218.005/.010/.011`, `T1490`), persistence (`T1547.001`, `T1053.005`). Response and monitoring actions are mapped to MITRE D3FEND instead (`D3-CQ`, `D3-RF`, `D3-DNSDL`, `D3-FIM`, `D3-SDM`). See [`docs/ilmiah/MITRE-ATTACK-MAPPING.md`](docs/ilmiah/MITRE-ATTACK-MAPPING.md).

---

## Documentation Index

English guides live in [`docs/en/`](docs/en/), while extended evaluation and engineering notes in [`docs/`](docs/) are maintained in Indonesian:

| Document | Language | Purpose |
|----------|----------|---------|
| [`docs/en/ARCHITECTURE.md`](docs/en/ARCHITECTURE.md) | English | v1.1.0+ architecture, control plane, MCP, and tiered autonomy model |
| [`docs/en/DEPLOYMENT.md`](docs/en/DEPLOYMENT.md) | English | Server bootstrap, `.env` configuration, endpoint enrollment, and verification |
| [`docs/en/THREAT-MODEL.md`](docs/en/THREAT-MODEL.md) | English | Threat model, user-space endpoint boundaries, and control plane trust model |
| [`docs/en/LEGACY-DEPRECATION.md`](docs/en/LEGACY-DEPRECATION.md) | English | Deprecation timeline and separation policy for legacy n8n and Wazuh paths |
| [`CHANGELOG.md`](CHANGELOG.md) | English | Release history from `v0.2.0` through `v2.1.0` |
| [`ROADMAP.md`](ROADMAP.md) | English | Shipped milestones and upcoming product roadmap (Stages 1-3) |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | English | Contribution guidelines, GPL-2.0 terms, and local test suite commands |
| [`docs/evaluasi/EVALUASI-METRIK.md`](docs/evaluasi/EVALUASI-METRIK.md) | Indonesian | Quantitative evaluation methodology, MTTR, FP/FN, throughput, and LLM tests |
| [`docs/ilmiah/N8N-VS-SHUFFLE.md`](docs/ilmiah/N8N-VS-SHUFFLE.md) | Indonesian | Empirical scoring and trade-off analysis between n8n and Shuffle |
| [`docs/ilmiah/PERBANDINGAN-PENELITIAN.md`](docs/ilmiah/PERBANDINGAN-PENELITIAN.md) | Indonesian | Literature and open-source SOAR feature matrix (15 reference systems) |
| [`docs/ilmiah/MITRE-ATTACK-MAPPING.md`](docs/ilmiah/MITRE-ATTACK-MAPPING.md) | Indonesian | Playbook and Wazuh/Sysmon rule mapping to MITRE ATT&CK v15.1 |
| [`docs/panduan/PANDUAN-AI-AGENT-MCP.md`](docs/panduan/PANDUAN-AI-AGENT-MCP.md) | Indonesian | Connecting external AI agents via `scripts/soar_mcp_server.py` |
| [`docs/insiden/2026-11-22-trojan-yogi-nixbox.md`](docs/insiden/2026-11-22-trojan-yogi-nixbox.md) | Indonesian | Real-world `trojan.yogi/gencirc` containment & 4-layer static RE report |

---

## Repository Structure

```text
str8/
├── LICENSE                         # GNU GPL v2.0 license
├── docker-compose.yml              # str8-flow, fleet-monitor, control-plane-rs profile, dashboard, soar-indexer, health-monitor, poller, misp-index
├── docker-compose.selfhost.yml     # 1-command GHCR self-host stack with optional Caddy HTTPS and Telegram profiles
├── agent-rs/                       # soar-agent (Rust): FIM, canary, YARA/JSON static detect, Sigma + process_chain.rs, optional aya eBPF probes, quarantine, sinkhole, block_ip firewall
├── control-plane-rs/               # Unified Rust Axum control plane (str8-control-plane, SQLite WAL + optional PostgreSQL, /api/ingest/{falco,suricata,generic})
├── soar-indexer-rs/                # Native Rust OpenSearch-compatible indexer (Axum + SQLite WAL/FTS5, 39.57 MiB RAM)
├── soar-tui/                       # Read-only terminal dashboard (Rust + OpenTUI): fleet, events, HITL queue, quarantine, cases
├── soar-flow-workflows/            # Declarative playbooks for str8-flow (native Rust orchestrator)
├── dashboard/                      # Next.js 16.5 str8 Web UI (OUI primitives, /install, first-run setup, Alert Channels, API proxies)
├── deploy/                         # setup-server.sh, selfhost/install.sh, soar-flow-setup.py, n8n-setup.py, Ansible, NixOS
├── packaging/                      # .deb builder, Homebrew formula, and Winget manifest templates for soar-agent
├── scripts/
│   ├── fleet-monitor.py            # Control plane API, SQLite store, VT/OSINT cache, RBAC, API keys, Prometheus /metrics
│   ├── fleet/                      # Modular control-plane packages (ai_providers, notifications, metrics, api_keys, events_store, settings_store, users_cf, enrollment, soc_ops, security, totp, installers, scan_enrichment, indexer, http_routes)
│   ├── soar_mcp_server.py          # JSON-RPC 2.0 stdio MCP server for external AI agents
│   ├── demo-sandbox.py             # 2-minute zero-API-key sandbox demo seeder
│   ├── fleet-tui.py                # Terminal dashboard (curses, stdlib-only fallback)
│   ├── health-monitor.py           # Pipeline & container health monitor
│   └── tg-callback-poller.py       # Outbound-only Telegram HITL callback long-poller
├── legacy/                         # Frozen baseline archive (n8n-workflows/, config/wazuh/, custom-n8n.py, patch-n8n-*.py)
└── docs/                           # Architecture, threat model, evaluation datasets, and incident reports (full site: https://docs.str8sec.id)
```

---

## Local Verification & Tests

### Zero-Key Sandbox Demo (2-Minute Evaluation)

Test the Web UI, Quarantine Vault, MITRE ATT&CK matrix, and HITL approval queue immediately on a fresh self-host stack without configuring VirusTotal, Telegram, or LLM API keys:

```bash
# Preview the synthetic payloads offline
python3 scripts/demo-sandbox.py --dry-run

# Seed 2 sandbox endpoints + 5 scenarios (EICAR quarantine, unknown .elf HITL, LOLBin chain, phishing sinkhole, Suricata ingest + block_ip)
python3 scripts/demo-sandbox.py --env-file .env
```

### Automated Test Suites

```bash
# Dashboard unit tests (51/51), ESLint, TypeScript check, and Next.js production build
npm --prefix dashboard run check

# Full Python Backend, SOC Ops, MCP, Ingest, AR & Setup test suites
python3 -m unittest discover -s scripts -p 'test_*.py'
python3 -m unittest discover -s deploy -p 'test_*.py'

# Rust soar-agent, control-plane-rs & soar-indexer-rs unit tests
cargo test --manifest-path agent-rs/Cargo.toml
cargo test --manifest-path control-plane-rs/Cargo.toml
cargo test --manifest-path soar-indexer-rs/Cargo.toml
```

---

## License

Licensed under the **GNU General Public License v2.0** ([`LICENSE`](LICENSE)). Individual components and optional integrations follow their respective licenses:
**soar-agent / soar-indexer-rs** (GPL-2.0), **Wazuh** (GPLv2), **str8-flow** (Apache-2.0 / MIT via `z8run`), **n8n** (Sustainable Use License).
