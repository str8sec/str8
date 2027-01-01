# Changelog

All notable changes to **str8** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.1.0] - 2027-01-01

### Added
- **Pure-Rust YARA (`.yar`/`.yara`) and Sigma YAML (`process_creation`) rule loaders in `soar-agent`** (`agent-rs/src/static_detect.rs`, `agent-rs/src/sigma_rules.rs`, `docs/examples/yara-rules.example.yar`, `docs/examples/sigma-process.example.yml`): `--static-rules` / `SOAR_STATIC_RULES` now accepts `.json`, `.yar`/`.yara`, or a directory containing mixed rule files (supporting `meta`, ASCII/`nocase`/`wide` UTF-16LE/`{ hex }` strings, and `all`/`any`/`N of them` conditions); `--sigma-rules` / `SOAR_SIGMA_RULES` loads Sigma `process_creation` YAML rules (`110100`) with `contains`, `contains|all`, `endswith`, `startswith`, `selection*`/`filter*`, and MITRE `attack.t*` tag extraction across Windows Sysmon and Linux `/proc` loops.
- **Reversible network IP Active Response (`block_ip` / `unblock_ip`)** (`agent-rs/src/firewall.rs`, `agent-rs/src/comms.rs`, `scripts/fleet/security.py`, `scripts/fleet-monitor.py`, `control-plane-rs/src/store/sqlite.rs`, `dashboard/src/lib/commands.ts`, `dashboard/src/app/api/commands/route.ts`, `dashboard/src/components/str8/AuditAndCommandsView.tsx`, `scripts/soar_mcp_server.py`): strict `IpAddr` validation with zero shell interpolation, protected IP allowlist rejecting loopback, link-local, Tailscale CGNAT (`100.64.0.0/10`), public DNS resolvers, and RFC1918 private ranges (unless `SOAR_ALLOW_PRIVATE_IP_BLOCK=1`), native Linux `iptables`/`ip6tables` (`STR8_BLOCK` chain), Windows `netsh advfirewall`, and macOS `pfctl` anchors tracked in `~/.soar-quarantine/blocked-ips.json`.
- **Universal external alert ingestion (`POST /api/ingest/{falco,suricata,generic}`)** (`scripts/fleet/ingest.py`, `scripts/fleet/http_routes.py`, `control-plane-rs/src/routes.rs`, `scripts/test_ingest_and_block_ip.py`): normalized fail-closed Bearer/M2M (`write:investigations`) ingestion for Falco JSON webhooks, Suricata EVE JSON alerts, and generic SIEM/IDS/EDR JSON webhooks with MITRE tag extraction, durable SQLite event persistence, and SHA-256 hash-chained audit logging across both `fleet-monitor` and `str8-control-plane`.

## [2.0.0] - 2027-01-01

### Added
- **Unified Rust control plane (`control-plane-rs/`, `str8-control-plane`)**: consolidates `alert-log.py` HITL decision registry endpoints (`/log`, `/stats`, `/decision/pending`, `/decision/resolve`, `/decision/escalate`, `/decision/audit`, `/decision/stats`) and core `fleet-monitor.py` hot-path endpoints (`/api/fleet`, `/api/heartbeat`, `/api/commands`, `/api/agents/commands`, `/api/agents/ack`, `/api/events`, `/api/audit`, `/api/audit/verify`, `/metrics`) with pluggable SQLite (WAL default) and PostgreSQL (`--features postgres`) storage backends, SHA-256 hash-chained audit verification, Docker Compose profile (`--profile rust-control-plane`), and optional strangler-fig fallback proxy (`STR8_CP_LEGACY_UPSTREAM`).
- **Optional Linux eBPF kernel telemetry sensor (`aya`) in `soar-agent`** (`agent-rs/src/ebpf_sensor.rs`, `agent-rs/ebpf-probes/`): feature-gated `--features ebpf` and runtime opt-in `--ebpf` / `SOAR_EBPF_ENABLED=1` detecting fileless `memfd_create` / `/proc/self/fd/*` execution (`110060`, `T1620`), short-lived process-chain execution (`110061`, `T1059`), and high-entropy egress DNS tunneling (`110062`, `T1071.004`), with graceful automatic fallback to zero-dependency user-space mode.

### Changed
- **Legacy stack separation (`legacy/`)**: moved frozen `n8n-workflows/`, `config/wazuh/`, `scripts/custom-n8n.py`, `scripts/sync-wazuh-config.sh`, `scripts/patch-n8n-*.py`, and `scripts/apply-*.py` (plus legacy regression suites) into `legacy/` with updated CI checks and `deploy/n8n-setup.py` path resolution per `docs/en/LEGACY-DEPRECATION.md`.

## [1.6.0] - 2027-01-01

### Added
- **Local static detection engine in `soar-agent`** (`agent-rs/src/static_detect.rs`): zero-dependency Rust endpoint inspection for EICAR signatures (`100020`), magic-byte vs extension masquerading (`100021`, `T1036.007`), OOXML/OLE2 macro and weaponized ZIP archive inspection (`100022`, `T1566.001`/`T1204.002`), PowerShell/Shell/VBS dropper heuristics (`100023`, `T1059.*`), packed executable entropy advisories (`100024`, `T1027.002`), and custom `--static-rules` (`SOAR_STATIC_RULES`) JSON signature rules (`docs/examples/static-rules.example.json`). Enriches both real-time FIM alerts and on-demand/scheduled scan reports.
- **Multi-channel HITL and alert notifications** (`scripts/fleet/notifications.py`, `dashboard/src/components/str8/NotificationChannelsTab.tsx`): added Slack (Incoming Webhook + interactive Block Kit buttons + fail-closed HMAC-SHA256 `/api/integrations/slack/interact` callback receiver), Discord Embeds, Microsoft Teams Adaptive Cards, PagerDuty Events v2, and generic HMAC-signed Webhooks with SSRF protection, encrypted settings storage (`/api/settings/notifications`), test delivery (`/api/notifications/test`), fan-out dispatch (`/api/notifications/dispatch`), and an **Alert Channels** configuration tab in the Next.js WUI.
- **Prometheus `/metrics` observability**: exposed Prometheus 0.0.4 metrics across `fleet-monitor` (`scripts/fleet/metrics.py`), `alert-log` (`:8091/metrics`), and `soar-indexer-rs` (`:9200/metrics`).
- **Release provenance and native packaging**: added `SHA256SUMS.txt` generation and GitHub build provenance attestations (`actions/attest-build-provenance`) to `.github/workflows/release-images.yml`, plus `.deb` builder (`packaging/deb/build-deb.sh`), Homebrew formula (`packaging/homebrew/soar-agent.rb`), and Winget manifest (`packaging/winget/str8sec.SoarAgent.yaml`).
- Zero-key sandbox demo script (`scripts/demo-sandbox.py`) with unit tests (`scripts/test_demo_sandbox.py`) to populate a fresh str8 stack with synthetic EICAR, unknown executable HITL, LOLBin process-chain, and phishing sinkhole scenarios without external API keys.
- Optional fail-closed cloud SSO handoff endpoint (`dashboard/src/app/api/auth/cloud-handoff/route.ts`, PR #67).
- GitHub issue forms, PR template, structured `CHANGELOG.md`, and English product `ROADMAP.md`.

### Changed
- Updated `docs/en/THREAT-MODEL.md` to document native Linux `/proc` process-chain scanning (`110051..110055`) and cloud SSO handoff boundaries.
- Upgraded `tokio` (`1.55.0`) in `agent-rs` and `soar-indexer-rs` (PR #55, #56) and `typescript` (`6.0.3`) in `dashboard/` (PR #45).

## [1.5.0] - 2026-12-31

### Added
- Complete English localization across the Next.js WUI, agent install flow, default AI summaries, and health alerts (PR #57, #59, #64, #65).

## [1.4.1] - 2026-12-30

### Fixed
- Assign each copy of a file its own HITL review record instead of collapsing distinct paths under a single decision (PR #62).
- Upgraded `minimatch` (`11.0.31`) in `dashboard/` (PR #61).

## [1.4.0] - 2026-12-30

### Added
- Read-only Rust terminal dashboard (`soar-tui/`) built with OpenTUI, supporting dashboard account login and full overview event tables (PR #50, #53, #54).
- Containment MTTR (`bench-mttr-drop-20261225.json`) and labelled malware hash false-negative rate (`bench-fn-rate-20261225.json`) benchmarks (PR #47, #48).

### Fixed
- Prevent ordinary shell commands with `-i` and redirections from triggering false-positive Linux reverse-shell alerts (`110051`, PR #51).
- Record real client IP addresses on agent heartbeats behind proxies (PR #52).
- Map defensive actions (quarantine, sinkhole, FIM, health monitor) to MITRE D3FEND rather than ATT&CK attacker techniques (PR #46).
- Mark files as `contained` only when lock/quarantine actually succeeded (PR #58).

## [1.3.0] - 2026-12-15

### Added
- Runtime Telegram configuration tab in Dashboard Settings (`TelegramSettingsTab.tsx`).
- Keyset pagination (`search_after`) in `soar-indexer-rs` for deep event history.
- Native Linux `/proc` process-chain behavioral rules (`110051..110055`) in `agent-rs/src/process_chain.rs`.
- Modularization of `agent-rs`, `scripts/fleet/`, and `DynamicSettingsView.tsx`.

## [1.2.0] - 2026-12-14

### Added
- Single-command self-host stack (`deploy/selfhost/install.sh` + `docker-compose.selfhost.yml`) with First-Run Web Admin Setup (`/api/auth/setup`).
- Multi-arch GHCR container builds and prebuilt `soar-agent` binaries for Linux (`x86_64`, `arm64`), Windows (`x86_64`), and macOS (`arm64`, `x86_64`).
- `docs/en/THREAT-MODEL.md` and `docs/en/LEGACY-DEPRECATION.md`.

## [1.1.0] - 2026-11-19

### Added
- Production security hardening: RS256 JWKS Cloudflare Access verification, PBKDF2-SHA256 (600k) + TOTP MFA, encrypted-at-rest provider keys, SSRF/CSRF guards, and host/Docker firewall scripts (`scripts/firewall-soar.sh`).
- SOC operational completeness: SQLite command queue with agent ACKs, SHA-256 hash-chained audit trail (`/api/audit?verify=1`), agent token rotation/revocation, alert triage workflow, and Web Console HITL approval queue.
- Pure stdlib MCP server (`scripts/soar_mcp_server.py`) and scoped M2M API keys (`soar_live_*`).
- GitHub Actions CI pipeline including secret scanning with Gitleaks.

## [0.2.0] - 2026-09-20

### Added
- Initial cross-platform Rust endpoint agent (`soar-agent`) for Linux and Windows with FIM, USB scanning, local Quarantine Vault, and on-demand folder scanning.
