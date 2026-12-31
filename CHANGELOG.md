# Changelog

All notable changes to **str8** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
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
