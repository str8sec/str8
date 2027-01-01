# str8 Product Roadmap

This roadmap tracks the engineering direction for **str8** (`soar-agent`, `soar-indexer-rs`, `str8-flow`, `soar-tui`, `fleet-monitor`, and the Next.js WUI).

> The historical Indonesian research/thesis engineering log (`2026-07` through `2026-12`) is preserved at [`docs/arsitektur/ROADMAP-HISTORIS-TA.md`](docs/arsitektur/ROADMAP-HISTORIS-TA.md).

---

## Shipped Milestones (`v1.1` - `v1.5`)

- **Native Rust SOAR Core (`v1.2` - `v1.3`)**: Replaced the JVM Wazuh Indexer and Node.js n8n runtime with `soar-indexer-rs` (`39.57 MiB` RAM for 441k docs) and `str8-flow` (`5.49 MiB` idle RAM), cutting host RAM usage by ~57-59%.
- **Cross-Platform Endpoint Agent (`v0.2` - `v1.4`)**: `soar-agent` (Linux, Windows, macOS) with FIM, USB watcher, ransomware canary decoys, Quarantine Vault + manifest sync, host DNS sinkhole, Windows Sysmon + Linux `/proc` process-chain rules (`110001..110055`), and `14-20 ms` command ACKs.
- **Security & Governance (`v1.1` - `v1.5`)**: Confidence-to-Autonomy 6-tier policy, bidirectional Telegram + Web HITL with 15-minute SLA escalation, PBKDF2 + TOTP MFA + Cloudflare Access RS256 SSO + optional fail-closed cloud SSO handoff, SHA-256 hash-chained audit trail, scoped M2M API keys, and JSON-RPC 2.0 MCP server.
- **Terminal & English UX (`v1.4` - `v1.5`)**: Rust `soar-tui` dashboard and full English WUI, installer, alerts, and AI summaries.
- **Empirical Benchmarks (`v1.4`)**: Containment MTTR (`3.00 s` mean over 30 EICAR drops) and labelled malware hash false-negative benchmark (`10.0%` FNR, `3/30`, 95% CI `2.1%-26.5%`), plus MITRE D3FEND alignment for defensive actions.

---

## Stage 1: Open-Source Polish & Zero-Friction Evaluation (Completed)

- [x] Standardize GitHub community files (issue forms, PR template, `CHANGELOG.md`, English `ROADMAP.md`).
- [x] Keep `docs/en/THREAT-MODEL.md` and `docs/en/LEGACY-DEPRECATION.md` aligned with `v1.5.0`.
- [x] Provide a zero-API-key sandbox demo script (`scripts/demo-sandbox.py`) so evaluators can test autonomous quarantine, HITL approval, process-chain alerts, and phishing sinkhole in 2 minutes.
- [x] Enable GitHub Discussions and prepare contributor templates for external contributors.

## Stage 2: Detection Depth & Team Adoption (`v1.6` - `v1.8`, Shipped)

- [x] **Multi-channel HITL & notifications**: Added Slack (interactive Block Kit approve/acknowledge/false-positive buttons + HMAC-SHA256 callback receiver `/api/integrations/slack/interact`), Discord, Microsoft Teams, PagerDuty Events v2, and generic HMAC-signed Webhook adapters alongside Telegram (`scripts/fleet/notifications.py`).
- [x] **Local static detection in `soar-agent`**: Added pure-Rust local static inspection (`agent-rs/src/static_detect.rs`) covering EICAR signatures, magic-byte vs extension masquerading (`T1036.007`), OOXML/OLE2 macro & weaponized archive inspection (`T1566.001` / `T1204.002`), high-signal PowerShell/Shell/VBS script heuristics (`T1059.*`), high-entropy packed executable advisories (`T1027.002`), and custom `--static-rules` JSON signatures.
- [x] **Standard observability**: Exposed Prometheus 0.0.4 `/metrics` endpoints across `fleet-monitor`, `alert-log`, and `soar-indexer-rs`.
- [x] **Native package distribution**: Added tagged release `SHA256SUMS.txt` + GitHub build provenance attestations (`actions/attest-build-provenance`) plus `.deb` builder, Homebrew formula, and Winget manifest templates under `packaging/`.

## Stage 3: Scale & Cloud Control Plane (`v2.0`, Shipped)

- [x] **Legacy separation**: Moved frozen `n8n-workflows/`, `config/wazuh/`, `custom-n8n.py`, `sync-wazuh-config.sh`, and `patch-n8n-*.py` baseline artifacts (plus legacy regression suites) into [`legacy/`](legacy/) with updated CI globs and [`docs/en/LEGACY-DEPRECATION.md`](docs/en/LEGACY-DEPRECATION.md).
- [x] **Rust control-plane consolidation**: Built unified Axum crate [`control-plane-rs/`](control-plane-rs/) (`str8-control-plane`) consolidating `alert-log.py` HITL decision registry parity and core `fleet-monitor.py` agent/event/command/audit endpoints with a pluggable storage backend (SQLite WAL default for single-node self-host, PostgreSQL `--features postgres` for multi-node and `str8-cloud`), SHA-256 hash-chained audit verification, Prometheus `/metrics`, and an optional strangler-fig legacy proxy (`STR8_CP_LEGACY_UPSTREAM`).
- [x] **Optional Linux eBPF sensor (`aya`)**: Added opt-in Linux eBPF kernel telemetry to `soar-agent` (`agent-rs/src/ebpf_sensor.rs`, `--features ebpf`, `--ebpf` / `SOAR_EBPF_ENABLED=1`) plus standalone `no_std` probe crate [`agent-rs/ebpf-probes/`](agent-rs/ebpf-probes/) detecting fileless `memfd_create`/`/proc/self/fd` execution (`110060`, `T1620`), short-lived server-to-shell/cradle process chains (`110061`, `T1059`), and high-entropy egress DNS tunneling (`110062`, `T1071.004`) with graceful automatic fallback to zero-dependency user-space mode.

## Stage 3.5: Community Detection Standards & Network Containment (`v2.1`, Shipped)

- [x] **Pure-Rust YARA & Sigma YAML rule loaders**: Extended `soar-agent` with zero-dependency `.yar`/`.yara` static rule evaluation (`--static-rules`) and Sigma `process_creation` YAML rule evaluation (`--sigma-rules`, rule `110100`) across Windows Sysmon and Linux `/proc` telemetry loops.
- [x] **Reversible network IP Active Response (`block_ip` / `unblock_ip`)**: Added cross-platform OS firewall containment (`iptables`/`ip6tables`, Windows `netsh advfirewall`, macOS `pfctl`) with strict `IpAddr` validation, protected infrastructure IP allowlist, and manifest tracking across the Rust agent, control plane, Web UI, and MCP server.
- [x] **Universal external alert ingestion (`POST /api/ingest/{falco,suricata,generic}`)**: Added fail-closed normalized ingestion for Falco, Suricata EVE JSON, and generic SIEM/IDS webhooks in both `fleet-monitor` and `control-plane-rs`, plus full documentation at [docs.str8sec.id](https://docs.str8sec.id).

## Stage 4: Ecosystem & Cloud-Native Scale (`v2.2+`, Upcoming)

- [ ] **Curated SigmaHQ / YARA rule-pack sync**: CLI and dashboard workflow to fetch, verify checksums, and reload community YARA and Sigma detection packs without restarting agents.
- [ ] **Kubernetes Helm chart & DaemonSet**: Production Helm chart for deploying `control-plane-rs` (PostgreSQL), `soar-indexer-rs`, and `soar-agent` (with eBPF probes) across Kubernetes clusters.
- [ ] **Native Windows ETW & macOS Endpoint Security telemetry**: Low-overhead kernel/OS telemetry parity alongside Linux `aya` eBPF probes.
- [ ] **STIX/TAXII 2.1 threat-feed connector & OpenTelemetry export**: Standard threat-intel feed ingestion and OTLP trace/metric export for enterprise observability pipelines.
- [ ] **Multi-tenant RBAC & isolated workspaces**: Organization-scoped API keys, agent fleets, and audit chains for MSSPs and multi-team deployments.
