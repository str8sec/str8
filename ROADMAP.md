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

## Stage 3: Scale & Cloud Control Plane (`v2.0`)

- [ ] **Legacy separation**: Move frozen `n8n-workflows/`, `wazuh-docker/`, and `scripts/patch-n8n-*.py` baseline artifacts to an archive branch per [`docs/en/LEGACY-DEPRECATION.md`](docs/en/LEGACY-DEPRECATION.md).
- [ ] **Rust control-plane consolidation**: Port remaining Python control-plane services (`fleet-monitor.py`, `alert-log.py`) into Rust with a pluggable storage backend (SQLite for lightweight single-node self-host, PostgreSQL for multi-node and `str8-cloud`).
- [ ] **Optional Linux eBPF sensor (`aya`)**: Opt-in kernel telemetry for short-lived process chains, fileless execution signals, and egress DNS visibility without breaking zero-dependency user-space mode.
