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

## Stage 1: Open-Source Polish & Zero-Friction Evaluation (Current)

- [x] Standardize GitHub community files (issue forms, PR template, `CHANGELOG.md`, English `ROADMAP.md`).
- [x] Keep `docs/en/THREAT-MODEL.md` and `docs/en/LEGACY-DEPRECATION.md` aligned with `v1.5.0`.
- [x] Provide a zero-API-key sandbox demo script (`scripts/demo-sandbox.py`) so evaluators can test autonomous quarantine, HITL approval, process-chain alerts, and phishing sinkhole in 2 minutes.
- [ ] Enable GitHub Discussions and tag `good first issue` tasks for external contributors.

## Stage 2: Detection Depth & Team Adoption (`v1.6` - `v1.8`)

- [ ] **Multi-channel HITL & notifications**: Add Slack (interactive Block Kit approve/ignore buttons) and generic Webhook adapters (Discord, Microsoft Teams, PagerDuty) alongside Telegram.
- [ ] **Local static detection in `soar-agent`**: Integrate lightweight local YARA / signature rules and archive/macro inspection on the endpoint to cut VirusTotal quota dependence and reduce the `10.0%` labelled-hash FNR.
- [ ] **Standard observability**: Expose Prometheus `/metrics` endpoints and structured JSON logs across `fleet-monitor`, `soar-indexer-rs`, and `str8-flow`.
- [ ] **Native package distribution**: Signed release checksums/attestations plus Homebrew formula, APT/`.deb` repository, and Winget manifest for `soar-agent` and `soar-tui`.

## Stage 3: Scale & Cloud Control Plane (`v2.0`)

- [ ] **Legacy separation**: Move frozen `n8n-workflows/`, `wazuh-docker/`, and `scripts/patch-n8n-*.py` baseline artifacts to an archive branch per [`docs/en/LEGACY-DEPRECATION.md`](docs/en/LEGACY-DEPRECATION.md).
- [ ] **Rust control-plane consolidation**: Port remaining Python control-plane services (`fleet-monitor.py`, `alert-log.py`) into Rust with a pluggable storage backend (SQLite for lightweight single-node self-host, PostgreSQL for multi-node and `str8-cloud`).
- [ ] **Optional Linux eBPF sensor (`aya`)**: Opt-in kernel telemetry for short-lived process chains, fileless execution signals, and egress DNS visibility without breaking zero-dependency user-space mode.
