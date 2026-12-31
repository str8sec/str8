# Legacy Stack Deprecation & Separation Policy (`n8n` and `Wazuh`)

## Overview

Since **v1.2.0**, str8 uses the **Native Rust SOAR Core** (`soar-agent` + `soar-indexer-rs` + `str8-flow`) as the default runtime path (`WAZUH_ENABLED=false`). The legacy paths in [`n8n-workflows/`](../../n8n-workflows/), [`wazuh-docker/`](../../wazuh-docker/), and [`scripts/patch-n8n-*.py`](../../scripts/) remain in the repository strictly as a **comparative evaluation baseline** and backwards-compatibility bridge during academic evaluation and staged migrations.

## Status of Components

| Component | Default Runtime Status | Role & Timeline |
|---|---|---|
| [`soar-agent`](../../agent-rs/) (`agent-rs`) | Active Default (v0.4.0+) | Native endpoint FIM, canary, USB scanner, quarantine, sinkhole, and cross-platform process-chain behavioral rules (`110001..110055`) |
| [`soar-indexer-rs`](../../soar-indexer-rs/) | Active Default | Native SQLite WAL/FTS5 OpenSearch-compatible indexer (~39 MiB RAM) with `search_after` keyset pagination |
| `str8-flow` (`z8run`) | Active Default | Native Rust workflow orchestrator (~5-28 MiB RAM) running [`soar-flow-workflows/`](../../soar-flow-workflows/) |
| [`n8n-workflows/`](../../n8n-workflows/) | Legacy / Compatibility Only | Preserved for baseline regression tests, JSON schema CI validation, and thesis Chapter IV benchmarks |
| [`wazuh-docker/`](../../wazuh-docker/) | Legacy / Optional Profile | Disabled by default (`WAZUH_ENABLED=false`); only started when running `--profile wazuh` explicitly |
| [`scripts/custom-n8n.py`](../../scripts/custom-n8n.py), `scripts/patch-n8n-*.py` | Frozen (Maintenance Fixes Only) | No new SOAR features are added to n8n patchers; new detections target `agent-rs` + `soar-flow-workflows/` |

## Why Legacy Files Remain in Place Today

Deleting or moving [`n8n-workflows/`](../../n8n-workflows/) out of the root tree without updating test fixtures and CI would break existing regression checks:

1. **GitHub Actions CI**: `.github/workflows/ci.yml` validates JSON syntax across `n8n-workflows/*.json`.
2. **Backend Regression Suites**: `scripts/test_patch_n8n_*.py`, `scripts/test_phishing_workflows.py`, and `deploy/test_n8n_setup.py` read declarative workflow JSON fixtures directly from `n8n-workflows/`.
3. **Evaluation Reproducibility**: `docs/evaluasi/EVALUASI-METRIK.md` compares the Rust native core against the `Wazuh 4.10/4.14 + n8n 2.x` baseline using these exact artifacts.

## Planned Separation & Sunset Phases

1. **Phase 1 (Current, v1.2.x - v1.5.x)**:
   - Default compose and self-host deployments (`docker-compose.yml`, `docker-compose.selfhost.yml`) run purely on the native Rust core (`str8-flow`, `soar-indexer`, `soar-tui`, `fleet-monitor`, `dashboard`).
   - Wazuh and n8n setup helpers (`deploy/n8n-setup.py`, `wazuh-docker/single-node/`) remain isolated behind manual invocation or opt-in profiles.
2. **Phase 2 (Post-Evaluation / v2.0.0)**:
   - Move `n8n-workflows/`, `wazuh-docker/`, `config/wazuh/`, and `scripts/patch-n8n-*.py` into a dedicated archive branch or `legacy/` folder alongside updated test/CI path globs.
   - Retain read-only documentation links in [`docs/evaluasi/`](../evaluasi/) and [`docs/ilmiah/`](../ilmiah/) for audit and benchmark traceability.

## Migration Checklist for Existing Operators

- Set `WAZUH_ENABLED=false` in `.env` and enable the native indexer profile (`SOAR_INDEXER_SYNC=true`, `INDEXER_URL=http://soar-indexer:9200`).
- Enroll endpoints using `soar-agent` v0.4.0+ via Dashboard **Agent Installer** (`/api/enroll/script/linux|windows`) so alerts flow directly into `/api/events` and `soar-indexer-rs`.
- Replace custom n8n tweaks with edits to [`soar-flow-workflows/`](../../soar-flow-workflows/) and runtime AI/TI/Telegram settings in the Dashboard **Settings** view.
