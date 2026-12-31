# Legacy Baseline Artifacts (`n8n` and `Wazuh`)

This directory archives the frozen **v1.0 - v1.1 comparative baseline** artifacts (`n8n` declarative workflows, Wazuh manager/agent configuration templates, and `n8n` workflow patchers) separated from the active Native Rust SOAR Core (`soar-agent`, `soar-indexer-rs`, `str8-flow`, `control-plane-rs`, `soar-tui`, and Next.js WUI) per [`docs/en/LEGACY-DEPRECATION.md`](../docs/en/LEGACY-DEPRECATION.md).

## Contents

- [`n8n-workflows/`](n8n-workflows/): Legacy n8n workflow exports (`deteksi-malware.json`, `deteksi-phishing.json`, `proaktif-phishing.json`, `sla-eskalasi-hitl.json`, `telegram-callback-handler.json`).
- [`config/wazuh/`](config/wazuh/): Legacy Wazuh manager (`wazuh_manager.conf`) and Windows Sysmon process-chain agent templates.
- [`scripts/`](scripts/): Legacy Wazuh integration bridge (`custom-n8n.py`), Wazuh sync helper (`sync-wazuh-config.sh`), historical n8n live patchers (`patch-n8n-*.py`, `apply-*.py`), and their regression unit tests.

## Running Legacy Regression Tests

Legacy compatibility tests remain runnable to preserve empirical benchmark and regression traceability:

```bash
python3 -m unittest discover -s legacy/scripts -v
python3 -m unittest discover -s deploy -v
```

New detections and SOAR capabilities target the native Rust runtime (`agent-rs/`, `soar-flow-workflows/`, `control-plane-rs/`, `soar-indexer-rs/`) and are not backported here.
