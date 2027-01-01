# Contributing to str8

Thank you for helping improve **str8** (Security Threat Response). This guide outlines licensing terms, development boundaries, and local verification steps before submitting a pull request.

## License & Contribution Terms

- **Primary License**: str8 is distributed under the **GNU General Public License v2.0 (GPL-2.0)**. See [`LICENSE`](LICENSE) for the full text.
- **External Components**: Integrated or optional services retain their upstream licenses (`soar-agent` and `soar-indexer-rs` under GPL-2.0, `str8-flow` / `z8run` under Apache-2.0/MIT, optional Wazuh under GPLv2, legacy n8n under Sustainable Use License).
- **Inbound = Outbound**: By submitting a pull request, you agree that your contributions are licensed under **GPL-2.0** (matching [`LICENSE`](LICENSE)). No separate Contributor License Agreement (CLA) is currently required for GPL-2.0 patches; if a future managed/commercial hosting offering adopts dual licensing, any relicensing would require explicit author consent.
- **Security Disclosures**: Please do not open public GitHub Issues for unpatched vulnerabilities. Review [`SECURITY.md`](SECURITY.md) and [`docs/en/THREAT-MODEL.md`](docs/en/THREAT-MODEL.md) first, and report privately via GitHub Security Advisories or `info@str8sec.id`.

## Scope Guidelines

- **Target the Native Stack First**: New detection rules, enrichment sources, and dashboard capabilities should target [`agent-rs/`](agent-rs/), [`control-plane-rs/`](control-plane-rs/), [`soar-indexer-rs/`](soar-indexer-rs/), [`soar-flow-workflows/`](soar-flow-workflows/), [`scripts/fleet/`](scripts/fleet/), and [`dashboard/`](dashboard/).
- **Legacy Baseline Freeze**: Do not introduce new product features into [`legacy/`](legacy/) (`legacy/n8n-workflows/`, `legacy/config/wazuh/`, `legacy/scripts/`). See [`docs/en/LEGACY-DEPRECATION.md`](docs/en/LEGACY-DEPRECATION.md) for context.
- **No Secret Leakage**: CI enforces `gitleaks`. Never embed realistic tokens, private keys, or high-entropy random strings inside code or test fixtures. Use obvious synthetic placeholders such as `"test-token-" + "x".repeat(32)` or `("z" * 16)`.

## Local Development & Verification

Run the full relevant suite before opening a pull request:

```bash
# 1. Control plane & deployment test suites (Python 3.12+ stdlib)
python3 -m unittest discover -s scripts -p 'test_*.py'
python3 -m unittest discover -s deploy -p 'test_*.py'

# 2. Dashboard tests, ESLint, TypeScript check, and Next.js production build
npm --prefix dashboard run check

# 3. Rust endpoint agent, control plane, and native OpenSearch-compatible indexer
cargo test --manifest-path agent-rs/Cargo.toml
cargo check --manifest-path agent-rs/Cargo.toml --features ebpf
cargo test --manifest-path control-plane-rs/Cargo.toml
cargo check --manifest-path control-plane-rs/Cargo.toml --features postgres
cargo test --manifest-path soar-indexer-rs/Cargo.toml

# 4. Python lint sanity check & shell script syntax
ruff check --select E,F,W --ignore E501 scripts/fleet-monitor.py scripts/fleet/*.py scripts/tg-callback-poller.py scripts/health-monitor.py
bash -n deploy/*.sh deploy/selfhost/*.sh
```

## Pull Request Checklist

- Keep PRs focused and modular (`scripts/fleet/` modules instead of growing `scripts/fleet-monitor.py`, focused components under `dashboard/src/components/`).
- Document user-facing configuration changes or new environment variables in [`.env.example`](.env.example) and [`docs/en/DEPLOYMENT.md`](docs/en/DEPLOYMENT.md).
- Commit messages follow `<type>: <description>` (`feat`, `fix`, `refactor`, `docs`, `test`, `chore`, `perf`, `ci`).
