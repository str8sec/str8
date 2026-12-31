## Summary

Describe what changed and why.

## Scope

- [ ] `agent-rs` (Rust endpoint agent)
- [ ] `soar-indexer-rs` (Rust indexer)
- [ ] `soar-tui` (Rust terminal UI)
- [ ] `scripts/` (Python control plane / MCP / utilities)
- [ ] `dashboard/` (Next.js WUI)
- [ ] `deploy/` / Docker Compose / CI
- [ ] `docs/`

## Verification

Run the checks relevant to your change before opening the PR:

- [ ] `python3 -m unittest discover -s scripts -p 'test_*.py'`
- [ ] `python3 -m unittest discover -s deploy -p 'test_*.py'`
- [ ] `npm --prefix dashboard run check`
- [ ] `cargo test --manifest-path agent-rs/Cargo.toml`
- [ ] `cargo test --manifest-path soar-indexer-rs/Cargo.toml`
- [ ] No secrets, tokens, or internal IP/credentials added (Gitleaks clean)
