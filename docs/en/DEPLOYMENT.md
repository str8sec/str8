# Deployment & Verification Guide

Quick-start guide for deploying the **Agentic-Driven Open-Source SOAR** stack (`v1.1.0+`).

## 1. Prerequisites

### Server Host (Linux / VPS)
- **OS**: Linux (Debian 12+, Ubuntu 22.04+, Rocky 9+, Fedora, or NixOS 25.05+)
- **Runtime**: Docker Engine >= 20.10 with Docker Compose v2, `git`, `openssl`, `curl`, and `python3`
- **Hardware**:
  - **Native Rust Core (`H6`, `WAZUH_ENABLED=false`)**: 4 GB+ RAM (actual footprint ~1.9 GiB host RAM using `soar-indexer-rs` + `soar-agent` v0.4.0) and 20 GB+ disk
  - **Full Legacy Wazuh Stack (`WAZUH_ENABLED=true`)**: Minimum 12 GB RAM (16 GB recommended for Wazuh Indexer + Manager) and 80 GB disk

### External Credentials
- **VirusTotal API Key** (free tier works; protected by differential TTL verdict cache)
- **Telegram Bot Token** (`@BotFather`) and **Chat ID** (`@get_id_bot`) for HITL alerts
- **Optional OSINT & AI Keys**: Google Safe Browsing, URLScan.io, MalwareBazaar, AlienVault OTX, and at least one LLM provider (`GEMINI_API_KEY`, OpenAI, Anthropic, or a custom OpenAI-compatible endpoint)

## 2A. Self-Host Production / Quick Start (1-Command)

For production or quick self-host deployments using pre-built GHCR images and the Native Rust Core (`docker-compose.selfhost.yml`), run:

```bash
# Local / internal HTTP mode (http://localhost:3000)
curl -fsSL https://raw.githubusercontent.com/str8sec/str8/main/deploy/selfhost/install.sh | bash

# Production VPS mode with automatic HTTPS via Caddy
curl -fsSL https://raw.githubusercontent.com/str8sec/str8/main/deploy/selfhost/install.sh | sudo bash -s -- --domain str8.yourcompany.com
```

Supported flags in [`deploy/selfhost/install.sh`](../../deploy/selfhost/install.sh):
- `--dir <path>`: Target directory (default `/opt/str8` as root, `./str8` otherwise)
- `--domain <fqdn>`: Enables the `caddy` profile (`80`/`443` automatic HTTPS) and sets `PUBLIC_SOAR_URL=https://<fqdn>`
- `--port <port>` / `--bind <addr>`: Host port and bind address in HTTP mode (defaults `3000` / `127.0.0.1`)
- `--email <email>`: Initial admin email (default `admin@str8.local`)
- `--version <tag>` / `--registry <url>`: Container image tag and registry (defaults `latest` / `ghcr.io/str8sec`; pin a SemVer tag such as `--version 1.2.0` for production)
- `--with-telegram`: Enables the `telegram` profile (`tg-callback-poller` and `health-monitor`)
- `--no-start`: Generates `docker-compose.yml`, `Caddyfile`, and `.env` without pulling or starting containers

Pre-built GHCR images support `linux/amd64` and `linux/arm64` hosts and bundle `soar-agent` binaries for Linux (`x86_64`), Windows (`x86_64`), and macOS (`arm64` and `x86_64`). All internal tokens are generated automatically into `.env` (`chmod 600`) and preserved across re-runs.

### Backup & Restore (Self-Host Volumes)

All persistent runtime state lives in `/opt/str8/.env` and three Docker named volumes (`str8_str8_state`, `str8_str8_indexer_data`, `str8_str8_flow_data` when installed in `/opt/str8`):

```bash
# Backup (run from /opt/str8, stop stack briefly for a clean SQLite snapshot)
docker compose down
mkdir -p /opt/str8-backups && cp .env /opt/str8-backups/.env
PROJECT="$(basename "$PWD")"
for vol in str8_state str8_indexer_data str8_flow_data; do
  docker run --rm -v "${PROJECT}_${vol}:/src:ro" -v /opt/str8-backups:/dst alpine \
    tar -czf "/dst/${vol}.tar.gz" -C /src .
done
docker compose up -d

# Restore onto a fresh host (after running install.sh --no-start)
cp /opt/str8-backups/.env /opt/str8/.env && chmod 600 /opt/str8/.env
cd /opt/str8 && docker compose create
PROJECT="$(basename "$PWD")"
for vol in str8_state str8_indexer_data str8_flow_data; do
  docker run --rm -v "${PROJECT}_${vol}:/dst" -v /opt/str8-backups:/src alpine \
    tar -xzf "/src/${vol}.tar.gz" -C /dst
done
docker compose up -d
```

## 2B. Source / Legacy Server Bootstrap (Wazuh + n8n)

1. **Configure `.env`** from the template and populate required tokens (minimum 32 random characters for auth secrets):
   ```bash
   cp .env.example .env
   ```
   Key variables to set in `.env`:
   - `PUBLIC_SOAR_URL`, `PUBLIC_ENROLL_URL`, `WAZUH_MANAGER_HOST`, `DASHBOARD_ALLOWED_ORIGINS`
   - `FLEET_COMMAND_TOKEN`, `FLEET_AGENT_POLL_TOKENS_JSON`, `DASHBOARD_LOGIN_TOKEN`, `SOAR_SETTINGS_ENCRYPTION_KEY`, `N8N_WEBHOOK_SECRET`
   - `WAZUH_ENABLED` (`false` + `SOAR_INDEXER_SYNC=auto` for Native Rust Core `H6` with `soar-indexer-rs`, or `true` for legacy Wazuh)
   - `TRUST_PROXY_IP_HEADERS` (`false` by default; set `true` only behind a trusted reverse proxy such as Caddy setting `X-Real-IP` / `X-Forwarded-For`)
   - `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_ALLOWED_CHAT_IDS`
   - `WAZUH_API_USER`, `WAZUH_API_PASS`, `WAZUH_INDEXER_USER`, `WAZUH_INDEXER_PASS`

2. **Run the idempotent server setup script**:
   ```bash
   bash deploy/setup-server.sh
   ```
   This checks Docker prerequisites, generates missing certs/keys, launches the Wazuh (`v4.14.10`) and core SOAR Compose stacks, and syncs n8n workflows via [`deploy/n8n-setup.py`](../../deploy/n8n-setup.py).

   > **Note for NixOS hosts**: Add `networking.firewall.trustedInterfaces = [ "docker0" "br-+" ];` in `/etc/nixos/configuration.nix` so Docker containers can communicate across compose bridges.

3. **Verify Live Services**:
   - `str8-flow` (`native-core` profile): `http://127.0.0.1:7700/healthz` (or legacy `n8n` at `http://127.0.0.1:5678/healthz`)
   - `fleet-monitor`: `http://127.0.0.1:8080/healthz`
   - `soar-indexer-rs` (H6 Native Core): `http://127.0.0.1:9200/healthz`
   - `misp-index`: `http://127.0.0.1:8090/healthz`
   - `alert-log`: `http://127.0.0.1:8091/healthz`
   - `dashboard`: `http://127.0.0.1:3000`

## 3. Endpoint Enrollment (`soar-agent`)

Endpoints can enroll through the Dashboard (**Deploy agent**) or the public installer portal (`/install`):

- **Linux**:
  ```bash
  curl -sSL https://soar-agent.example.com/api/enroll/script?os=linux | sudo bash
  ```
  Alternatively, build/install the `.deb` package (`agent-rs/build-deb.sh`), use the NixOS module in [`deploy/nixos/`](../../deploy/nixos/), or roll out across hosts with [`deploy/ansible/`](../../deploy/ansible/).
- **Windows**: Use the generated PowerShell command from `/install` or [`deploy/install-agent-windows.ps1`](../../deploy/install-agent-windows.ps1).
- **macOS**: Use the Darwin enrollment script served from `/install`.

Newly enrolled agents appear under **Pending Approvals** in the dashboard and receive an authenticated `poll_token` upon admin approval.

## 4. Local Test Suites

Run all unit tests across the three runtimes before deploying changes:

```bash
# 1. Python Backend, SOC Ops, MCP, AR & Setup (279 tests in scripts, 13 in deploy)
python3 -m unittest discover -s scripts -p 'test_*.py'
python3 -m unittest discover -s deploy -p 'test_*.py'

# 2. Next.js Dashboard (40 unit tests across 9 suites, ESLint, TypeScript, production build)
npm --prefix dashboard run check

# 3. Rust soar-agent & soar-indexer-rs workspaces (36+3 and 5 unit tests)
cargo test --manifest-path agent-rs/Cargo.toml
cargo test --manifest-path soar-indexer-rs/Cargo.toml
```

## 5. E2E Pipeline Smoke Check

To verify the live n8n workflows, Telegram HITL delivery, and `fleet-monitor` event persistence:

```bash
python3 scripts/e2e-soar-check.py
```

For full quantitative benchmarking (`--mode mttr-malware`, `mttr-phishing`, `load`, `vt-cold`, `mttr-fleet`, `mttr-hitl`), see [`scripts/benchmark-soar.py`](../../scripts/benchmark-soar.py).
