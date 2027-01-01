#!/usr/bin/env bash
# =============================================================================
# str8 Self-Host One-Command Installer (Native Rust Core by default)
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/str8sec/str8/main/deploy/selfhost/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/str8sec/str8/main/deploy/selfhost/install.sh | sudo bash -s -- --domain str8.company.com
#
# Options:
#   --dir <path>         Target install directory (default: /opt/str8 for root, ./str8 otherwise)
#   --domain <fqdn>      Public domain for automatic HTTPS via Caddy (optional)
#   --public-url <url>   Explicit public URL for HTTP/custom proxy mode (optional)
#   --port <port>        Dashboard host port for HTTP mode (default: 3000)
#   --bind <addr>        Dashboard bind address for HTTP mode (default: 127.0.0.1)
#   --email <email>      Initial admin email (default: admin@str8.local)
#   --web-setup          Create the first admin account in the browser WUI instead of generating a password
#   --version <tag>      Container image tag (default: latest)
#   --registry <url>     Container image registry prefix (default: ghcr.io/str8sec)
#   --with-telegram      Enable Telegram HITL poller and health-monitor profile
#   --no-pull            Skip docker compose pull (use pre-loaded local images)
#   --no-start           Generate files and .env only, do not pull or start containers
#   -h, --help           Show this help message
# =============================================================================
set -euo pipefail

STR8_REPO="${STR8_REPO:-str8sec/str8}"
STR8_REF="${STR8_REF:-main}"

if [ "$(id -u)" -eq 0 ]; then
  DEFAULT_DIR="/opt/str8"
else
  DEFAULT_DIR="./str8"
fi

TARGET_DIR="$DEFAULT_DIR"
DOMAIN=""
PUBLIC_URL=""
PORT="3000"
BIND_ADDR="127.0.0.1"
ADMIN_EMAIL="admin@str8.local"
IMAGE_VERSION="latest"
IMAGE_REGISTRY="ghcr.io/str8sec"
WITH_TELEGRAM=0
WEB_SETUP=0
NO_PULL=0
NO_START=0

log()  { printf '[str8] %s\n' "$*"; }
warn() { printf '[str8][warn] %s\n' "$*" >&2; }
die()  { printf '[str8][error] %s\n' "$*" >&2; exit 1; }

usage() {
  sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'
}

require_arg() {
  if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
    die "Missing value for option: $1"
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dir)
      require_arg "$@"
      TARGET_DIR="$2"
      shift 2
      ;;
    --domain)
      require_arg "$@"
      DOMAIN="$2"
      shift 2
      ;;
    --public-url)
      require_arg "$@"
      PUBLIC_URL="$2"
      shift 2
      ;;
    --port)
      require_arg "$@"
      PORT="$2"
      shift 2
      ;;
    --bind)
      require_arg "$@"
      BIND_ADDR="$2"
      shift 2
      ;;
    --email)
      require_arg "$@"
      ADMIN_EMAIL="$2"
      shift 2
      ;;
    --version)
      require_arg "$@"
      IMAGE_VERSION="$2"
      shift 2
      ;;
    --registry)
      require_arg "$@"
      IMAGE_REGISTRY="$2"
      shift 2
      ;;
    --with-telegram)
      WITH_TELEGRAM=1
      shift
      ;;
    --web-setup)
      WEB_SETUP=1
      shift
      ;;
    --no-pull)
      NO_PULL=1
      shift
      ;;
    --no-start)
      NO_START=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "Unknown option: $1 (use --help for usage)"
      ;;
  esac
done

# Validate inputs
if [ -n "$DOMAIN" ]; then
  if [ "${#DOMAIN}" -gt 253 ] || ! printf '%s' "$DOMAIN" | grep -qE '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'; then
    die "Invalid --domain: '$DOMAIN'. Expected a valid hostname such as str8.company.com"
  fi
  if printf '%s' "$DOMAIN" | grep -q '\.\.'; then
    die "Invalid --domain: '$DOMAIN' cannot contain '..'"
  fi
fi

if [ -n "$PUBLIC_URL" ]; then
  if printf '%s' "$PUBLIC_URL" | grep -qE '[[:space:]]'; then
    die "Invalid --public-url: '$PUBLIC_URL' cannot contain whitespace"
  fi
  PUBLIC_URL="$(printf '%s' "$PUBLIC_URL" | sed -E 's:/*$::')"
  if ! printf '%s' "$PUBLIC_URL" | grep -qE '^https?://[^/]+'; then
    die "Invalid --public-url: '$PUBLIC_URL'. Must start with http:// or https://"
  fi
fi

if ! printf '%s' "$PORT" | grep -qE '^[0-9]+$' || [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  die "Invalid --port: '$PORT'. Expected integer 1..65535"
fi

if printf '%s' "$BIND_ADDR" | grep -qE '[[:space:]]'; then
  die "Invalid --bind address: '$BIND_ADDR'"
fi

if ! printf '%s' "$ADMIN_EMAIL" | grep -qE '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$'; then
  die "Invalid --email: '$ADMIN_EMAIL'"
fi

if printf '%s' "$IMAGE_REGISTRY" | grep -qE '[[:space:]]'; then
  die "Invalid --registry: '$IMAGE_REGISTRY'"
fi

if printf '%s' "$IMAGE_VERSION" | grep -qE '[[:space:]]'; then
  die "Invalid --version: '$IMAGE_VERSION'"
fi

# Prerequisites
if [ "$NO_START" -eq 0 ]; then
  command -v docker >/dev/null 2>&1 || die "Docker is required. Install Docker Engine first: https://docs.docker.com/engine/install/"
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 plugin is required (docker compose)."
  docker info >/dev/null 2>&1 || die "Docker daemon is not reachable. Start Docker or add your user to the docker group."
fi

rand_hex32() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets; print(secrets.token_hex(32))'
  else
    die "Either openssl or python3 is required to generate secure secrets."
  fi
}

rand_alnum20() {
  if command -v openssl >/dev/null 2>&1; then
    local raw=""
    local chunk=""
    while [ "${#raw}" -lt 20 ]; do
      chunk="$(openssl rand -base64 48)"
      raw="${raw}${chunk//[^A-Za-z0-9]/}"
    done
    printf '%s\n' "${raw:0:20}"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets, string; alpha=string.ascii_letters+string.digits; print("".join(secrets.choice(alpha) for _ in range(20)))'
  else
    die "Either openssl or python3 is required to generate secure passwords."
  fi
}

# Locate local templates if running from a cloned repository
SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

LOCAL_COMPOSE=""
LOCAL_CADDYFILE=""
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/../../docker-compose.selfhost.yml" ]; then
  LOCAL_COMPOSE="$SCRIPT_DIR/../../docker-compose.selfhost.yml"
fi
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/Caddyfile" ]; then
  LOCAL_CADDYFILE="$SCRIPT_DIR/Caddyfile"
fi

RAW_BASE="https://raw.githubusercontent.com/${STR8_REPO}/${STR8_REF}"

fetch_file() {
  local local_src="$1"
  local remote_path="$2"
  local dst="$3"
  if [ -n "$local_src" ] && [ -f "$local_src" ]; then
    cp "$local_src" "$dst"
  else
    command -v curl >/dev/null 2>&1 || die "curl is required to download ${remote_path}"
    curl -fsSL "${RAW_BASE}/${remote_path}" -o "$dst"
  fi
}

mkdir -p "$TARGET_DIR"
TARGET_DIR="$(cd "$TARGET_DIR" && pwd)"

log "Installing str8 self-host stack into ${TARGET_DIR}"

fetch_file "$LOCAL_COMPOSE" "docker-compose.selfhost.yml" "${TARGET_DIR}/docker-compose.yml"
fetch_file "$LOCAL_CADDYFILE" "deploy/selfhost/Caddyfile" "${TARGET_DIR}/Caddyfile"

ENV_FILE="${TARGET_DIR}/.env"

read_env_val() {
  local key="$1"
  if [ ! -f "$ENV_FILE" ]; then
    return 0
  fi
  local line
  line="$(grep -E "^${key}=" "$ENV_FILE" 2>/dev/null | tail -n 1 || true)"
  printf '%s' "${line#*=}"
}

get_or_gen_secret() {
  local key="$1"
  local cur
  cur="$(read_env_val "$key")"
  if [ -n "$cur" ] && [ "${#cur}" -ge 32 ]; then
    printf '%s' "$cur"
  else
    rand_hex32
  fi
}

FLEET_COMMAND_TOKEN="$(get_or_gen_secret FLEET_COMMAND_TOKEN)"
DASHBOARD_LOGIN_TOKEN="$(get_or_gen_secret DASHBOARD_LOGIN_TOKEN)"
ALERT_LOG_TOKEN="$(get_or_gen_secret ALERT_LOG_TOKEN)"
SOAR_WEBHOOK_SECRET="$(get_or_gen_secret SOAR_WEBHOOK_SECRET)"
SOAR_SETTINGS_ENCRYPTION_KEY="$(get_or_gen_secret SOAR_SETTINGS_ENCRYPTION_KEY)"
SOAR_INDEXER_PASS="$(get_or_gen_secret SOAR_INDEXER_PASS)"
SOAR_FLOW_JWT_SECRET="$(get_or_gen_secret SOAR_FLOW_JWT_SECRET)"
SOAR_FLOW_ADMIN_PASSWORD="$(get_or_gen_secret SOAR_FLOW_ADMIN_PASSWORD)"
MISP_API_TOKEN="$(get_or_gen_secret MISP_API_TOKEN)"

CUR_ADMIN_PW="$(read_env_val STR8_ADMIN_PASSWORD)"
ADMIN_PW_GENERATED=0
if [ -n "$CUR_ADMIN_PW" ]; then
  STR8_ADMIN_PASSWORD="$CUR_ADMIN_PW"
  FLEET_WEB_FIRST_RUN_SETUP="false"
elif [ "$WEB_SETUP" -eq 1 ]; then
  STR8_ADMIN_PASSWORD=""
  FLEET_WEB_FIRST_RUN_SETUP="true"
else
  STR8_ADMIN_PASSWORD="$(rand_alnum20)"
  ADMIN_PW_GENERATED=1
  FLEET_WEB_FIRST_RUN_SETUP="true"
fi

CUR_POLL_TOKENS="$(read_env_val FLEET_AGENT_POLL_TOKENS_JSON)"
if [ -n "$CUR_POLL_TOKENS" ]; then
  FLEET_AGENT_POLL_TOKENS_JSON="$CUR_POLL_TOKENS"
else
  BOOT_AGENT_TOKEN="$(rand_hex32)"
  while [ "$BOOT_AGENT_TOKEN" = "$FLEET_COMMAND_TOKEN" ]; do
    BOOT_AGENT_TOKEN="$(rand_hex32)"
  done
  FLEET_AGENT_POLL_TOKENS_JSON="{\"000\":\"${BOOT_AGENT_TOKEN}\"}"
fi

# Preserve optional user integrations on re-run
TELEGRAM_BOT_TOKEN="$(read_env_val TELEGRAM_BOT_TOKEN)"
TELEGRAM_CHAT_ID="$(read_env_val TELEGRAM_CHAT_ID)"
TELEGRAM_ALLOWED_CHAT_IDS="$(read_env_val TELEGRAM_ALLOWED_CHAT_IDS)"
TELEGRAM_ALLOWED_USER_IDS="$(read_env_val TELEGRAM_ALLOWED_USER_IDS)"
VIRUSTOTAL_API_KEY="$(read_env_val VIRUSTOTAL_API_KEY)"
GSB_API_KEY="$(read_env_val GSB_API_KEY)"
URLSCAN_API_KEY="$(read_env_val URLSCAN_API_KEY)"
MALWAREBAZAAR_API_KEY="$(read_env_val MALWAREBAZAAR_API_KEY)"
OTX_API_KEY="$(read_env_val OTX_API_KEY)"
GEMINI_API_KEY="$(read_env_val GEMINI_API_KEY)"
OPENAI_API_KEY="$(read_env_val OPENAI_API_KEY)"
ANTHROPIC_API_KEY="$(read_env_val ANTHROPIC_API_KEY)"
POLLINATIONS_API_KEY="$(read_env_val POLLINATIONS_API_KEY)"
EXPERIENTIAL_API_KEY="$(read_env_val EXPERIENTIAL_API_KEY)"
HCNSEC_API_KEY="$(read_env_val HCNSEC_API_KEY)"
CF_ACCESS_TEAM_DOMAIN="$(read_env_val CF_ACCESS_TEAM_DOMAIN)"
CF_ACCESS_AUD="$(read_env_val CF_ACCESS_AUD)"
TRUST_CF_HEADERS="$(read_env_val TRUST_CF_HEADERS)"
TRUST_CF_HEADERS="${TRUST_CF_HEADERS:-false}"
INSTALLER_HOSTS="$(read_env_val INSTALLER_HOSTS)"
CLOUDFLARE_API_TOKEN="$(read_env_val CLOUDFLARE_API_TOKEN)"
CLOUDFLARE_ACCOUNT_ID="$(read_env_val CLOUDFLARE_ACCOUNT_ID)"
CLOUDFLARE_ACCESS_APP_ID="$(read_env_val CLOUDFLARE_ACCESS_APP_ID)"
CLOUDFLARE_ACCESS_POLICY_ID="$(read_env_val CLOUDFLARE_ACCESS_POLICY_ID)"
RESEND_API_KEY="$(read_env_val RESEND_API_KEY)"
SLACK_WEBHOOK_URL="$(read_env_val SLACK_WEBHOOK_URL)"
SLACK_SIGNING_SECRET="$(read_env_val SLACK_SIGNING_SECRET)"
DISCORD_WEBHOOK_URL="$(read_env_val DISCORD_WEBHOOK_URL)"
TEAMS_WEBHOOK_URL="$(read_env_val TEAMS_WEBHOOK_URL)"
PAGERDUTY_ROUTING_KEY="$(read_env_val PAGERDUTY_ROUTING_KEY)"
GENERIC_WEBHOOK_URL="$(read_env_val GENERIC_WEBHOOK_URL)"
GENERIC_WEBHOOK_SECRET="$(read_env_val GENERIC_WEBHOOK_SECRET)"
FLEET_METRICS_PUBLIC="$(read_env_val FLEET_METRICS_PUBLIC)"
SOAR_ALLOW_PRIVATE_IP_BLOCK="$(read_env_val SOAR_ALLOW_PRIVATE_IP_BLOCK)"
MISP_SYNC_HOURS="$(read_env_val MISP_SYNC_HOURS)"
HEALTHCHECK_PING_URL="$(read_env_val HEALTHCHECK_PING_URL)"
TZ_VAL="$(read_env_val TZ)"
TZ_VAL="${TZ_VAL:-UTC}"
RETENTION_DAYS="$(read_env_val STR8_RETENTION_DAYS)"
RETENTION_DAYS="${RETENTION_DAYS:-90}"

PROFILES=""
add_profile() {
  local p="$1"
  if [ -z "$PROFILES" ]; then
    PROFILES="$p"
  elif ! printf ',%s,' "$PROFILES" | grep -q ",${p},"; then
    PROFILES="${PROFILES},${p}"
  fi
}

if [ -n "$DOMAIN" ]; then
  STR8_DOMAIN="$DOMAIN"
  PUBLIC_SOAR_URL="https://${DOMAIN}"
  PUBLIC_ENROLL_URL="https://${DOMAIN}"
  DASHBOARD_ALLOWED_ORIGINS="https://${DOMAIN}"
  TRUST_PROXY_IP_HEADERS="true"
  SOAR_FLOW_COOKIE_SECURE="true"
  SOAR_FLOW_CORS_ORIGINS="https://${DOMAIN},http://localhost:7700,http://127.0.0.1:7700"
  STR8_BIND_ADDR="127.0.0.1"
  add_profile "caddy"
else
  STR8_DOMAIN=""
  if [ -n "$PUBLIC_URL" ]; then
    PUBLIC_ORIGIN="$(printf '%s' "$PUBLIC_URL" | sed -nE 's|^(https?://[^/]+).*|\1|p')"
    PUBLIC_SOAR_URL="$PUBLIC_URL"
    PUBLIC_ENROLL_URL="$PUBLIC_URL"
    DASHBOARD_ALLOWED_ORIGINS="${PUBLIC_ORIGIN},http://localhost:${PORT},http://127.0.0.1:${PORT}"
  elif [ "$BIND_ADDR" != "127.0.0.1" ] && [ "$BIND_ADDR" != "0.0.0.0" ]; then
    PUBLIC_SOAR_URL="http://${BIND_ADDR}:${PORT}"
    PUBLIC_ENROLL_URL="http://${BIND_ADDR}:${PORT}"
    DASHBOARD_ALLOWED_ORIGINS="http://${BIND_ADDR}:${PORT},http://localhost:${PORT},http://127.0.0.1:${PORT}"
  else
    PUBLIC_SOAR_URL="http://localhost:${PORT}"
    PUBLIC_ENROLL_URL="http://localhost:${PORT}"
    DASHBOARD_ALLOWED_ORIGINS="http://localhost:${PORT},http://127.0.0.1:${PORT}"
  fi
  TRUST_PROXY_IP_HEADERS="false"
  SOAR_FLOW_COOKIE_SECURE="false"
  SOAR_FLOW_CORS_ORIGINS="http://localhost:7700,http://127.0.0.1:7700"
  STR8_BIND_ADDR="$BIND_ADDR"
fi

if [ "$WITH_TELEGRAM" -eq 1 ]; then
  add_profile "telegram"
fi

TMP_ENV="${ENV_FILE}.tmp"
umask 077
cat > "$TMP_ENV" <<EOF
# str8 Self-Host Configuration (generated by deploy/selfhost/install.sh)
# Secrets below are auto-generated once and preserved across re-runs.

# --- Core & Public URL ---
STR8_IMAGE_REGISTRY=${IMAGE_REGISTRY}
STR8_VERSION=${IMAGE_VERSION}
STR8_DOMAIN=${STR8_DOMAIN}
STR8_BIND_ADDR=${STR8_BIND_ADDR}
STR8_PORT=${PORT}
COMPOSE_PROFILES=${PROFILES}
PUBLIC_SOAR_URL=${PUBLIC_SOAR_URL}
PUBLIC_ENROLL_URL=${PUBLIC_ENROLL_URL}
DASHBOARD_ALLOWED_ORIGINS=${DASHBOARD_ALLOWED_ORIGINS}
TRUST_PROXY_IP_HEADERS=${TRUST_PROXY_IP_HEADERS}
SOAR_FLOW_COOKIE_SECURE=${SOAR_FLOW_COOKIE_SECURE}
SOAR_FLOW_CORS_ORIGINS=${SOAR_FLOW_CORS_ORIGINS}
TZ=${TZ_VAL}
STR8_RETENTION_DAYS=${RETENTION_DAYS}

# --- Initial Dashboard Admin Account ---
STR8_ADMIN_EMAIL=${ADMIN_EMAIL}
STR8_ADMIN_PASSWORD=${STR8_ADMIN_PASSWORD}
FLEET_WEB_FIRST_RUN_SETUP=${FLEET_WEB_FIRST_RUN_SETUP}

# --- Auto-Generated Internal Secrets ---
FLEET_COMMAND_TOKEN=${FLEET_COMMAND_TOKEN}
DASHBOARD_LOGIN_TOKEN=${DASHBOARD_LOGIN_TOKEN}
ALERT_LOG_TOKEN=${ALERT_LOG_TOKEN}
SOAR_WEBHOOK_SECRET=${SOAR_WEBHOOK_SECRET}
SOAR_SETTINGS_ENCRYPTION_KEY=${SOAR_SETTINGS_ENCRYPTION_KEY}
SOAR_INDEXER_PASS=${SOAR_INDEXER_PASS}
SOAR_FLOW_JWT_SECRET=${SOAR_FLOW_JWT_SECRET}
SOAR_FLOW_ADMIN_PASSWORD=${SOAR_FLOW_ADMIN_PASSWORD}
MISP_API_TOKEN=${MISP_API_TOKEN}
FLEET_AGENT_POLL_TOKENS_JSON=${FLEET_AGENT_POLL_TOKENS_JSON}

# --- Optional: AI & Threat Intelligence Keys (can also be configured in WUI Settings) ---
GEMINI_API_KEY=${GEMINI_API_KEY}
OPENAI_API_KEY=${OPENAI_API_KEY}
ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY}
POLLINATIONS_API_KEY=${POLLINATIONS_API_KEY}
EXPERIENTIAL_API_KEY=${EXPERIENTIAL_API_KEY}
HCNSEC_API_KEY=${HCNSEC_API_KEY}
VIRUSTOTAL_API_KEY=${VIRUSTOTAL_API_KEY}
GSB_API_KEY=${GSB_API_KEY}
URLSCAN_API_KEY=${URLSCAN_API_KEY}
MALWAREBAZAAR_API_KEY=${MALWAREBAZAAR_API_KEY}
OTX_API_KEY=${OTX_API_KEY}

# --- Optional: Telegram HITL Notifications (enable with COMPOSE_PROFILES=telegram) ---
TELEGRAM_BOT_TOKEN=${TELEGRAM_BOT_TOKEN}
TELEGRAM_CHAT_ID=${TELEGRAM_CHAT_ID}
TELEGRAM_ALLOWED_CHAT_IDS=${TELEGRAM_ALLOWED_CHAT_IDS}
TELEGRAM_ALLOWED_USER_IDS=${TELEGRAM_ALLOWED_USER_IDS}

# --- Optional: Multi-Channel Notifications (v1.6+) ---
SLACK_WEBHOOK_URL=${SLACK_WEBHOOK_URL}
SLACK_SIGNING_SECRET=${SLACK_SIGNING_SECRET}
DISCORD_WEBHOOK_URL=${DISCORD_WEBHOOK_URL}
TEAMS_WEBHOOK_URL=${TEAMS_WEBHOOK_URL}
PAGERDUTY_ROUTING_KEY=${PAGERDUTY_ROUTING_KEY}
GENERIC_WEBHOOK_URL=${GENERIC_WEBHOOK_URL}
GENERIC_WEBHOOK_SECRET=${GENERIC_WEBHOOK_SECRET}

# --- Optional: Observability, Active Response & Ops (v1.6/v2.1) ---
FLEET_METRICS_PUBLIC=${FLEET_METRICS_PUBLIC}
SOAR_ALLOW_PRIVATE_IP_BLOCK=${SOAR_ALLOW_PRIVATE_IP_BLOCK}
MISP_SYNC_HOURS=${MISP_SYNC_HOURS}
HEALTHCHECK_PING_URL=${HEALTHCHECK_PING_URL}

# --- Optional: Cloudflare Zero Trust & Email 2FA ---
CF_ACCESS_TEAM_DOMAIN=${CF_ACCESS_TEAM_DOMAIN}
CF_ACCESS_AUD=${CF_ACCESS_AUD}
TRUST_CF_HEADERS=${TRUST_CF_HEADERS}
INSTALLER_HOSTS=${INSTALLER_HOSTS}
CLOUDFLARE_API_TOKEN=${CLOUDFLARE_API_TOKEN}
CLOUDFLARE_ACCOUNT_ID=${CLOUDFLARE_ACCOUNT_ID}
CLOUDFLARE_ACCESS_APP_ID=${CLOUDFLARE_ACCESS_APP_ID}
CLOUDFLARE_ACCESS_POLICY_ID=${CLOUDFLARE_ACCESS_POLICY_ID}
RESEND_API_KEY=${RESEND_API_KEY}
ADMIN_EMAIL=${ADMIN_EMAIL}
EOF

# Preserve any extra custom KEY=VALUE variables from an existing .env on re-run
if [ -f "$ENV_FILE" ]; then
  EXTRA_LINES=""
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ''|'#'*) continue ;;
    esac
    if printf '%s' "$line" | grep -qE '^[A-Za-z_][A-Za-z0-9_]*='; then
      k="${line%%=*}"
      if ! grep -qE "^${k}=" "$TMP_ENV"; then
        EXTRA_LINES="${EXTRA_LINES}${line}
"
      fi
    fi
  done < "$ENV_FILE"
  if [ -n "$EXTRA_LINES" ]; then
    printf '\n# --- Preserved Custom Variables ---\n%s' "$EXTRA_LINES" >> "$TMP_ENV"
  fi
fi

mv "$TMP_ENV" "$ENV_FILE"
chmod 600 "$ENV_FILE"
log "Configuration written to ${ENV_FILE} (mode 600)"

if [ "$NO_START" -eq 1 ]; then
  log "--no-start specified. Skipping container pull and startup."
  exit 0
fi

if [ "$NO_PULL" -eq 0 ]; then
  log "Pulling container images..."
  docker compose -f "${TARGET_DIR}/docker-compose.yml" --env-file "$ENV_FILE" pull
else
  log "--no-pull specified. Using local container images."
fi

log "Starting str8 self-host services..."
docker compose -f "${TARGET_DIR}/docker-compose.yml" --env-file "$ENV_FILE" up -d

HEALTH_CHECK_URL="http://127.0.0.1:${PORT}/api/config/public"
if [ "$STR8_BIND_ADDR" != "127.0.0.1" ] && [ "$STR8_BIND_ADDR" != "0.0.0.0" ]; then
  HEALTH_CHECK_URL="http://${STR8_BIND_ADDR}:${PORT}/api/config/public"
fi

if command -v curl >/dev/null 2>&1; then
  log "Waiting for dashboard health check..."
  READY=0
  for _ in $(seq 1 30); do
    if curl -fsS "$HEALTH_CHECK_URL" >/dev/null 2>&1; then
      READY=1
      break
    fi
    sleep 3
  done
  if [ "$READY" -eq 0 ]; then
    warn "Dashboard did not respond within 90s. Check logs with: docker compose -f ${TARGET_DIR}/docker-compose.yml logs"
  fi
fi

printf '\n'
printf '============================================================\n'
printf '  str8 Self-Host Stack is Ready\n'
printf '============================================================\n'
printf '  Dashboard URL : %s\n' "$PUBLIC_SOAR_URL"
if [ "$WEB_SETUP" -eq 1 ] && [ -z "$STR8_ADMIN_PASSWORD" ]; then
  printf '  Admin Setup   : Open %s in your browser to create the first admin account\n' "$PUBLIC_SOAR_URL"
else
  printf '  Admin Username: admin\n'
  if [ "$ADMIN_PW_GENERATED" -eq 1 ]; then
    printf '  Admin Password: %s\n' "$STR8_ADMIN_PASSWORD"
  else
    printf '  Admin Password: (unchanged from existing .env)\n'
  fi
fi
printf '  Agent Portal  : %s/install\n' "$PUBLIC_SOAR_URL"
printf '  Install Dir   : %s\n' "$TARGET_DIR"
printf '\n'
printf '  Next steps:\n'
printf '  1. Open %s and sign in with the admin credentials above.\n' "$PUBLIC_SOAR_URL"
printf '  2. Add AI / Threat Intel API keys in Settings (optional).\n'
printf '  3. Enroll endpoints via Deploy Agent or %s/install.\n' "$PUBLIC_SOAR_URL"
printf '\n'
printf '  Day-2 operations:\n'
printf '  - Update : cd %s && docker compose pull && docker compose up -d\n' "$TARGET_DIR"
printf '  - Logs   : cd %s && docker compose logs -f\n' "$TARGET_DIR"
printf '  - Stop   : cd %s && docker compose down\n' "$TARGET_DIR"
printf '============================================================\n'
