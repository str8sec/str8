#!/usr/bin/env bash
set -euo pipefail

BINARY=""
VERSION=""
ARCH="amd64"
OUT_DIR="dist"

usage() {
  cat <<'EOF'
Usage: build-deb.sh --binary <path> --version <semver> [--arch amd64|arm64] [--out <dir>]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary) BINARY="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --arch) ARCH="${2:-}"; shift 2 ;;
    --out) OUT_DIR="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ -z "$BINARY" || ! -f "$BINARY" ]]; then
  echo "Error: --binary must point to an existing soar-agent executable." >&2
  exit 1
fi

if [[ -z "$VERSION" ]]; then
  echo "Error: --version is required (e.g. 2.1.0)." >&2
  exit 1
fi

case "$ARCH" in
  amd64|arm64) ;;
  *) echo "Error: --arch must be amd64 or arm64." >&2; exit 1 ;;
esac

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "Error: dpkg-deb is required to build .deb packages." >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

PKG_ROOT="$WORK_DIR/soar-agent_${VERSION}_${ARCH}"
mkdir -p \
  "$PKG_ROOT/DEBIAN" \
  "$PKG_ROOT/usr/local/bin" \
  "$PKG_ROOT/etc/systemd/system" \
  "$PKG_ROOT/etc/soar-agent"

install -m 0755 "$BINARY" "$PKG_ROOT/usr/local/bin/soar-agent"

cat > "$PKG_ROOT/etc/systemd/system/soar-agent.service" <<'EOF'
[Unit]
Description=str8 Lightweight Rust Endpoint Agent (soar-agent)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=SOAR_AGENT_ID=003
Environment=SOAR_AGENT_NAME=soar-agent
Environment=SOAR_FLEET_URL=http://127.0.0.1:8080/api/heartbeat
Environment=SOAR_WEBHOOK_URL=http://127.0.0.1:8080/api/agent/webhook/alert
Environment=SOAR_PHISHING_WEBHOOK_URL=http://127.0.0.1:8080/api/agent/webhook/phishing
Environment=SOAR_POLL_TOKEN_FILE=/etc/soar-agent/poll.token
EnvironmentFile=-/etc/soar-agent/agent.env
ExecStart=/usr/local/bin/soar-agent \
  --agent-id ${SOAR_AGENT_ID} \
  --agent-name ${SOAR_AGENT_NAME} \
  --fleet-url ${SOAR_FLEET_URL} \
  --webhook ${SOAR_WEBHOOK_URL} \
  --phishing-webhook ${SOAR_PHISHING_WEBHOOK_URL} \
  --fleet-poll-token-file ${SOAR_POLL_TOKEN_FILE}
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=/var/lib/soar-agent /var/ossec/quarantine /etc/hosts

[Install]
WantedBy=multi-user.target
EOF

cat > "$PKG_ROOT/etc/soar-agent/agent.env.example" <<'EOF'
SOAR_AGENT_ID=003
SOAR_AGENT_NAME=workstation-01
SOAR_FLEET_URL=https://soar.example.com/api/heartbeat
SOAR_WEBHOOK_URL=https://soar.example.com/api/agent/webhook/alert
SOAR_POLL_TOKEN_FILE=/etc/soar-agent/poll.token
# Optional custom local static rules JSON file:
# SOAR_STATIC_RULES=/etc/soar-agent/static-rules.json
EOF

cat > "$PKG_ROOT/DEBIAN/control" <<EOF
Package: soar-agent
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Maintainer: str8sec <security@str8sec.local>
Homepage: https://github.com/str8sec/str8
Description: Lightweight Rust endpoint security agent for str8 SOAR
 Monitors files (FIM), removable media, ransomware canaries, process chains,
 and local static signatures with autonomous quarantine and DNS sinkhole.
EOF

cat > "$PKG_ROOT/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -e
mkdir -p /var/lib/soar-agent /etc/soar-agent /var/ossec/quarantine
chmod 0700 /var/ossec/quarantine
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
EOF
chmod 0755 "$PKG_ROOT/DEBIAN/postinst"

mkdir -p "$OUT_DIR"
OUT_DEB="${OUT_DIR%/}/soar-agent_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$PKG_ROOT" "$OUT_DEB"
echo "Built $OUT_DEB"
