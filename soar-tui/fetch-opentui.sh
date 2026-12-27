#!/usr/bin/env bash
# Unduh library native OpenTUI (pin versi + SHA-256) ke soar-tui/vendor/opentui-native.
# Naik versi: ganti VERSION + checksum di sini DAN `opentui` di Cargo.toml.
set -euo pipefail

VERSION="0.9.19"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)  PLATFORM="linux-x64";   SHA256="0605fc5730ecfbd6a115ae339e1a149c03f6f65df0e3b47304d502f3110d90f3" ;;
  Linux-aarch64) PLATFORM="linux-arm64"; SHA256="947a01c6e9766e9754fffa0b200dac11f1f0646919c6c03aa0dd65d329c238d4" ;;
  *) echo "platform belum didukung: $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac

cd "$(dirname "$0")"
DEST="vendor/opentui-native"
if [ -f "$DEST/libopentui.a" ] && [ "$(cat "$DEST/.sha256" 2>/dev/null || true)" = "$SHA256" ]; then
  echo "OpenTUI $VERSION ($PLATFORM) sudah ada"
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
curl -fsSL -o "$TMP/opentui.zip" \
  "https://github.com/anomalyco/opentui/releases/download/v${VERSION}/opentui-native-v${VERSION}-${PLATFORM}.zip"
echo "$SHA256  $TMP/opentui.zip" | sha256sum -c - >/dev/null

rm -rf "$DEST"
mkdir -p "$DEST"
python3 -I -m zipfile -e "$TMP/opentui.zip" "$DEST"
echo "$SHA256" > "$DEST/.sha256"
echo "OpenTUI $VERSION ($PLATFORM) siap di soar-tui/$DEST"
