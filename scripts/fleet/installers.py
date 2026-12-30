"""Hardened zero-config agent installer templates (Linux, macOS, Windows)."""
from urllib.parse import urlparse


def _safe_host_from_origin(server_origin):
    parsed = urlparse(server_origin)
    return parsed.hostname or "127.0.0.1"


def generate_linux_installer_script(server_origin):
    host = _safe_host_from_origin(server_origin)
    return f"""#!/usr/bin/env bash
set -euo pipefail

# SOAR Agent Automated One-Line Installer (Linux)
SERVER_URL="{server_origin}"
SERVER_HOST="{host}"
AGENT_DIR="/opt/soar-agent"
TOKEN_DIR="/etc/soar-agent"
BINARY_PATH="/usr/local/bin/soar-agent"

if [ "$(id -u)" -ne 0 ]; then
  echo "[!] Run the installer with sudo: curl -sSL ${{SERVER_URL}}/api/enroll/script/linux | sudo bash"
  exit 1
fi

echo "============================================================"
echo "  SOAR Endpoint Agent Installer (Linux)"
echo "  Control Plane: ${{SERVER_URL}}"
echo "============================================================"

HOSTNAME_VAL="$(hostname | tr -cd 'a-zA-Z0-9._-' | cut -c1-48)"
ARCH_VAL="$(uname -m)"
case "$ARCH_VAL" in
  x86_64|amd64) BIN_ASSET="soar-agent" ;;
  aarch64|arm64) BIN_ASSET="soar-agent-linux-arm64" ;;
  *)
    echo "[x] Linux architecture '$ARCH_VAL' is not supported (available: x86_64, aarch64/arm64)."
    exit 1
    ;;
esac

kv_get() {{
  printf '%s\\n' "$1" | sed -n "s/^$2=//p" | head -n 1
}}

echo "[1/5] Requesting enrollment from the str8 server..."
ENROLL_RESP="$(curl -fsSL -X POST "${{SERVER_URL}}/api/enroll/request?format=text" \\
  -H "Content-Type: application/json" \\
  -d "{{\\"hostname\\":\\"${{HOSTNAME_VAL}}\\",\\"os\\":\\"linux\\",\\"arch\\":\\"${{ARCH_VAL}}\\"}}")"

REQ_ID="$(kv_get "$ENROLL_RESP" request_id)"
CLAIM_SECRET="$(kv_get "$ENROLL_RESP" claim_secret)"
if [ -z "$REQ_ID" ]; then
  echo "[x] Could not enroll with the str8 server. Response: $ENROLL_RESP"
  exit 1
fi

echo "[+] Request registered (Request ID: ${{REQ_ID}})."
echo "[!] Open the str8 dashboard -> Deploy agent -> Pending agent approvals and click Approve."
echo "[2/5] Waiting for admin approval..."

AGENT_ID=""
POLL_TOKEN=""
AGENT_NAME=""
for _ in $(seq 1 180); do
  STATUS_RESP="$(curl -fsSL "${{SERVER_URL}}/api/enroll/status?request_id=${{REQ_ID}}&claim_secret=${{CLAIM_SECRET}}&format=text" 2>/dev/null || true)"
  STATUS="$(kv_get "$STATUS_RESP" status)"
  STATUS="${{STATUS:-pending}}"
  if [ "$STATUS" = "approved" ]; then
    AGENT_ID="$(kv_get "$STATUS_RESP" agent_id)"
    POLL_TOKEN="$(kv_get "$STATUS_RESP" poll_token)"
    AGENT_NAME="$(kv_get "$STATUS_RESP" agent_name)"
    break
  elif [ "$STATUS" = "rejected" ]; then
    echo "[x] The enrollment request was REJECTED by an admin."
    exit 1
  fi
  sleep 3
done

if [ -z "$AGENT_ID" ] || [ -z "$POLL_TOKEN" ]; then
  echo "[x] Timed out waiting for admin approval, or the token could not be fetched."
  exit 1
fi

echo "[3/5] Downloading and verifying ${{BIN_ASSET}} (${{ARCH_VAL}})..."
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
curl -fsSL -o "${{TMP_DIR}}/soar-agent" "${{SERVER_URL}}/api/installer/download/${{BIN_ASSET}}"
EXPECTED_SHA="$(curl -fsSL "${{SERVER_URL}}/api/installer/checksum/${{BIN_ASSET}}" | tr -d '[:space:]')"
if ! printf '%s' "$EXPECTED_SHA" | grep -qE '^[0-9a-fA-F]{{64}}$'; then
  echo "[x] Could not get a valid SHA-256 checksum from the server."
  exit 1
fi
echo "${{EXPECTED_SHA}}  ${{TMP_DIR}}/soar-agent" | sha256sum -c -
install -m 0755 "${{TMP_DIR}}/soar-agent" "$BINARY_PATH"

echo "[4/5] Writing the configuration and systemd service..."
install -d -m 0700 "$TOKEN_DIR" "$AGENT_DIR"
install -d -m 0700 /var/ossec/quarantine
umask 077
printf '%s\\n' "$POLL_TOKEN" > "${{TOKEN_DIR}}/fleet.token"
printf 'SOAR_FLEET_POLL_TOKEN_FILE=%s/fleet.token\\n' "$TOKEN_DIR" > "${{TOKEN_DIR}}/fleet.env"
chmod 0600 "${{TOKEN_DIR}}/fleet.token" "${{TOKEN_DIR}}/fleet.env"

cat > /etc/systemd/system/soar-agent.service <<UNIT
[Unit]
Description=SOAR Lightweight Endpoint Agent (Rust)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${{BINARY_PATH}} --webhook ${{SERVER_URL}}/api/agent/webhook/alert --phishing-webhook ${{SERVER_URL}}/api/agent/webhook/phishing --agent-id ${{AGENT_ID}} --agent-name ${{AGENT_NAME}} --fleet-url ${{SERVER_URL}}/api/heartbeat --fleet-poll-token-file ${{TOKEN_DIR}}/fleet.token --scan-interval-secs 21600
Restart=always
RestartSec=5
Environment=RUST_LOG=info
EnvironmentFile=${{TOKEN_DIR}}/fleet.env

[Install]
WantedBy=multi-user.target
UNIT

echo "[5/5] Enabling the soar-agent service..."
systemctl daemon-reload
systemctl enable --now soar-agent
echo "[+] Installation complete. Agent ID: ${{AGENT_ID}} (${{AGENT_NAME}})."
"""


def generate_macos_installer_script(server_origin):
    host = _safe_host_from_origin(server_origin)
    return f"""#!/usr/bin/env bash
set -euo pipefail

# SOAR Agent Automated One-Line Installer (macOS)
SERVER_URL="{server_origin}"
SERVER_HOST="{host}"
TOKEN_DIR="/etc/soar-agent"
BINARY_PATH="/usr/local/bin/soar-agent"
PLIST_PATH="/Library/LaunchDaemons/io.soar.agent.plist"

if [ "$(id -u)" -ne 0 ]; then
  echo "[!] Run the installer with sudo: curl -sSL ${{SERVER_URL}}/api/enroll/script/macos | sudo bash"
  exit 1
fi

HOSTNAME_VAL="$(scutil --get LocalHostName 2>/dev/null || hostname | tr -cd 'a-zA-Z0-9._-' | cut -c1-48)"
ARCH_VAL="$(uname -m)"
BIN_ASSET="soar-agent-macos-arm64"
if [ "$ARCH_VAL" = "x86_64" ]; then
  BIN_ASSET="soar-agent-macos-x86_64"
fi

kv_get() {{
  printf '%s\\n' "$1" | sed -n "s/^$2=//p" | head -n 1
}}

echo "[1/5] Requesting macOS enrollment (${{ARCH_VAL}})..."
ENROLL_RESP="$(curl -fsSL -X POST "${{SERVER_URL}}/api/enroll/request?format=text" \\
  -H "Content-Type: application/json" \\
  -d "{{\\"hostname\\":\\"${{HOSTNAME_VAL}}\\",\\"os\\":\\"macos\\",\\"arch\\":\\"${{ARCH_VAL}}\\"}}")"

REQ_ID="$(kv_get "$ENROLL_RESP" request_id)"
CLAIM_SECRET="$(kv_get "$ENROLL_RESP" claim_secret)"
if [ -z "$REQ_ID" ]; then
  echo "[x] Could not enroll with the str8 server."
  exit 1
fi

echo "[2/5] Waiting for admin approval (Request ID: ${{REQ_ID}})..."
AGENT_ID=""
POLL_TOKEN=""
AGENT_NAME=""
for _ in $(seq 1 180); do
  STATUS_RESP="$(curl -fsSL "${{SERVER_URL}}/api/enroll/status?request_id=${{REQ_ID}}&claim_secret=${{CLAIM_SECRET}}&format=text" 2>/dev/null || true)"
  STATUS="$(kv_get "$STATUS_RESP" status)"
  STATUS="${{STATUS:-pending}}"
  if [ "$STATUS" = "approved" ]; then
    AGENT_ID="$(kv_get "$STATUS_RESP" agent_id)"
    POLL_TOKEN="$(kv_get "$STATUS_RESP" poll_token)"
    AGENT_NAME="$(kv_get "$STATUS_RESP" agent_name)"
    break
  elif [ "$STATUS" = "rejected" ]; then
    echo "[x] The enrollment request was REJECTED by an admin."
    exit 1
  fi
  sleep 3
done

if [ -z "$AGENT_ID" ] || [ -z "$POLL_TOKEN" ]; then
  echo "[x] Timed out waiting for admin approval."
  exit 1
fi

echo "[3/5] Downloading and verifying ${{BIN_ASSET}}..."
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
curl -fsSL -o "${{TMP_DIR}}/soar-agent" "${{SERVER_URL}}/api/installer/download/${{BIN_ASSET}}"
EXPECTED_SHA="$(curl -fsSL "${{SERVER_URL}}/api/installer/checksum/${{BIN_ASSET}}" | tr -d '[:space:]')"
if ! printf '%s' "$EXPECTED_SHA" | grep -qE '^[0-9a-fA-F]{{64}}$'; then
  echo "[x] Could not get a valid SHA-256 checksum from the server."
  exit 1
fi
echo "${{EXPECTED_SHA}}  ${{TMP_DIR}}/soar-agent" | shasum -a 256 -c -
install -d -m 0755 /usr/local/bin
install -m 0755 "${{TMP_DIR}}/soar-agent" "$BINARY_PATH"

echo "[4/5] Writing the token and LaunchDaemon..."
install -d -m 0700 "$TOKEN_DIR" /var/ossec/quarantine
umask 077
printf '%s\\n' "$POLL_TOKEN" > "${{TOKEN_DIR}}/fleet.token"
chmod 0600 "${{TOKEN_DIR}}/fleet.token"

cat > "$PLIST_PATH" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>io.soar.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>${{BINARY_PATH}}</string>
    <string>--webhook</string><string>${{SERVER_URL}}/api/agent/webhook/alert</string>
    <string>--phishing-webhook</string><string>${{SERVER_URL}}/api/agent/webhook/phishing</string>
    <string>--agent-id</string><string>${{AGENT_ID}}</string>
    <string>--agent-name</string><string>${{AGENT_NAME}}</string>
    <string>--fleet-url</string><string>${{SERVER_URL}}/api/heartbeat</string>
    <string>--fleet-poll-token-file</string><string>${{TOKEN_DIR}}/fleet.token</string>
    <string>--scan-interval-secs</string><string>21600</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
PLIST

echo "[5/5] Loading the LaunchDaemon..."
launchctl unload "$PLIST_PATH" 2>/dev/null || true
launchctl load -w "$PLIST_PATH"
echo "[+] macOS installation complete. Agent ID: ${{AGENT_ID}}."
"""


def generate_windows_installer_script(server_origin):
    host = _safe_host_from_origin(server_origin)
    return f"""# SOAR Agent Automated One-Line Installer (Windows PowerShell)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServerUrl = "{server_origin}"
$ServerHost = "{host}"
$InstallDir = "$env:ProgramFiles\\soar-agent"
$BinPath = "$InstallDir\\soar-agent.exe"
$TokenDir = "$env:ProgramData\\soar-agent"
$TokenFile = "$TokenDir\\fleet.token"
$TaskName = "SOAR Agent"

$HostName = $env:COMPUTERNAME
$Arch = $env:PROCESSOR_ARCHITECTURE

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {{
    throw "Run PowerShell as Administrator to install the str8 agent."
}}

Write-Host "[1/5] Requesting enrollment from $ServerUrl ..."
$Body = @{{ hostname = $HostName; os = "windows"; arch = $Arch }} | ConvertTo-Json
$Enroll = Invoke-RestMethod -Uri "$ServerUrl/api/enroll/request" -Method Post -ContentType "application/json" -Body $Body
$ReqId = $Enroll.request_id
$ClaimSecret = $Enroll.claim_secret
if (-not $ReqId) {{ throw "Could not enroll with the str8 server." }}

Write-Host "[2/5] Waiting for admin approval (Request ID: $ReqId)..."
$AgentId = $null
$PollToken = $null
$AgentName = $null
for ($i = 0; $i -lt 180; $i++) {{
    try {{
        $St = Invoke-RestMethod -Uri "$ServerUrl/api/enroll/status?request_id=$ReqId&claim_secret=$ClaimSecret" -Method Get
        if ($St.status -eq "approved") {{
            $AgentId = $St.agent_id
            $PollToken = $St.poll_token
            $AgentName = $St.agent_name
            break
        }} elseif ($St.status -eq "rejected") {{
            throw "The enrollment request was REJECTED by an admin."
        }}
    }} catch {{}}
    Start-Sleep -Seconds 3
}}
if (-not $AgentId -or -not $PollToken) {{ throw "Timed out waiting for admin approval." }}

Write-Host "[3/5] Downloading and verifying soar-agent.exe ..."
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $TokenDir | Out-Null
Invoke-WebRequest -Uri "$ServerUrl/api/installer/download/soar-agent.exe" -OutFile $BinPath -UseBasicParsing
$ExpectedSha = (Invoke-WebRequest -Uri "$ServerUrl/api/installer/checksum/soar-agent.exe" -UseBasicParsing).Content.Trim().ToLower()
if ($ExpectedSha -notmatch '^[0-9a-f]{{64}}$') {{
    Remove-Item $BinPath -Force -ErrorAction SilentlyContinue
    throw "SHA-256 verification failed: the server checksum is not valid."
}}
$ActualSha = (Get-FileHash -Path $BinPath -Algorithm SHA256).Hash.ToLower()
if ($ActualSha -ne $ExpectedSha) {{
    Remove-Item $BinPath -Force -ErrorAction SilentlyContinue
    throw "SHA-256 verification failed!"
}}

Write-Host "[4/5] Saving the token with a strict NTFS ACL..."
Remove-Item $TokenFile -Force -ErrorAction SilentlyContinue
[System.IO.File]::WriteAllText($TokenFile, $PollToken)
icacls $TokenFile /inheritance:r /grant:r "*S-1-5-18:(R)" "*S-1-5-32-544:(R)" | Out-Null

Write-Host "[5/5] Registering the scheduled task $TaskName ..."
$Watch = "$env:USERPROFILE\\Downloads,$env:USERPROFILE\\Desktop,$env:USERPROFILE\\Documents"
$ArgsStr = "--webhook $ServerUrl/api/agent/webhook/alert --phishing-webhook $ServerUrl/api/agent/webhook/phishing --agent-id $AgentId --agent-name `"$AgentName`" --fleet-url $ServerUrl/api/heartbeat --fleet-poll-token-file `"$TokenFile`" --watch `"$Watch`" --scan-interval-secs 21600"
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
$Action = New-ScheduledTaskAction -Execute $BinPath -Argument $ArgsStr
$Trigger1 = New-ScheduledTaskTrigger -AtStartup
$Trigger2 = New-ScheduledTaskTrigger -AtLogOn
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger @($Trigger1, $Trigger2) -Principal $Principal -Settings $Settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host "[+] Windows installation complete. Agent ID: $AgentId ($AgentName)."
"""


def generate_linux_update_script(server_origin):
    host = _safe_host_from_origin(server_origin)
    return f"""#!/usr/bin/env bash
set -euo pipefail

# SOAR Agent Automated One-Line Updater (Linux)
SERVER_URL="{server_origin}"
SERVER_HOST="{host}"
TOKEN_DIR="/etc/soar-agent"
BINARY_PATH="/usr/local/bin/soar-agent"

if [ "$(id -u)" -ne 0 ]; then
  echo "[!] Run the updater with sudo: curl -sSL ${{SERVER_URL}}/api/update/script/linux | sudo bash"
  exit 1
fi

echo "============================================================"
echo "  SOAR Endpoint Agent Updater (Linux)"
echo "  Control Plane: ${{SERVER_URL}}"
echo "============================================================"

if [ ! -f "$BINARY_PATH" ] && [ ! -f "${{TOKEN_DIR}}/fleet.token" ]; then
  echo "[!] The str8 agent is not installed on this system."
  echo "    For a new installation, run:"
  echo "    curl -sSL ${{SERVER_URL}}/api/enroll/script/linux | sudo bash"
  exit 1
fi

ARCH_VAL="$(uname -m)"
case "$ARCH_VAL" in
  x86_64|amd64) BIN_ASSET="soar-agent" ;;
  aarch64|arm64) BIN_ASSET="soar-agent-linux-arm64" ;;
  *)
    echo "[x] Linux architecture '$ARCH_VAL' is not supported (available: x86_64, aarch64/arm64)."
    exit 1
    ;;
esac

echo "[1/4] Downloading and verifying the latest ${{BIN_ASSET}} (${{ARCH_VAL}})..."
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
curl -fsSL -o "${{TMP_DIR}}/soar-agent" "${{SERVER_URL}}/api/installer/download/${{BIN_ASSET}}"
EXPECTED_SHA="$(curl -fsSL "${{SERVER_URL}}/api/installer/checksum/${{BIN_ASSET}}" | tr -d '[:space:]')"
if ! printf '%s' "$EXPECTED_SHA" | grep -qE '^[0-9a-fA-F]{{64}}$'; then
  echo "[x] Could not get a valid SHA-256 checksum from the server."
  exit 1
fi
echo "${{EXPECTED_SHA}}  ${{TMP_DIR}}/soar-agent" | sha256sum -c -

echo "[2/4] Stopping the soar-agent service..."
if command -v systemctl >/dev/null 2>&1; then
  systemctl stop soar-agent 2>/dev/null || true
elif command -v rc-service >/dev/null 2>&1; then
  rc-service soar-agent stop 2>/dev/null || true
fi

echo "[3/4] Installing the verified soar-agent binary..."
install -d -m 0755 /usr/local/bin
install -m 0755 "${{TMP_DIR}}/soar-agent" "$BINARY_PATH"

echo "[4/4] Restarting the soar-agent service..."
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload 2>/dev/null || true
  systemctl restart soar-agent
  echo "[+] Update complete. The soar-agent service is updated and running."
elif command -v rc-service >/dev/null 2>&1; then
  rc-service soar-agent restart
  echo "[+] Update complete. The soar-agent service is updated and running."
else
  echo "[+] The soar-agent binary was updated at ${{BINARY_PATH}}."
fi
"""


def generate_windows_update_script(server_origin):
    host = _safe_host_from_origin(server_origin)
    return f"""# SOAR Agent Automated One-Line Updater (Windows PowerShell)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServerUrl = "{server_origin}"
$ServerHost = "{host}"
$InstallDir = "$env:ProgramFiles\\soar-agent"
$BinPath = "$InstallDir\\soar-agent.exe"
$TokenDir = "$env:ProgramData\\soar-agent"
$TokenFile = "$TokenDir\\fleet.token"
$TaskName = "SOAR Agent"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {{
    throw "Run PowerShell as Administrator to update the str8 agent."
}}

Write-Host "============================================================"
Write-Host "  SOAR Endpoint Agent Updater (Windows)"
Write-Host "  Control Plane: $ServerUrl"
Write-Host "============================================================"

if (-not (Test-Path $BinPath)) {{
    throw "The str8 agent is not installed on this system ($BinPath not found). Run a new installation: irm `"$ServerUrl/api/enroll/script?os=windows`" | iex"
}}
if (-not (Test-Path $TokenFile)) {{
    throw "Agent token ($TokenFile) not found (legacy v0.2.0 installation). Run a new installation to enroll this endpoint: irm `"$ServerUrl/api/enroll/script?os=windows`" | iex"
}}

Write-Host "[1/4] Downloading and verifying the latest soar-agent.exe..."
$TempFile = [System.IO.Path]::GetTempFileName() + ".exe"
Invoke-WebRequest -Uri "$ServerUrl/api/installer/download/soar-agent.exe" -OutFile $TempFile -UseBasicParsing
$ExpectedSha = (Invoke-WebRequest -Uri "$ServerUrl/api/installer/checksum/soar-agent.exe" -UseBasicParsing).Content.Trim().ToLower()
if ($ExpectedSha -notmatch '^[0-9a-f]{{64}}$') {{
    Remove-Item $TempFile -Force -ErrorAction SilentlyContinue
    throw "SHA-256 verification failed: the server checksum is not valid."
}}
$ActualSha = (Get-FileHash -Path $TempFile -Algorithm SHA256).Hash.ToLower()
if ($ActualSha -ne $ExpectedSha) {{
    Remove-Item $TempFile -Force -ErrorAction SilentlyContinue
    throw "SHA-256 verification failed: the binary does not match the server checksum."
}}

Write-Host "[2/4] Stopping the soar-agent task and process..."
try {{ Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue }} catch {{}}
try {{ Stop-Process -Name "soar-agent" -Force -ErrorAction SilentlyContinue }} catch {{}}
Start-Sleep -Seconds 1

Write-Host "[3/4] Installing the new binary to $BinPath ..."
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Move-Item -Path $TempFile -Destination $BinPath -Force

Write-Host "[4/4] Restarting the scheduled task..."
try {{
    [Environment]::SetEnvironmentVariable("SOAR_FLEET_POLL_TOKEN_FILE", $TokenFile, "Machine")
    $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable
    Set-ScheduledTask -TaskName $TaskName -Settings $Settings | Out-Null
    Start-ScheduledTask -TaskName $TaskName
    Write-Host "[+] Update complete. The scheduled task '$TaskName' is running again."
}} catch {{
    Write-Host "[!] The scheduled task could not be started: $($_.Exception.Message)"
}}
"""


def generate_macos_update_script(server_origin):
    host = _safe_host_from_origin(server_origin)
    return f"""#!/usr/bin/env bash
set -euo pipefail

# SOAR Agent Automated One-Line Updater (macOS)
SERVER_URL="{server_origin}"
SERVER_HOST="{host}"
TOKEN_DIR="/etc/soar-agent"
BINARY_PATH="/usr/local/bin/soar-agent"
PLIST_PATH="/Library/LaunchDaemons/io.soar.agent.plist"

if [ "$(id -u)" -ne 0 ]; then
  echo "[!] Run the updater with sudo: curl -sSL ${{SERVER_URL}}/api/update/script/macos | sudo bash"
  exit 1
fi

echo "============================================================"
echo "  SOAR Endpoint Agent Updater (macOS)"
echo "  Control Plane: ${{SERVER_URL}}"
echo "============================================================"

ARCH_VAL="$(uname -m)"
BIN_ASSET="soar-agent-macos-arm64"
if [ "$ARCH_VAL" = "x86_64" ]; then
  BIN_ASSET="soar-agent-macos-x86_64"
fi

if [ ! -f "$BINARY_PATH" ] && [ ! -f "${{TOKEN_DIR}}/fleet.token" ]; then
  echo "[!] The str8 agent is not installed on this system."
  echo "    For a new installation, run:"
  echo "    curl -sSL ${{SERVER_URL}}/api/enroll/script/macos | sudo bash"
  exit 1
fi

echo "[1/4] Downloading and verifying the latest ${{BIN_ASSET}}..."
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
curl -fsSL -o "${{TMP_DIR}}/soar-agent" "${{SERVER_URL}}/api/installer/download/${{BIN_ASSET}}"
EXPECTED_SHA="$(curl -fsSL "${{SERVER_URL}}/api/installer/checksum/${{BIN_ASSET}}" | tr -d '[:space:]')"
if ! printf '%s' "$EXPECTED_SHA" | grep -qE '^[0-9a-fA-F]{{64}}$'; then
  echo "[x] Could not get a valid SHA-256 checksum from the server."
  exit 1
fi
echo "${{EXPECTED_SHA}}  ${{TMP_DIR}}/soar-agent" | shasum -a 256 -c -

echo "[2/4] Stopping the LaunchDaemon..."
launchctl unload "$PLIST_PATH" 2>/dev/null || true

echo "[3/4] Installing the verified soar-agent binary..."
install -d -m 0755 /usr/local/bin
install -m 0755 "${{TMP_DIR}}/soar-agent" "$BINARY_PATH"

echo "[4/4] Restarting the LaunchDaemon..."
if [ -f "$PLIST_PATH" ]; then
  launchctl load -w "$PLIST_PATH"
  echo "[+] Update complete. The LaunchDaemon io.soar.agent is active again."
else
  echo "[+] The binary was updated at ${{BINARY_PATH}}."
fi
"""

