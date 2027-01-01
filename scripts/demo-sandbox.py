#!/usr/bin/env python3
"""Zero-API-key sandbox demo seeder for str8.

Populates a running str8 control plane (fleet-monitor + optional alert-log)
with two synthetic endpoints and five safe, realistic threat scenarios (including
v2.1.0 Suricata external alert ingest and reversible block_ip containment) so new
evaluators can explore the Web UI, Quarantine Vault, MITRE ATT&CK matrix, and
HITL approval queue in under two minutes without configuring VirusTotal,
Telegram, or LLM API keys.

Usage:
  python3 scripts/demo-sandbox.py --dry-run
  python3 scripts/demo-sandbox.py --env-file .env
  python3 scripts/demo-sandbox.py --fleet-url http://127.0.0.1:8080 --token "$FLEET_COMMAND_TOKEN"
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
ALL_SCENARIOS = ("eicar", "unknown-exec", "process-chain", "phishing", "suricata-block")


def parse_env_file(path: Path) -> dict[str, str]:
    """Read KEY=VALUE pairs from a .env file without mutating os.environ."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key:
            values[key] = val
    return values


def _utc_now_iso(now: datetime.datetime | None = None) -> str:
    dt = now or datetime.datetime.now(datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_sandbox_agents(now: datetime.datetime | None = None) -> list[dict[str, Any]]:
    """Build two synthetic heartbeat payloads using RFC 5737 TEST-NET-2 IPs."""
    dt = (now or datetime.datetime.now(datetime.timezone.utc)).astimezone(datetime.timezone.utc)
    ts_epoch = int(dt.timestamp())
    return [
        {
            "id": "991",
            "name": "sandbox-linux-01",
            "ip": "198.51.100.11",
            "version": "0.4.0-sandbox",
            "os": "linux",
            "os_detail": "Debian 12 (Sandbox)",
            "arch": "x86_64",
            "cpu_pct": 12.4,
            "ram_gb": {"used": 1.4, "total": 4.0},
            "watch_paths": ["/home/sandbox/Downloads", "/home/sandbox/Desktop"],
            "quarantined_files": [
                {
                    "id": "sandbox-q-eicar-01",
                    "original": "/home/sandbox/Downloads/eicar-demo.com",
                    "quarantined": "/home/sandbox/.soar-quarantine/sandbox-q-eicar-01.quar",
                    "sha256": EICAR_SHA256,
                    "size": 68,
                    "timestamp": ts_epoch,
                    "restored": False,
                }
            ],
        },
        {
            "id": "992",
            "name": "sandbox-win-01",
            "ip": "198.51.100.12",
            "version": "0.4.0-sandbox",
            "os": "windows",
            "os_detail": "Windows 11 Pro (Sandbox)",
            "arch": "x86_64",
            "cpu_pct": 18.2,
            "ram_gb": {"used": 3.8, "total": 8.0},
            "watch_paths": [
                "C:\\Users\\sandbox\\Downloads",
                "C:\\Users\\sandbox\\Desktop",
            ],
        },
    ]


def build_sandbox_scenarios(
    selected: tuple[str, ...] = ALL_SCENARIOS,
    now: datetime.datetime | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (webhook_events, hitl_decisions) for the selected scenario names."""
    ts = _utc_now_iso(now)
    unknown_hash = hashlib.sha256(f"str8-sandbox-unknown-{ts}".encode("utf-8")).hexdigest()
    chain_hash = hashlib.sha256(f"str8-sandbox-chain-{ts}".encode("utf-8")).hexdigest()

    events: list[dict[str, Any]] = []
    decisions: list[dict[str, Any]] = []

    if "eicar" in selected:
        events.append(
            {
                "ts": ts,
                "agent": "sandbox-linux-01",
                "agent_id": "991",
                "path": "/home/sandbox/Downloads/eicar-demo.com",
                "hash": EICAR_SHA256,
                "severity": "CRITICAL",
                "status": "quarantined",
                "action": "quarantine",
                "by": "str8-sandbox",
                "rule_id": "554",
                "rule_level": 12,
                "rule_desc": "Sandbox FIM: EICAR standard anti-malware test file",
                "verdict": "auto-quarantine (consensus: EICAR test signature)",
                "size": "68",
                "perm": "0644",
                "uname": "sandbox",
                "ai": (
                    "[Sandbox Demo] High-confidence EICAR test signature matched. "
                    "Autonomous Tier-1 containment quarantined the file to the "
                    "Quarantine Vault (MITRE ATT&CK T1204.002, D3FEND D3-CQ)."
                ),
            }
        )

    if "unknown-exec" in selected:
        unknown_path = "/home/sandbox/Downloads/invoice-viewer-demo.elf"
        events.append(
            {
                "ts": ts,
                "agent": "sandbox-linux-01",
                "agent_id": "991",
                "path": unknown_path,
                "hash": unknown_hash,
                "severity": "MEDIUM",
                "status": "hitl-review",
                "rule_id": "554",
                "rule_level": 7,
                "rule_desc": "Sandbox FIM: Unknown risky executable queued for analyst review",
                "verdict": "hitl-review (unknown hash, risky extension .elf)",
                "size": "48128",
                "perm": "0755",
                "uname": "sandbox",
                "ai": (
                    "[Sandbox Demo] Unseen executable hash with no threat-feed reputation. "
                    "Non-Destructive Default routed this item to the HITL approval queue "
                    "instead of auto-quarantining it."
                ),
            }
        )
        decisions.append(
            {
                "hash": unknown_hash,
                "agent_id": "991",
                "agent_name": "sandbox-linux-01",
                "filepath": unknown_path,
                "severity": "MEDIUM",
                "tier": "tier-3-hitl",
                "hitl": True,
                "reason": "Sandbox demo: unknown .elf executable awaiting analyst decision",
            }
        )

    if "process-chain" in selected:
        ps_path = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        cmd_line = (
            "powershell.exe -NoProfile -WindowStyle Hidden "
            "-EncodedCommand UABpAG4AZwAgAGwAbwBjAGEAbABoAG8AcwB0AA=="
        )
        parent_img = "C:\\Windows\\System32\\cmd.exe"
        parent_cmd = "cmd.exe /c C:\\Users\\sandbox\\Downloads\\invoice.bat"
        events.append(
            {
                "ts": ts,
                "agent": "sandbox-win-01",
                "agent_id": "992",
                "path": ps_path,
                "hash": chain_hash,
                "severity": "HIGH",
                "status": "pending-hitl",
                "rule_id": "110002",
                "rule_level": 10,
                "rule_desc": "Sandbox Process Chain: cmd.exe spawned hidden PowerShell",
                "verdict": "hitl-chain (T1059.001 encoded PowerShell execution)",
                "command_line": cmd_line,
                "parent_image": parent_img,
                "parent_command_line": parent_cmd,
                "ai": (
                    "[Sandbox Demo] Suspicious parent-child chain cmd.exe -> hidden "
                    "PowerShell (MITRE ATT&CK T1059.001). Review command line before "
                    "taking containment action."
                ),
            }
        )
        decisions.append(
            {
                "hash": chain_hash,
                "agent_id": "992",
                "agent_name": "sandbox-win-01",
                "filepath": ps_path,
                "severity": "HIGH",
                "tier": "tier-2-hitl",
                "hitl": True,
                "reason": "Sandbox demo: rule 110002 cmd.exe -> hidden PowerShell",
            }
        )

    if "phishing" in selected:
        events.append(
            {
                "ts": ts,
                "agent": "sandbox-win-01",
                "agent_id": "992",
                "path": "C:\\Users\\sandbox\\Downloads\\urgent-payroll.url",
                "url": "https://login-verify.example.invalid/auth",
                "severity": "HIGH",
                "status": "sinkholed",
                "action": "sinkhole",
                "by": "str8-sandbox",
                "rule_id": "100002",
                "rule_level": 10,
                "rule_desc": "Sandbox Phishing: Malicious URL extracted and sinkholed",
                "verdict": "auto-sinkhole (phishing consensus demo)",
                "ai": (
                    "[Sandbox Demo] Credential phishing domain extracted from shortcut file "
                    "and sinkholed on the endpoint hosts file (MITRE ATT&CK T1566.002, "
                    "D3FEND D3-DNSDL)."
                ),
            }
        )

    if "suricata-block" in selected:
        events.append(
            {
                "ts": ts,
                "agent": "sandbox-linux-01",
                "agent_id": "991",
                "path": "203.0.113.77",
                "severity": "HIGH",
                "status": "blocked",
                "action": "block_ip",
                "by": "str8-sandbox",
                "rule_id": "120002",
                "rule_level": 11,
                "rule_desc": "Sandbox Active Response: Blocked C2 IP 203.0.113.77 via STR8_BLOCK firewall chain",
                "verdict": "block_ip (Suricata C2 beacon alert -> reversible iptables rule)",
                "ai": (
                    "[Sandbox Demo] External Suricata EVE alert detected outbound C2 beaconing "
                    "to RFC 5737 test IP 203.0.113.77 (MITRE ATT&CK T1071.001). Reversible "
                    "block_ip containment applied on sandbox-linux-01."
                ),
            }
        )

    return events, decisions


def build_sandbox_ingests(
    selected: tuple[str, ...] = ALL_SCENARIOS,
    now: datetime.datetime | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """Return list of (source_name, payload) for POST /api/ingest/{source}."""
    ts = _utc_now_iso(now)
    ingests: list[tuple[str, dict[str, Any]]] = []
    if "suricata-block" in selected:
        ingests.append(
            (
                "suricata",
                {
                    "timestamp": ts,
                    "event_type": "alert",
                    "host": "sandbox-linux-01",
                    "src_ip": "198.51.100.11",
                    "src_port": 51822,
                    "dest_ip": "203.0.113.77",
                    "dest_port": 443,
                    "proto": "TCP",
                    "alert": {
                        "signature_id": 2034101,
                        "signature": "ET MALWARE Sandbox C2 Beacon Activity (T1071.001)",
                        "category": "A Network Trojan was detected",
                        "severity": 1,
                    },
                },
            )
        )
    return ingests


def post_json(url: str, payload: dict[str, Any], token: str = "", timeout: int = 10) -> tuple[int, dict[str, Any]]:
    """Send a JSON POST request and return (status_code, parsed_json_or_raw)."""
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, {"raw": raw}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"error": raw or str(exc)}


def resolve_scenarios(raw: str) -> tuple[str, ...]:
    if not raw or raw.strip().lower() == "all":
        return ALL_SCENARIOS
    picked = tuple(s.strip().lower() for s in raw.split(",") if s.strip())
    unknown = [s for s in picked if s not in ALL_SCENARIOS]
    if unknown:
        raise ValueError(
            f"Unknown scenario(s): {', '.join(unknown)}. Valid options: {', '.join(ALL_SCENARIOS)}"
        )
    return picked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Seed a str8 stack with zero-API-key synthetic sandbox scenarios."
    )
    parser.add_argument(
        "--fleet-url",
        default=os.environ.get("FLEET_URL", "http://127.0.0.1:8080"),
        help="Base URL of fleet-monitor (default: http://127.0.0.1:8080)",
    )
    parser.add_argument(
        "--alert-log-url",
        default=os.environ.get("ALERT_LOG_URL", "http://127.0.0.1:8091"),
        help="Base URL of alert-log for HITL queue registration (default: http://127.0.0.1:8091)",
    )
    parser.add_argument(
        "--env-file",
        default=".env",
        help="Optional .env file to load FLEET_COMMAND_TOKEN / ALERT_LOG_TOKEN from (default: .env)",
    )
    parser.add_argument("--token", default="", help="Override FLEET_COMMAND_TOKEN")
    parser.add_argument("--alert-log-token", default="", help="Override ALERT_LOG_TOKEN")
    parser.add_argument(
        "--scenarios",
        default="all",
        help=f"Comma-separated subset of scenarios ({', '.join(ALL_SCENARIOS)}) or 'all'",
    )
    parser.add_argument(
        "--skip-hitl",
        action="store_true",
        help="Skip posting pending decisions to alert-log",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print synthetic payloads as JSON and exit without sending HTTP requests",
    )
    args = parser.parse_args(argv)

    try:
        selected = resolve_scenarios(args.scenarios)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    env_values = parse_env_file(Path(args.env_file)) if args.env_file else {}
    fleet_token = args.token or os.environ.get("FLEET_COMMAND_TOKEN", "") or env_values.get("FLEET_COMMAND_TOKEN", "")
    alert_token = (
        args.alert_log_token
        or os.environ.get("ALERT_LOG_TOKEN", "")
        or env_values.get("ALERT_LOG_TOKEN", "")
    )

    agents = build_sandbox_agents()
    events, decisions = build_sandbox_scenarios(selected=selected)
    ingests = build_sandbox_ingests(selected=selected)

    if args.dry_run:
        print(
            json.dumps(
                {
                    "dry_run": True,
                    "scenarios": list(selected),
                    "agents": agents,
                    "events": events,
                    "external_ingests": [{"source": src, "payload": pl} for src, pl in ingests],
                    "hitl_decisions": [] if args.skip_hitl else decisions,
                },
                indent=2,
            )
        )
        return 0

    if not fleet_token:
        print(
            "Error: FLEET_COMMAND_TOKEN is required (pass --token, set env, or point --env-file at .env).",
            file=sys.stderr,
        )
        return 2

    fleet_base = args.fleet_url.rstrip("/")
    alert_base = args.alert_log_url.rstrip("/")
    failures = 0

    for agent in agents:
        try:
            code, body = post_json(f"{fleet_base}/api/heartbeat", agent, token=fleet_token)
            ok = 200 <= code < 300
            print(f"[heartbeat] {agent['id']} {agent['name']} -> HTTP {code}")
            if not ok:
                print(f"  detail: {body}", file=sys.stderr)
                failures += 1
        except urllib.error.URLError as exc:
            print(f"[heartbeat] {agent['id']} failed: {exc}", file=sys.stderr)
            failures += 1

    for ev in events:
        try:
            code, body = post_json(f"{fleet_base}/webhook-log", ev, token=fleet_token)
            ok = 200 <= code < 300
            print(f"[event] {ev['severity']:8s} {ev['status']:12s} {ev['agent']} -> HTTP {code}")
            if not ok:
                print(f"  detail: {body}", file=sys.stderr)
                failures += 1
        except urllib.error.URLError as exc:
            print(f"[event] {ev['agent']} failed: {exc}", file=sys.stderr)
            failures += 1

    for src, pl in ingests:
        try:
            code, body = post_json(f"{fleet_base}/api/ingest/{src}", pl, token=fleet_token)
            ok = 200 <= code < 300
            print(f"[ingest] {src:8s} -> HTTP {code}")
            if not ok:
                print(f"  detail: {body}", file=sys.stderr)
                failures += 1
        except urllib.error.URLError as exc:
            print(f"[ingest] {src} failed: {exc}", file=sys.stderr)
            failures += 1

    if not args.skip_hitl and decisions:
        for dec in decisions:
            try:
                code, body = post_json(f"{alert_base}/decision/pending", dec, token=alert_token)
                print(f"[hitl] {dec['severity']:8s} {dec['agent_name']} -> HTTP {code}")
                if not (200 <= code < 300):
                    print(f"  note: alert-log returned {body}", file=sys.stderr)
            except urllib.error.URLError as exc:
                print(
                    f"[hitl] skipped ({alert_base} unreachable: {exc}). "
                    "Dashboard events are still seeded.",
                    file=sys.stderr,
                )
                break

    if failures:
        print(f"Sandbox seeding completed with {failures} error(s).", file=sys.stderr)
        return 1

    print(
        f"Sandbox seeded: {len(agents)} agents, {len(events)} events, "
        f"{len(ingests)} external ingests, "
        f"{0 if args.skip_hitl else len(decisions)} HITL queue items."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
