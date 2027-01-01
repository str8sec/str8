"""Universal external alert ingestion normalizers (Falco, Suricata EVE, Generic Webhook)."""

import hashlib
import re
import time
from datetime import datetime, timezone

MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)

VALID_SOURCES = ("falco", "suricata", "generic")

FALCO_PRIORITY_MAP = {
    "emergency": ("CRITICAL", 14),
    "alert": ("CRITICAL", 13),
    "critical": ("CRITICAL", 12),
    "error": ("HIGH", 10),
    "warning": ("HIGH", 8),
    "notice": ("MEDIUM", 6),
    "informational": ("INFO", 3),
    "info": ("INFO", 3),
    "debug": ("INFO", 2),
}

SURICATA_SEVERITY_MAP = {
    1: ("CRITICAL", 12),
    2: ("HIGH", 9),
    3: ("MEDIUM", 6),
}

GENERIC_SEVERITY_LEVEL = {
    "CRITICAL": 12,
    "HIGH": 9,
    "MEDIUM": 6,
    "LOW": 4,
    "INFO": 3,
}


def _clean_text(val, max_len=1024):
    if val is None:
        return ""
    s = str(val).replace("\x00", "").strip()
    return s[:max_len]


def _extract_mitre_ids(*values):
    found = []
    seen = set()
    for val in values:
        if isinstance(val, (list, tuple)):
            items = val
        else:
            items = [val]
        for item in items:
            for match in MITRE_RE.findall(str(item or "")):
                norm = match.upper()
                if norm not in seen:
                    seen.add(norm)
                    found.append(norm)
    return found


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _stable_agent_id(source, host):
    safe_host = re.sub(r"[^a-zA-Z0-9._-]", "_", str(host or "").strip())[:40]
    if safe_host:
        return f"ext-{source}-{safe_host}"[:64]
    return f"ext-{source}"


def _event_id(source, unique_seed):
    raw = f"{source}:{unique_seed}:{time.time_ns()}".encode("utf-8", errors="ignore")
    return hashlib.sha256(raw).hexdigest()[:24]


def normalize_falco_alert(payload):
    """Normalize a Falco JSON webhook alert into str8's canonical event schema."""
    if not isinstance(payload, dict):
        raise ValueError("Falco payload must be a JSON object")
    rule = _clean_text(payload.get("rule"), 256)
    output = _clean_text(payload.get("output"), 2048)
    if not rule and not output:
        raise ValueError("Falco payload requires 'rule' or 'output'")

    prio = _clean_text(payload.get("priority") or "warning", 32).lower()
    severity, rule_level = FALCO_PRIORITY_MAP.get(prio, ("HIGH", 8))

    fields = payload.get("output_fields")
    if not isinstance(fields, dict):
        fields = {}
    hostname = _clean_text(
        payload.get("hostname") or fields.get("host.name") or fields.get("k8s.node.name") or "falco-host",
        128,
    )
    tags = payload.get("tags") if isinstance(payload.get("tags"), list) else []
    mitre_ids = _extract_mitre_ids(tags, rule, output)

    cmd_line = _clean_text(fields.get("proc.cmdline") or fields.get("proc.exepath") or "", 1024)
    parent_img = _clean_text(fields.get("proc.pname") or "", 256)
    target_path = _clean_text(
        fields.get("fd.name") or fields.get("proc.exepath") or fields.get("fd.rip") or rule,
        512,
    )
    remote_ip = _clean_text(fields.get("fd.rip") or fields.get("fd.sip") or "", 64)
    ts = _clean_text(payload.get("time"), 64) or _now_iso()

    rule_hash = hashlib.sha256(rule.encode("utf-8")).hexdigest()[:6]
    return {
        "id": _event_id("falco", f"{hostname}:{rule}:{target_path}"),
        "ts": ts,
        "type": "falco",
        "source": "falco",
        "agent": hostname,
        "agent_id": _stable_agent_id("falco", hostname),
        "path": target_path,
        "hash": "",
        "severity": severity,
        "status": "alerted",
        "ai": output[:1000],
        "url": remote_ip,
        "verdict": f"falco:{prio}",
        "rule_id": f"falco-{rule_hash}",
        "rule_level": rule_level,
        "rule_desc": f"Falco: {rule or output[:140]}",
        "command_line": cmd_line,
        "parent_image": parent_img,
        "parent_command_line": "",
        "mitre_ids": mitre_ids,
        "remote_ip": remote_ip,
    }


def normalize_suricata_eve(payload):
    """Normalize a Suricata EVE JSON alert (`event_type == 'alert'`) into str8's canonical event schema."""
    if not isinstance(payload, dict):
        raise ValueError("Suricata EVE payload must be a JSON object")
    alert = payload.get("alert")
    if not isinstance(alert, dict):
        raise ValueError("Suricata EVE payload requires an 'alert' object")

    sig = _clean_text(alert.get("signature"), 256)
    if not sig:
        raise ValueError("Suricata alert requires 'alert.signature'")
    sig_id = _clean_text(alert.get("signature_id") or "0", 32)
    try:
        sev_num = int(alert.get("severity") or 2)
    except (TypeError, ValueError):
        sev_num = 2
    severity, rule_level = SURICATA_SEVERITY_MAP.get(sev_num, ("MEDIUM", 6))

    category = _clean_text(alert.get("category"), 128)
    src_ip = _clean_text(payload.get("src_ip"), 64)
    dest_ip = _clean_text(payload.get("dest_ip"), 64)
    dest_port = _clean_text(payload.get("dest_port"), 16)
    proto = _clean_text(payload.get("proto"), 16)
    sensor = _clean_text(payload.get("host") or payload.get("sensor") or "suricata-sensor", 128)
    ts = _clean_text(payload.get("timestamp"), 64) or _now_iso()

    metadata = alert.get("metadata") if isinstance(alert.get("metadata"), dict) else {}
    mitre_ids = _extract_mitre_ids(
        metadata.get("mitre_technique_id"),
        metadata.get("attack_target"),
        sig,
        category,
    )
    flow_summary = f"{proto} {src_ip} -> {dest_ip}:{dest_port}".strip()
    target_val = dest_ip or src_ip or flow_summary

    return {
        "id": _event_id("suricata", f"{sensor}:{sig_id}:{src_ip}:{dest_ip}"),
        "ts": ts,
        "type": "suricata",
        "source": "suricata",
        "agent": sensor,
        "agent_id": _stable_agent_id("suricata", sensor),
        "path": target_val,
        "hash": "",
        "severity": severity,
        "status": "alerted",
        "ai": f"Suricata IDS [{category or 'alert'}]: {sig} ({flow_summary})",
        "url": dest_ip,
        "verdict": f"suricata:sev{sev_num}",
        "rule_id": f"suricata-{sig_id}",
        "rule_level": rule_level,
        "rule_desc": f"Suricata: {sig}",
        "command_line": flow_summary,
        "parent_image": "",
        "parent_command_line": "",
        "mitre_ids": mitre_ids,
        "src_ip": src_ip,
        "remote_ip": dest_ip,
    }


def normalize_generic_alert(payload):
    """Normalize a generic JSON security webhook alert into str8's canonical event schema."""
    if not isinstance(payload, dict):
        raise ValueError("Generic ingest payload must be a JSON object")
    title = _clean_text(payload.get("title") or payload.get("rule_desc") or payload.get("description"), 256)
    if not title:
        raise ValueError("Generic payload requires 'title' or 'description'")

    sev_raw = _clean_text(payload.get("severity") or "HIGH", 16).upper()
    if sev_raw not in GENERIC_SEVERITY_LEVEL:
        sev_raw = "HIGH"
    rule_level = GENERIC_SEVERITY_LEVEL[sev_raw]

    src_name = _clean_text(payload.get("source") or "external", 48).lower()
    src_name = re.sub(r"[^a-z0-9._-]", "_", src_name) or "external"
    host = _clean_text(payload.get("host") or payload.get("agent") or payload.get("hostname") or src_name, 128)
    agent_id = _clean_text(payload.get("agent_id"), 64) or _stable_agent_id(src_name, host)
    target = _clean_text(
        payload.get("filepath") or payload.get("path") or payload.get("target") or payload.get("ip") or payload.get("domain") or title,
        512,
    )
    mitre_ids = _extract_mitre_ids(payload.get("mitre_id"), payload.get("mitre_ids"), payload.get("tags"), title)
    ts = _clean_text(payload.get("timestamp") or payload.get("ts"), 64) or _now_iso()
    rule_id = _clean_text(payload.get("rule_id"), 64) or f"ext-{src_name}"

    return {
        "id": _event_id(src_name, f"{agent_id}:{rule_id}:{target}"),
        "ts": ts,
        "type": src_name,
        "source": src_name,
        "agent": host,
        "agent_id": agent_id,
        "path": target,
        "hash": _clean_text(payload.get("hash") or payload.get("sha256"), 128),
        "severity": sev_raw,
        "status": "alerted",
        "ai": _clean_text(payload.get("summary") or payload.get("ai") or payload.get("description") or title, 1000),
        "url": _clean_text(payload.get("url") or payload.get("domain") or payload.get("ip"), 512),
        "verdict": _clean_text(payload.get("verdict") or f"{src_name}:{sev_raw.lower()}", 64),
        "rule_id": rule_id,
        "rule_level": rule_level,
        "rule_desc": title,
        "command_line": _clean_text(payload.get("command_line"), 1024),
        "parent_image": _clean_text(payload.get("parent_image"), 256),
        "parent_command_line": _clean_text(payload.get("parent_command_line"), 1024),
        "mitre_ids": mitre_ids,
        "remote_ip": _clean_text(payload.get("ip") or payload.get("remote_ip"), 64),
    }


def normalize_external_alert(source, payload):
    src = str(source or "").strip().lower()
    if src == "falco":
        return normalize_falco_alert(payload)
    if src == "suricata":
        return normalize_suricata_eve(payload)
    if src == "generic":
        return normalize_generic_alert(payload)
    raise ValueError(f"unsupported ingest source '{source}' (expected falco|suricata|generic)")
