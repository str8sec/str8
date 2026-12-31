#!/usr/bin/env python3
"""Sisipkan node "Log ke Fleet" (HTTP Request) ke workflow n8n "Deteksi Malware".

Alasan: fleet-monitor.py menyediakan POST /webhook-log supaya Threat Events di
dashboard terisi. Node ini mengirim ringkasan verdict (severity + hash + path)
dari node `Rangkum Hasil` ke sana, sebagai cabang paralel supaya alur AR/Telegram
tidak berubah.

Pemakaian:
    # dari JSON workflow yang sudah ada
    python3 patch-n8n-log-fleet.py --in live.json --out patched.json

    # atau sekalian PUT ke n8n lewat API
    python3 patch-n8n-log-fleet.py --in live.json \
        --n8n-url http://127.0.0.1:5678 --api-key-file /tmp/n8n_api_key.txt --apply

Idempoten: kalau node "Log ke Fleet" sudah ada, hanya parameternya yang
diselaraskan (tidak menambah duplikat).
"""

import argparse
import json
import sys
import urllib.request

NODE_NAME = "Log ke Fleet"
NODE_ID = "5f3c1a90-6d2b-4c5e-9a71-0b8e4d2c7f13"
SOURCE_NODE = "Rangkum Hasil"
TARGET_NODE = "Cek Ancaman"  # tetangga yang sudah ada, biar cabang baru sejajar

# Alamat fleet-monitor DILIHAT DARI DALAM container n8n.
# 127.0.0.1 di dalam container = container itu sendiri, bukan host — sudah
# dites: host.docker.internal:8080 -> 200, 127.0.0.1:8080 -> fetch failed.
FLEET_URL = "http://host.docker.internal:8080/webhook-log"


LOG_JSON_BODY = (
    "={{ (() => {"
    " const src = (() => { try { return $('Tentukan Otonomi').first().json; } catch (e) { return $json; } })();"
    " const sev = String(src.severity || 'INFO').toUpperCase();"
    " const tier = String(src.policy_tier || '');"
    " const dec = String(src.decision || '');"
    " let verdict = 'BENIGN';"
    " if (src.is_system_file || dec === 'unverified' || src.vt_unverified) { verdict = 'NEEDS_REVIEW'; }"
    " else if (tier === 'hitl-chain' || tier === 'hitl-chain-critical' || tier === 'hitl-review' || sev === 'MEDIUM') { verdict = 'SUSPICIOUS'; }"
    " else if (sev === 'CRITICAL' || sev === 'HIGH') { verdict = 'MALICIOUS'; }"
    " let aiText = '';"
    " try { aiText = String($('AI Generate').first().json.ai_response || '').trim(); } catch (e) {}"
    " if (!aiText) { aiText = String(src.policy_reason || '').trim(); }"
    " let ruleDesc = String(src.rule_description || '').trim();"
    " if (!ruleDesc) { try { ruleDesc = String($('Build Payload').first().json.alert_title || '').trim(); } catch (e) {} }"
    " let status = 'detected';"
    " try {"
    "   const fq = $('Fleet Quarantine').first().json;"
    "   if (fq && (fq.status === 'isolated' || (fq.fleet_quarantine && fq.fleet_quarantine.result === 'queued'))) {"
    "     status = 'quarantined';"
    "   }"
    " } catch (e) {}"
    " return JSON.stringify({"
    "agent: src.agent_name,"
    "agent_id: src.agent_id,"
    "path: src.filepath,"
    "hash: src.hash || '',"
    "severity: src.severity,"
    "status: status,"
    "verdict: verdict,"
    "ai: aiText,"
    "rule_id: src.rule_id || '',"
    "rule_level: src.rule_level ?? null,"
    "rule_desc: ruleDesc"
    "});"
    "})() }}"
)


def build_node() -> dict:
    return {
        "parameters": {
            "method": "POST",
            "url": FLEET_URL,
            "sendBody": True,
            "specifyBody": "json",
            "jsonBody": LOG_JSON_BODY,
            "options": {
                "timeout": 5000,
            },
            "sendHeaders": True,
            "headerParameters": {
                "parameters": [
                    {
                        "name": "Authorization",
                        "value": "=Bearer {{ $env.FLEET_COMMAND_TOKEN }}",
                    }
                ]
            },
        },
        "id": NODE_ID,
        "name": NODE_NAME,
        "type": "n8n-nodes-base.httpRequest",
        "typeVersion": 4.4,
        "position": [3328, 280],
        # Jangan biarkan dashboard mati mematikan pipeline deteksi.
        "onError": "continueRegularOutput",
        "notes": "Kirim verdict ke fleet-monitor /webhook-log (Threat Events dashboard)",
    }


def patch(workflow: dict) -> dict:
    nodes = workflow["nodes"]
    conns = workflow.setdefault("connections", {})

    node = build_node()
    existing = next((n for n in nodes if n.get("name") == NODE_NAME), None)
    if existing:
        nodes[nodes.index(existing)] = node
        print(f"[=] node '{NODE_NAME}' sudah ada, parameter diselaraskan")
    else:
        nodes.append(node)
        print(f"[+] node '{NODE_NAME}' ditambahkan")

    if "AI Generate" in conns and "Tentukan Otonomi" in conns:
        # Lepas dari Tentukan Otonomi agar Log ke Fleet berjalan SETELAH AI Generate
        # dan Fleet Quarantine selesai (mengisi kolom ai + status karantina).
        to_main = conns["Tentukan Otonomi"].setdefault("main", [[]])
        before_len = len(to_main[0])
        to_main[0] = [t for t in to_main[0] if t.get("node") != NODE_NAME]
        if len(to_main[0]) != before_len:
            print(f"[-] lepas edge Tentukan Otonomi -> {NODE_NAME}")

        ai_main = conns["AI Generate"].setdefault("main", [[]])
        if not any(t.get("node") == NODE_NAME for t in ai_main[0]):
            ai_main[0].append({"node": NODE_NAME, "type": "main", "index": 0})
            print(f"[+] edge AI Generate -> {NODE_NAME} (paralel dengan Telegram)")
        else:
            print(f"[=] edge AI Generate -> {NODE_NAME} sudah ada")

        if "Perlu Notifikasi?" in conns:
            pn_main = conns["Perlu Notifikasi?"].setdefault("main", [[], []])
            while len(pn_main) < 2:
                pn_main.append([])
            if not any(t.get("node") == NODE_NAME for t in pn_main[1]):
                pn_main[1].append({"node": NODE_NAME, "type": "main", "index": 0})
                print(f"[+] edge Perlu Notifikasi? (false) -> {NODE_NAME}")
            else:
                print(f"[=] edge Perlu Notifikasi? (false) -> {NODE_NAME} sudah ada")
    else:
        if SOURCE_NODE not in conns:
            sys.exit(f"ERROR: node sumber '{SOURCE_NODE}' tidak ditemukan di connections")

        main = conns[SOURCE_NODE].setdefault("main", [[]])
        targets = main[0]
        if not any(t.get("node") == NODE_NAME for t in targets):
            idx = next(
                (i for i, t in enumerate(targets) if t.get("node") == TARGET_NODE),
                len(targets) - 1,
            )
            targets.insert(idx + 1, {"node": NODE_NAME, "type": "main", "index": 0})
            print(f"[+] edge {SOURCE_NODE} -> {NODE_NAME} (cabang paralel)")
        else:
            print(f"[=] edge {SOURCE_NODE} -> {NODE_NAME} sudah ada")

    return workflow


def put_workflow(base_url: str, api_key: str, workflow_id: str, wf: dict) -> dict:
    payload = {
        "name": wf["name"],
        "nodes": wf["nodes"],
        "connections": wf["connections"],
        "settings": wf.get("settings", {"executionOrder": "v1"}),
    }
    req = urllib.request.Request(
        f"{base_url}/api/v1/workflows/{workflow_id}",
        data=json.dumps(payload).encode(),
        headers={"X-N8N-API-KEY": api_key, "Content-Type": "application/json"},
        method="PUT",
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="infile", required=True)
    ap.add_argument("--out", dest="outfile")
    ap.add_argument("--n8n-url", default="")
    ap.add_argument("--api-key-file", default="")
    ap.add_argument("--apply", action="store_true")
    a = ap.parse_args()

    wf = json.load(open(a.infile))
    wf = patch(wf)

    if a.outfile:
        with open(a.outfile, "w", encoding="utf-8") as f:
            json.dump(wf, f, indent=2, ensure_ascii=False)
            f.write("\n")
        print(f"[i] hasil ditulis ke {a.outfile}")

    if a.apply:
        if not (a.n8n_url and a.api_key_file):
            sys.exit("ERROR: --apply butuh --n8n-url dan --api-key-file")
        key = open(a.api_key_file).read().strip()
        res = put_workflow(a.n8n_url, key, wf["id"], wf)
        print(f"[i] PUT ok: id={res.get('id')} nodes={len(res.get('nodes', []))}")


if __name__ == "__main__":
    main()
