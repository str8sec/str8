#!/usr/bin/env python3
"""Benchmark & load-test untuk Sistem SOAR (Wazuh + n8n).

Ukur MTTR (Mean Time To Respond) untuk:
  1. Malware auto-isolate  (VT cache hangat vs dingin)
  2. Phishing auto-block   (GSB cepat vs URLScan)
  3. Load test             (N alert serentak → throughput, antrean, latensi)
  4. False-negative rate   (zero-day / file tak-dikenal)

Metodologi selaras dengan docs/evaluasi/EVALUASI-METRIK.md.

Usage:
    python3 benchmark-soar.py --mode mttr-malware  --n 30 --delay 2
    python3 benchmark-soar.py --mode mttr-fleet    --n 30 --delay 16
    (mttr-fleet: ukur injeksi -> event fleet-log; jujur untuk webhook onReceived)
    python3 benchmark-soar.py --mode mttr-phishing --n 10 --delay 5
    python3 benchmark-soar.py --mode mttr-hitl     --n 10 --delay 3
    python3 benchmark-soar.py --mode load          --n 20 --concurrency 5
    python3 benchmark-soar.py --mode vt-cold       --n 6 --delay 16
    python3 benchmark-soar.py --mode fn-rate       --n 30 --samples hash-malware.csv
    python3 benchmark-soar.py --mode mttr-drop     --n 30 --delay 5   (di mesin agent)
    python3 benchmark-soar.py --mode all           --n 30

mttr-malware, mttr-phishing, dan load hanya mengukur ACK webhook (onReceived),
BUKAN MTTR. Untuk MTTR containment pakai mttr-drop.

Mode baru:
    mttr-drop : jatuhkan file EICAR di folder yang dipantau agent, ukur sampai
                file itu hilang dari folder (terkarantina). Tanpa token.
    mttr-hitl : latensi notifikasi HITL + latensi dispatch Active Response
                (komponen otomatis; waktu berpikir analis di luar otomasi).
    vt-cold   : cold vs cache END-TO-END (injeksi -> fleet-log), hash sama /
                path beda agar cache-hit jujur. Butuh N8N_API_KEY_FILE
                (/tmp/n8n_api_key.txt) + fleet :8080 + Wazuh API :55000.

Output: JSON ke stdout + ringkasan tabel ke stderr.
"""

import argparse
import base64
import hashlib
import json
import math
import os
import random
import ssl
import statistics
import string
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

# ─── Konfigurasi ────────────────────────────────────────────────────────
N8N_WEBHOOK_MALWARE = os.getenv(
    "N8N_WEBHOOK_MALWARE", "http://localhost:5678/webhook/wazuh-alert"
)
N8N_WEBHOOK_PHISHING = os.getenv(
    "N8N_WEBHOOK_PHISHING", "http://localhost:5678/webhook/wazuh-phishing"
)
FLEET_EVENTS_URL = os.getenv("FLEET_EVENTS_URL", "http://localhost:8080/api/events")
FLEET_BASE_URL = os.getenv(
    "FLEET_BASE_URL",
    FLEET_EVENTS_URL.rsplit("/api/events", 1)[0] if "/api/events" in FLEET_EVENTS_URL else "http://localhost:8080",
)
SOAR_INDEXER_URL = os.getenv("SOAR_INDEXER_URL", "http://127.0.0.1:9200").rstrip("/")
SOAR_INDEXER_USER = os.getenv("SOAR_INDEXER_USER", "")
SOAR_INDEXER_PASS = os.getenv("SOAR_INDEXER_PASS", "")
FLEET_COMMAND_TOKEN = os.getenv("FLEET_COMMAND_TOKEN", "")
N8N_WEBHOOK_SECRET = os.getenv("N8N_WEBHOOK_SECRET", "")
N8N_WEBHOOK_CALLBACK = os.getenv("N8N_WEBHOOK_CALLBACK", "")
WAZUH_API = os.getenv("WAZUH_API", "https://127.0.0.1:55000")
AGENT_ID = os.getenv("AGENT_ID", "001")
AGENT_NAME = os.getenv("AGENT_NAME", "bench-workstation")
TIMEOUT = int(os.getenv("BENCH_TIMEOUT", "120"))  # detik per alert

# Endpoint tambahan untuk mode HITL & VT cold-vs-cache (end-to-end)
N8N_API = os.getenv("N8N_API", "http://localhost:5678")
N8N_API_KEY_FILE = os.getenv("N8N_API_KEY_FILE", "/tmp/n8n_api_key.txt")
MALWARE_WORKFLOW_ID = os.getenv("MALWARE_WORKFLOW_ID", "")
VT_CACHE_URL = os.getenv("VT_CACHE_URL", "http://localhost:8080/api/vt-cache")
WAZUH_API_BASE = os.getenv("WAZUH_API_BASE", "https://127.0.0.1:55000")
WAZUH_API_USER = os.getenv("WAZUH_API_USER", "wazuh-wui")
WAZUH_API_PASS = os.getenv("WAZUH_API_PASS", "")
HITL_AGENT_ID = os.getenv("HITL_AGENT_ID", "001")  # agent Wazuh untuk uji AR aman

# EICAR test file (dikenal VT → isolasi otomatis)
EICAR_HASH = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

# Dirangkai saat jalan supaya file skrip ini sendiri tidak ditandai antivirus.
EICAR_CONTENT = (
    rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

VT_FREE_INTERVAL_SECS = 16  # kuota VirusTotal gratis: 4 lookup/menit
EVENT_POLL_SECS = 1.0
DROP_POLL_SECS = 0.05
AGENT_COMMAND_POLL_SECS = 5  # default --command-poll-secs di soar-agent

# Agent fiktif untuk fn-rate: fleet menolak perintah untuk agent tak terdaftar
# (404), jadi verdict CRITICAL tidak memicu karantina di perangkat sungguhan.
UNREGISTERED_AGENT_ID = "bench"

# Phishing test URLs (AMTSO + beberapa known-phishing untuk GSB)
PHISHING_URLS_SAFE = [
    "https://www.amtso.org/check-desktop-phishing-page/",
    "https://www.amtso.org/check-desktop-phishing-sample/",
]
PHISHING_URLS_MALICIOUS = [
    # Contoh URL yang terdaftar di GSB (update sesuai kebutuhan)
    "http://malware.testcategory.com/",
]

# ─── Helpers ────────────────────────────────────────────────────────────


def ts_now():
    return datetime.now(timezone.utc).isoformat()


def http_post(url, payload, timeout=TIMEOUT):
    """POST JSON, return (response_json, elapsed_ms)."""
    data = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if N8N_WEBHOOK_SECRET:
        headers["X-SOAR-Webhook-Secret"] = N8N_WEBHOOK_SECRET
    req = Request(url, data=data, headers=headers, method="POST")
    t0 = time.monotonic()
    try:
        with urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode()
            elapsed = (time.monotonic() - t0) * 1000
            return json.loads(body) if body else {}, elapsed
    except HTTPError as e:
        elapsed = (time.monotonic() - t0) * 1000
        return {"error": str(e), "code": e.code}, elapsed
    except (URLError, OSError) as e:
        elapsed = (time.monotonic() - t0) * 1000
        return {"error": str(e)}, elapsed


def http_get(url, timeout=10):
    """GET JSON, return dict ({} jika gagal)."""
    headers = {}
    if FLEET_COMMAND_TOKEN:
        headers["Authorization"] = f"Bearer {FLEET_COMMAND_TOKEN}"
    try:
        req = Request(url, headers=headers)
        with urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except (URLError, OSError, ValueError):
        return {}


_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE


def http_json(url, method="GET", payload=None, headers=None, timeout=30, insecure=False):
    """Request JSON generik, return (dict, elapsed_ms). Tak melempar (error → {})."""
    data = json.dumps(payload).encode() if payload is not None else None
    req = Request(url, data=data, method=method, headers=headers or {})
    t0 = time.monotonic()
    try:
        with urlopen(req, timeout=timeout, context=_SSL_CTX if insecure else None) as r:
            body = r.read().decode()
        return (json.loads(body) if body else {}), (time.monotonic() - t0) * 1000
    except (HTTPError, URLError, OSError, ValueError) as e:
        return {"error": str(e)}, (time.monotonic() - t0) * 1000


def n8n_api_key():
    key = os.getenv("N8N_API_KEY")
    if key:
        return key.strip()
    try:
        return open(N8N_API_KEY_FILE).read().strip()
    except OSError:
        return ""


def n8n_exec_duration(workflow_id, since_dt, key, timeout=120, poll=2):
    """Durasi (detik) eksekusi n8n pertama (mulai >= since_dt) untuk workflow_id.

    Dipakai sebagai latensi pipeline end-to-end (injeksi -> selesai, termasuk
    node Telegram/Send Alert). Return (durasi_detik, exec_id) atau (None, None).
    """
    deadline = time.monotonic() + timeout
    hdr = {"X-N8N-API-KEY": key}
    while time.monotonic() < deadline:
        try:
            with urlopen(
                Request(
                    f"{N8N_API}/api/v1/executions?workflowId={workflow_id}&limit=20",
                    headers=hdr,
                ),
                timeout=15,
            ) as r:
                data = json.loads(r.read().decode())
        except (HTTPError, URLError, OSError, ValueError):
            data = {}
        cands = []
        for e in data.get("data", []):
            sa, st = e.get("startedAt"), e.get("stoppedAt")
            if not sa or not st:
                continue
            try:
                sad = datetime.fromisoformat(sa.replace("Z", "+00:00"))
                std = datetime.fromisoformat(st.replace("Z", "+00:00"))
            except ValueError:
                continue
            if sad >= since_dt:
                cands.append((sad, (std - sad).total_seconds(), e.get("id")))
        if cands:
            cands.sort(key=lambda x: x[0])
            return round(cands[0][1], 2), cands[0][2]
        time.sleep(poll)
    return None, None


def wazuh_token(timeout=15):
    auth = "Basic " + base64.b64encode(
        f"{WAZUH_API_USER}:{WAZUH_API_PASS}".encode()
    ).decode()
    d, _ = http_json(
        f"{WAZUH_API_BASE}/security/user/authenticate",
        method="POST",
        headers={"Authorization": auth},
        timeout=timeout,
        insecure=True,
    )
    return (d.get("data") or {}).get("token") if isinstance(d, dict) else None


def sha256_hex(content):
    return hashlib.sha256(content).hexdigest()


def require_events_api():
    """Berhenti sebelum injeksi kalau /api/events tak terbaca.

    http_get() menelan error, jadi token salah akan tampak seperti "semua alert
    timeout" atau "semua malware lolos".
    """
    headers = {}
    if FLEET_COMMAND_TOKEN:
        headers["Authorization"] = f"Bearer {FLEET_COMMAND_TOKEN}"
    data, _ = http_json(FLEET_EVENTS_URL, headers=headers, timeout=10)
    if not isinstance(data, dict) or not isinstance(data.get("events"), list):
        reason = data.get("error") if isinstance(data, dict) else "format tak dikenal"
        raise SystemExit(
            f"Tidak bisa membaca {FLEET_EVENTS_URL}: {reason}. "
            "Periksa FLEET_COMMAND_TOKEN dan FLEET_EVENTS_URL."
        )


def binomial_ci_pct(successes, total):
    """CI 95% Clopper-Pearson dalam persen (stdlib, tanpa scipy)."""
    if total == 0:
        return None

    def at_most(k, p):
        return sum(math.comb(total, i) * p**i * (1 - p) ** (total - i) for i in range(k + 1))

    def solve(k):
        # at_most(k, p) turun monoton terhadap p; cari p dengan peluang ekor pas.
        tail = 0.975 if k == successes - 1 else 0.025
        low, high = 0.0, 1.0
        for _ in range(60):
            mid = (low + high) / 2
            low, high = (mid, high) if at_most(k, mid) > tail else (low, mid)
        return round(low * 100, 2)

    lower = 0.0 if successes == 0 else solve(successes - 1)
    upper = 100.0 if successes == total else solve(successes)
    return [lower, upper]


def random_hash():
    """Generate random SHA256 (tidak dikenal VT → zero-day path)."""
    return hashlib.sha256(os.urandom(32)).hexdigest()


def fake_fim_alert(filename, filepath, sha256, rule_level=10, agent_id=AGENT_ID):
    """Bangun payload FIM alert yang meniru Wazuh."""
    return {
        "rule": {
            "id": "554",
            "level": rule_level,
            "description": "File added to the system.",
        },
        "syscheck": {
            "path": filepath,
            "sha256_after": sha256,
            "event": "added",
            "perm_after": "rw-r--r--",
        },
        "agent": {"id": agent_id, "name": AGENT_NAME, "ip": "192.168.1.10"},
        "timestamp": ts_now(),
    }


def fake_phishing_alert(url, srcip="192.168.1.50", agent_id=AGENT_ID):
    """Bangun payload phishing alert yang meniru Wazuh."""
    return {
        "rule": {"id": "100002", "level": 10, "description": "Phishing URL detected."},
        "data": {"url": url, "srcip": srcip, "event_type": "phishing_url"},
        "agent": {"id": agent_id, "name": AGENT_NAME},
        "timestamp": ts_now(),
    }


def stats_summary(samples, label=""):
    """Hitung statistik dari list float (ms atau detik)."""
    if not samples:
        return {}
    s = sorted(samples)
    n = len(s)
    return {
        "label": label,
        "n": n,
        "mean": round(statistics.mean(s), 2),
        "median": round(statistics.median(s), 2),
        "min": round(min(s), 2),
        "max": round(max(s), 2),
        "stdev": round(statistics.stdev(s), 2) if n > 1 else 0,
        "p95": round(s[int(n * 0.95)] if n > 1 else s[0], 2),
        "p99": round(s[int(n * 0.99)] if n > 1 else s[0], 2),
        "samples": s,
    }


def print_table(stats, unit="ms"):
    """Cetak tabel ringkasan ke stderr."""
    if not stats.get("n"):
        print("\n  Tidak ada sampel yang berhasil.\n", file=sys.stderr)
        return
    print(f"\n{'=' * 60}", file=sys.stderr)
    print(f"  {stats.get('label', 'Results')}  (N={stats['n']})", file=sys.stderr)
    print(f"{'=' * 60}", file=sys.stderr)
    print(f"  Rata-rata : {stats['mean']:.2f} {unit}", file=sys.stderr)
    print(f"  Median    : {stats['median']:.2f} {unit}", file=sys.stderr)
    print(
        f"  Min – Max : {stats['min']:.2f} – {stats['max']:.2f} {unit}", file=sys.stderr
    )
    print(f"  Std dev   : ±{stats['stdev']:.2f} {unit}", file=sys.stderr)
    print(f"  P95       : {stats['p95']:.2f} {unit}", file=sys.stderr)
    print(f"  P99       : {stats['p99']:.2f} {unit}", file=sys.stderr)
    print(f"{'=' * 60}\n", file=sys.stderr)


# ─── Mode: MTTR Malware ────────────────────────────────────────────────


def bench_mttr_malware(n, delay):
    """Ukur latensi ACK webhook malware. BUKAN MTTR: webhook menjawab sebelum
    pipeline selesai. Untuk containment pakai bench_mttr_drop.
    """
    print(f"[mttr-malware] N={n}, delay={delay}s antar-run", file=sys.stderr)
    samples_sec = []
    results = []

    for i in range(n):
        h = EICAR_HASH  # hangat: VT sudah punya verdict
        fname = f"bench-malware-{i:03d}.com"
        fpath = f"/home/{AGENT_NAME}/Downloads/{fname}"
        payload = fake_fim_alert(fname, fpath, h, rule_level=12)

        t0 = time.monotonic()
        resp, elapsed_ms = http_post(N8N_WEBHOOK_MALWARE, payload)
        elapsed_sec = elapsed_ms / 1000
        samples_sec.append(elapsed_sec)

        results.append(
            {
                "run": i + 1,
                "hash": h,
                "filename": fname,
                "elapsed_ms": round(elapsed_ms, 2),
                "elapsed_sec": round(elapsed_sec, 4),
                "response": resp,
                "timestamp": ts_now(),
            }
        )
        print(f"  [{i + 1:3d}/{n}] {elapsed_sec:.2f}s  hash={h[:12]}…", file=sys.stderr)

        if i < n - 1:
            time.sleep(delay)

    st = stats_summary(samples_sec, "ACK webhook malware (bukan MTTR)")
    st["unit"] = "detik"
    print_table(st, "detik")
    return {"mode": "mttr_malware", "stats": st, "runs": results}


# ─── Mode: MTTR Malware via Fleet Log ────────────────────────────────


def bench_mttr_fleet(n, delay, timeout=120):
    """Ukur MTTR end-to-end yang jujur: injeksi alert -> event verdict muncul
    di fleet-monitor /api/events (node Log ke Fleet, tepat setelah Rangkum
    Hasil). Dipakai karena webhook live ber-responseMode onReceived sehingga
    waktu HTTP response BUKAN waktu pipeline.
    """
    print(f"[mttr-fleet] N={n}, delay={delay}s antar-run", file=sys.stderr)
    samples_sec = []
    results = []
    tag = "mf" + "".join(random.choices(string.ascii_lowercase + string.digits, k=4))

    for i in range(n):
        fname = f"bench-{tag}-{i:03d}.com"
        fpath = f"/home/{AGENT_NAME}/Downloads/{fname}"
        payload = fake_fim_alert(fname, fpath, EICAR_HASH, rule_level=12)

        t0 = time.monotonic()
        http_post(N8N_WEBHOOK_MALWARE, payload)
        elapsed = None
        deadline = t0 + timeout
        while time.monotonic() < deadline:
            time.sleep(1)
            data = http_get(FLEET_EVENTS_URL)
            evs = data.get("events", data) if isinstance(data, dict) else data
            if isinstance(evs, list) and any(
                isinstance(e, dict) and e.get("path") == fpath for e in evs
            ):
                elapsed = time.monotonic() - t0
                break
        if elapsed is None:
            elapsed = timeout
            status = "timeout"
        else:
            status = "logged"
            samples_sec.append(elapsed)

        results.append(
            {
                "run": i + 1,
                "filename": fname,
                "path": fpath,
                "elapsed_sec": round(elapsed, 2),
                "status": status,
                "timestamp": ts_now(),
            }
        )
        print(f"  [{i + 1:3d}/{n}] {elapsed:.2f}s  {status}  {fname}", file=sys.stderr)

        if i < n - 1:
            time.sleep(delay)

    st = stats_summary(samples_sec, "MTTR Malware (injeksi -> fleet-log)")
    st["unit"] = "detik"
    st["timeouts"] = n - len(samples_sec)
    print_table(st, "detik")
    return {"mode": "mttr_fleet", "stats": st, "runs": results}


# ─── Mode: MTTR Phishing ───────────────────────────────────────────────


def bench_mttr_phishing(n, delay):
    """Ukur latensi ACK webhook phishing. BUKAN MTTR; pakai mttr-phishing-e2e."""
    print(f"[mttr-phishing] N={n}, delay={delay}s antar-run", file=sys.stderr)
    samples_sec = []
    results = []

    for i in range(n):
        url = PHISHING_URLS_SAFE[i % len(PHISHING_URLS_SAFE)]
        payload = fake_phishing_alert(url, srcip=f"10.0.{i // 256}.{i % 256}")

        t0 = time.monotonic()
        resp, elapsed_ms = http_post(N8N_WEBHOOK_PHISHING, payload)
        elapsed_sec = elapsed_ms / 1000
        samples_sec.append(elapsed_sec)

        results.append(
            {
                "run": i + 1,
                "url": url,
                "elapsed_ms": round(elapsed_ms, 2),
                "elapsed_sec": round(elapsed_sec, 4),
                "response": resp,
                "timestamp": ts_now(),
            }
        )
        print(f"  [{i + 1:3d}/{n}] {elapsed_sec:.2f}s  url={url[:50]}", file=sys.stderr)

        if i < n - 1:
            time.sleep(delay)

    st = stats_summary(samples_sec, "ACK webhook phishing (bukan MTTR)")
    st["unit"] = "detik"
    print_table(st, "detik")
    return {"mode": "mttr_phishing", "stats": st, "runs": results}


def bench_mttr_phishing_e2e(n, delay, timeout=120):
    """Ukur MTTR phishing end-to-end: injeksi URL -> GSB/URLScan -> verdict
    tercatat di fleet-monitor /api/events (node Log ke Fleet).
    """
    print(f"[mttr-phishing-e2e] N={n}, delay={delay}s antar-run", file=sys.stderr)
    url = os.getenv(
        "BENCH_PHISH_URL", "https://testsafebrowsing.appspot.com/s/phishing.html"
    )
    samples_sec = []
    results = []
    tag = "".join(random.choices(string.ascii_lowercase + string.digits, k=4))

    for i in range(n):
        run_aid = f"b{tag}{i:02d}"
        payload = fake_phishing_alert(url, srcip=f"10.0.{i // 256}.{i % 256}", agent_id=run_aid)

        t0 = time.monotonic()
        http_post(N8N_WEBHOOK_PHISHING, payload)
        elapsed = None
        matched_ev = None
        deadline = t0 + timeout
        while time.monotonic() < deadline:
            time.sleep(0.5)
            data = http_get(FLEET_EVENTS_URL)
            evs = data.get("events", data) if isinstance(data, dict) else data
            if isinstance(evs, list):
                matched_ev = next(
                    (
                        e
                        for e in evs
                        if isinstance(e, dict)
                        and e.get("agent_id") == run_aid
                        and e.get("url") == url
                    ),
                    None,
                )
                if matched_ev is not None:
                    elapsed = time.monotonic() - t0
                    break
        if elapsed is None:
            elapsed = timeout
            status = "timeout"
        else:
            status = str(matched_ev.get("status") or "logged")
            samples_sec.append(elapsed)

        results.append(
            {
                "run": i + 1,
                "url": url,
                "elapsed_sec": round(elapsed, 3),
                "status": status,
                "verdict": (matched_ev or {}).get("verdict"),
                "severity": (matched_ev or {}).get("severity"),
                "timestamp": ts_now(),
            }
        )
        print(
            f"  [{i + 1:3d}/{n}] {elapsed:.2f}s  {status}  verdict={(matched_ev or {}).get('verdict')}  {url[:55]}",
            file=sys.stderr,
        )

        if i < n - 1:
            time.sleep(delay)

    st = stats_summary(samples_sec, "MTTR Phishing E2E (injeksi -> fleet-log)")
    st["unit"] = "detik"
    st["timeouts"] = n - len(samples_sec)
    print_table(st, "detik")
    return {"mode": "mttr_phishing_e2e", "stats": st, "runs": results}


# ─── Mode: Load Test ───────────────────────────────────────────────────


def bench_load(n, concurrency):
    """Kirim N alert secara bersamaan (concurrency threads).
    Ukur throughput total dan latensi per alert.
    """
    print(f"[load] N={n}, concurrency={concurrency}", file=sys.stderr)

    def send_one(i):
        h = random_hash()  # semua unik → VT cold
        fname = f"bench-load-{i:03d}.bin"
        fpath = f"/home/{AGENT_NAME}/Downloads/{fname}"
        payload = fake_fim_alert(fname, fpath, h, rule_level=10)
        t0 = time.monotonic()
        resp, elapsed_ms = http_post(N8N_WEBHOOK_MALWARE, payload)
        return {
            "run": i + 1,
            "hash": h,
            "elapsed_ms": round(elapsed_ms, 2),
            "response": resp,
        }

    wall_start = time.monotonic()
    results = []
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = {pool.submit(send_one, i): i for i in range(n)}
        for fut in as_completed(futures):
            r = fut.result()
            results.append(r)
            print(
                f"  [{r['run']:3d}/{n}] {r['elapsed_ms']:.0f}ms  hash={r['hash'][:12]}…",
                file=sys.stderr,
            )

    wall_total = (time.monotonic() - wall_start) * 1000
    latencies = [r["elapsed_ms"] for r in results]
    st = stats_summary(latencies, f"Load Test (concurrency={concurrency})")
    st["unit"] = "ms"
    st["wall_total_ms"] = round(wall_total, 2)
    st["throughput_per_sec"] = (
        round(n / (wall_total / 1000), 2) if wall_total > 0 else 0
    )
    print_table(st, "ms")
    print(f"  Wall time total: {wall_total / 1000:.1f}s", file=sys.stderr)
    print(
        f"  Throughput: {st['throughput_per_sec']:.2f} alert/detik\n", file=sys.stderr
    )
    return {"mode": "load", "stats": st, "runs": results}


# ─── Mode: VT Cold vs Cache ───────────────────────────────────────────


def _inject_and_wait(pairs, delay, phase):
    """Injeksi tiap (filename, hash) lalu tunggu path-nya muncul di fleet-log.

    Return (samples_detik_hanya_sukses, runs). Timeout tidak dihitung di sampel.
    """
    samples, runs = [], []
    n = len(pairs)
    for i, (fname, h) in enumerate(pairs):
        fpath = f"/home/{AGENT_NAME}/Downloads/{fname}"
        payload = fake_fim_alert(fname, fpath, h, rule_level=10)
        t0 = time.monotonic()
        http_post(N8N_WEBHOOK_MALWARE, payload)
        elapsed, status = None, "timeout"
        deadline = t0 + TIMEOUT
        while time.monotonic() < deadline:
            time.sleep(1)
            data = http_get(FLEET_EVENTS_URL)
            evs = data.get("events", data) if isinstance(data, dict) else data
            if isinstance(evs, list) and any(
                isinstance(e, dict) and e.get("path") == fpath for e in evs
            ):
                elapsed = time.monotonic() - t0
                status = "logged"
                break
        if elapsed is not None:
            samples.append(elapsed)
        val = elapsed if elapsed is not None else TIMEOUT
        runs.append(
            {
                "run": i + 1,
                "phase": phase,
                "hash": h,
                "path": fpath,
                "elapsed_sec": round(val, 2),
                "status": status,
            }
        )
        print(
            f"  {phase:4s} [{i + 1:3d}/{n}] {val:5.2f}s  {status}  {h[:12]}…",
            file=sys.stderr,
        )
        if i < n - 1:
            time.sleep(delay)
    return samples, runs


def bench_vt_cold(n, delay=16):
    """VT cold vs cache — END-TO-END (injeksi alert → event di fleet-log).

    - cold: N hash acak (belum dikenal) → n8n memanggil VirusTotal (+MB).
    - hot : hash SAMA diinjeksi ulang dengan **path BARU**. Dedup claim-check
      ber-key `agent|rule|hash|path`, jadi path baru LOLOS dedup sementara
      hash sama tetap kena **cache verdict** (TTL) → VT dilewati. Ini cache-hit
      yang jujur (versi lama salah: hash hot di-generate baru = selalu cold).
    """
    print(f"[vt-cold] N={n} cold + N={n} cache-hit (end-to-end)", file=sys.stderr)
    tag = "vc" + "".join(random.choices(string.ascii_lowercase + string.digits, k=4))
    cold_pairs = [(f"bench-{tag}-{i:03d}.bin", random_hash()) for i in range(n)]
    print(f"\n[vt-cold] fase COLD (hash baru → panggil VT)", file=sys.stderr)
    cold_samples, cold_runs = _inject_and_wait(cold_pairs, delay, "cold")

    hot_pairs = [
        (f"bench-{tag}-hot-{i:03d}.bin", h) for i, (_, h) in enumerate(cold_pairs)
    ]
    print(f"\n[vt-cold] fase HOT (hash sama, path beda → cache hit)", file=sys.stderr)
    hot_samples, hot_runs = _inject_and_wait(hot_pairs, 2, "hot")

    cold_st = stats_summary(cold_samples, "VT Cold (hash baru, panggil VT)")
    cold_st["unit"] = "detik"
    cold_st["timeouts"] = len(cold_runs) - len(cold_samples)
    hot_st = stats_summary(hot_samples, "VT Cache Hit (hash sama, path beda)")
    hot_st["unit"] = "detik"
    hot_st["timeouts"] = len(hot_runs) - len(hot_samples)

    for st in (cold_st, hot_st):
        if st:
            print_table(st, "detik")

    speedup = 0
    if cold_st and hot_st and cold_st.get("mean") and hot_st.get("mean"):
        speedup = cold_st["mean"] / hot_st["mean"]
        print(f"  Cache speedup: {speedup:.1f}x lebih cepat\n", file=sys.stderr)

    cache_stats = http_get(VT_CACHE_URL)
    return {
        "mode": "vt_cold_vs_cache",
        "cold": cold_st,
        "hot": hot_st,
        "speedup": round(speedup, 2),
        "vt_cache": cache_stats,
        "runs": {"cold": cold_runs, "hot": hot_runs},
    }


# ─── Mode: MTTR Human-in-the-Loop ──────────────────────────────────────


def bench_mttr_hitl(n, delay=3):
    """MTTR jalur human-in-the-loop — komponen OTOMATIS (tanpa waktu berpikir analis).

    Yang bisa diotomasi & aman:
      1) notif_latency : injeksi alert CRITICAL → eksekusi n8n selesai
         (termasuk pengiriman pesan Telegram bertombol = serah-terima ke analis).
      2) ar_latency    : "setelah klik" → Active Response ter-*dispatch* ke agent
         (PUT /active-response?wait_for_complete=true). AR **no-op & aman**:
         path sengaja tidak ada, jadi tidak ada berkas nyata yang dikarantina.

    Waktu berpikir analis TIDAK termasuk — itu manual / di luar otomasi.
    """
    print(f"[mttr-hitl] N={n} notif + N={n} AR-dispatch", file=sys.stderr)
    key = n8n_api_key()
    tag = "hitl" + "".join(random.choices(string.ascii_lowercase + string.digits, k=4))
    notif_samples, notif_runs = [], []
    for i in range(n):
        fname = f"bench-{tag}-{i:03d}.bin"
        fpath = f"/home/{AGENT_NAME}/Downloads/{fname}"
        payload = fake_fim_alert(fname, fpath, EICAR_HASH, rule_level=12)
        since = datetime.now(timezone.utc)
        http_post(N8N_WEBHOOK_MALWARE, payload)
        dur, eid = n8n_exec_duration(MALWARE_WORKFLOW_ID, since, key, timeout=TIMEOUT)
        if dur is not None:
            notif_samples.append(dur)
            notif_runs.append({"run": i + 1, "latency_sec": dur, "exec_id": eid, "path": fpath})
            print(f"  notif [{i + 1:3d}/{n}] {dur:5.2f}s  exec={eid}", file=sys.stderr)
        else:
            notif_runs.append({"run": i + 1, "latency_sec": None, "exec_id": None,
                               "path": fpath, "status": "timeout"})
            print(f"  notif [{i + 1:3d}/{n}] TIMEOUT", file=sys.stderr)
        if i < n - 1:
            time.sleep(delay)

    ar_samples, ar_runs = [], []
    tok = wazuh_token()
    if not tok:
        print("  (AR dilewati: token Wazuh gagal diperoleh)", file=sys.stderr)
    else:
        for i in range(n):
            body = {
                "command": "!quarantine-file",
                "arguments": [f"/tmp/bench-hitl-nonexistent-{tag}-{i:03d}.bin"],
            }
            d, ms = http_json(
                f"{WAZUH_API_BASE}/active-response?agents_list={HITL_AGENT_ID}"
                "&wait_for_complete=true",
                method="PUT",
                payload=body,
                headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"},
                timeout=30,
                insecure=True,
            )
            ok = isinstance(d, dict) and d.get("error") == 0
            ar_samples.append(ms / 1000)
            ar_runs.append({"run": i + 1, "elapsed_sec": round(ms / 1000, 4), "ok": ok})
            print(f"  ar    [{i + 1:3d}/{n}] {ms:6.1f}ms  ok={ok}", file=sys.stderr)

    notif_st = stats_summary(notif_samples, "MTTR HITL — notifikasi (injeksi→Telegram)")
    if notif_st:
        notif_st["unit"] = "detik"
        notif_st["timeouts"] = len(notif_runs) - len(notif_samples)
        print_table(notif_st, "detik")
    ar_st = stats_summary(ar_samples, "MTTR HITL — AR dispatch (keputusan→perintah)")
    if ar_st:
        ar_st["unit"] = "detik"
        print_table(ar_st, "detik")

    return {
        "mode": "mttr_hitl",
        "notif": notif_st,
        "ar_dispatch": ar_st,
        "note": "Komponen otomatis saja. Waktu berpikir analis TIDAK termasuk (manual).",
        "runs": {"notif": notif_runs, "ar": ar_runs},
    }


# ─── Mode: MTTR Containment (file nyata di mesin agent) ────────────────


def bench_mttr_drop(n, delay, folder, timeout=60):
    """MTTR containment: file EICAR muncul -> hilang dari folder pantauan.

    Jalankan di mesin yang memasang soar-agent. Yang terukur adalah seluruh
    rantai: deteksi FIM, webhook, threat intel, antrean perintah, karantina.
    """
    target = Path(folder).expanduser()
    if not target.is_dir():
        raise SystemExit(f"Folder pantauan tidak ada: {target}")
    print(f"[mttr-drop] N={n}, folder={target}", file=sys.stderr)
    tag = "".join(random.choices(string.ascii_lowercase + string.digits, k=6))
    samples, runs = [], []

    for i in range(n):
        path = target / f"bench-{tag}-{i:03d}.com"
        t0 = time.monotonic()
        path.write_bytes(EICAR_CONTENT)
        while path.exists() and time.monotonic() - t0 < timeout:
            time.sleep(DROP_POLL_SECS)
        elapsed = time.monotonic() - t0
        contained = not path.exists()
        if contained:
            samples.append(elapsed)
        else:
            path.unlink(missing_ok=True)
        status = "contained" if contained else "timeout"
        runs.append(
            {
                "run": i + 1,
                "path": str(path),
                "elapsed_sec": round(elapsed, 3),
                "status": status,
                "timestamp": ts_now(),
            }
        )
        print(f"  [{i + 1:3d}/{n}] {elapsed:.2f}s  {status}", file=sys.stderr)
        if i < n - 1:
            # Jeda tetap terkunci ke fase polling agent: run yang sama bisa
            # menghasilkan 2,1 dtk atau 4,1 dtk. Acak satu siklus penuh.
            time.sleep(delay + random.uniform(0, AGENT_COMMAND_POLL_SECS))

    st = stats_summary(samples, "MTTR containment (file muncul -> terkarantina)")
    st = {**st, "n": len(samples), "unit": "detik", "timeouts": n - len(samples)}
    print_table(st, "detik")
    return {"mode": "mttr_drop", "stats": st, "runs": runs}


# ─── Mode: False-Negative Rate ────────────────────────────────────────

UNKNOWN_EXEC_EXTS = ["sh", "exe", "ps1", "bat", "py", "elf"]
UNKNOWN_DOC_EXTS = ["docm", "xlsm", "pdf", "docx", "zip", "rar"]


def load_known_samples(path):
    """Baca hash malware berlabel: satu `sha256[,ekstensi]` per baris, # = komentar."""
    samples = []
    for number, line in enumerate(Path(path).read_text().splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        sha256, _, ext = (part.strip().lower() for part in line.partition(","))
        if len(sha256) != 64 or set(sha256) - set(string.hexdigits):
            raise SystemExit(f"{path} baris {number}: bukan SHA-256")
        samples.append((sha256, ext.lstrip(".") or "bin"))
    if not samples:
        raise SystemExit(f"{path}: tidak ada hash")
    return samples


def wait_for_event(path, timeout):
    """Tunggu event fleet untuk path ini; None kalau tidak muncul."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(EVENT_POLL_SECS)
        for event in http_get(FLEET_EVENTS_URL).get("events") or []:
            if isinstance(event, dict) and event.get("path") == path:
                return event
    return None


def classify_verdict(event):
    if event is None:
        return "no_verdict"
    severity = str(event.get("severity") or "").upper()
    if severity in ("HIGH", "CRITICAL"):
        return "threat"
    return "review" if severity == "MEDIUM" else "silent"


def bench_fn_rate(n, delay, samples_path=None, poll_timeout=90):
    """Ukur verdict akhir untuk tiga kelas file, dibaca dari /api/events.

    - known-malware : hash malware berlabel (--samples). Hanya kelas ini yang
      menghasilkan false-negative rate, karena hanya di sini kebenarannya pasti.
    - unknown-exec  : hash acak + ekstensi eksekutabel. Harapan: review analis.
    - unknown-doc   : hash acak + dokumen/arsip. Mengukur titik buta reputasi.

    threat = karantina otomatis, review = diserahkan ke analis, silent = hanya
    dicatat (terlewat), no_verdict = pipeline tidak menghasilkan verdict.
    """
    cases = [
        ("known-malware", sha256, ext)
        for sha256, ext in (load_known_samples(samples_path)[:n] if samples_path else [])
    ]
    cases += [("unknown-exec", random_hash(), random.choice(UNKNOWN_EXEC_EXTS)) for _ in range(n)]
    cases += [("unknown-doc", random_hash(), random.choice(UNKNOWN_DOC_EXTS)) for _ in range(n)]
    pause = max(delay, VT_FREE_INTERVAL_SECS)
    print(f"[fn-rate] {len(cases)} kasus, jeda {pause}s (kuota VT)", file=sys.stderr)

    tag = "fn" + "".join(random.choices(string.ascii_lowercase + string.digits, k=4))
    runs = []
    for i, (kind, sha256, ext) in enumerate(cases):
        path = f"/home/{AGENT_NAME}/Downloads/bench-{tag}-{i:03d}.{ext}"
        payload = fake_fim_alert(
            path.rsplit("/", 1)[1], path, sha256, rule_level=5, agent_id=UNREGISTERED_AGENT_ID
        )
        t0 = time.monotonic()
        response, _ = http_post(N8N_WEBHOOK_MALWARE, payload)
        if isinstance(response, dict) and response.get("error"):
            raise SystemExit(f"Webhook menolak alert: {response['error']}")
        event = wait_for_event(path, poll_timeout)
        outcome = classify_verdict(event)
        runs.append(
            {
                "run": i + 1,
                "class": kind,
                "hash": sha256,
                "ext": ext,
                "observed_severity": (event or {}).get("severity"),
                # "unverified" = VirusTotal tak terjangkau / kuota habis saat itu
                "verdict": (event or {}).get("verdict"),
                "outcome": outcome,
                "elapsed_sec": round(time.monotonic() - t0, 2),
            }
        )
        print(f"  [{i + 1:3d}/{len(cases)}] {kind:13s} .{ext:5s} {outcome}", file=sys.stderr)
        if i < len(cases) - 1:
            time.sleep(pause)

    outcomes = ("threat", "review", "silent", "no_verdict")
    classes = {}
    for kind in dict.fromkeys(run["class"] for run in runs):
        found = [run["outcome"] for run in runs if run["class"] == kind]
        counts = {name: found.count(name) for name in outcomes}
        judged = len(found) - counts["no_verdict"]
        classes[kind] = {
            "n": len(found),
            **counts,
            "silent_rate_pct": round(counts["silent"] / judged * 100, 2) if judged else None,
            "silent_rate_ci95_pct": binomial_ci_pct(counts["silent"], judged),
        }
        print(f"  {kind}: {classes[kind]}", file=sys.stderr)

    known = classes.get("known-malware", {})
    if not known:
        print("  FN rate tidak dihitung: butuh --samples hash malware.", file=sys.stderr)
    return {
        "mode": "fn_rate",
        "method": "fleet_events_polling",
        "samples_file": samples_path,
        # Verdict yang hilang tidak boleh diam-diam dikeluarkan dari hitungan.
        "valid": all(c["no_verdict"] == 0 for c in classes.values()),
        "false_negative_rate_pct": known.get("silent_rate_pct"),
        "false_negative_ci95_pct": known.get("silent_rate_ci95_pct"),
        "classes": classes,
        "runs": runs,
    }


# ─── Mode: Native Rust SOAR Core (H6) ─────────────────────────────────


def _indexer_headers():
    headers = {"Content-Type": "application/json"}
    if SOAR_INDEXER_PASS:
        auth = base64.b64encode(f"{SOAR_INDEXER_USER}:{SOAR_INDEXER_PASS}".encode()).decode()
        headers["Authorization"] = f"Basic {auth}"
    return headers


def _measure_queries(label, fn, n):
    samples = []
    errors = 0
    for _ in range(n):
        ok, elapsed_ms = fn()
        samples.append(elapsed_ms)
        if not ok:
            errors += 1
    st = stats_summary(samples, label)
    st["unit"] = "ms"
    st["errors"] = errors
    print_table(st, "ms")
    return st


def bench_native_core(n, concurrency=5):
    """Benchmark non-destruktif terhadap Native Rust SOAR Core (soar-indexer-rs & fleet-monitor)."""
    print(f"[native-core] N={n}, concurrency={concurrency}, indexer={SOAR_INDEXER_URL}", file=sys.stderr)
    idx_headers = _indexer_headers()
    health_data, _ = http_json(f"{SOAR_INDEXER_URL}/healthz", timeout=10)
    docs_count = health_data.get("docs") if isinstance(health_data, dict) else None

    recent_dsl = {
        "size": 20,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"match_all": {}},
    }
    agg_dsl = {
        "size": 0,
        "query": {
            "range": {
                "@timestamp": {
                    "gte": "now-30d/d",
                    "lte": "now",
                }
            }
        },
        "aggs": {
            "by_sev": {
                "filters": {
                    "filters": {
                        "critical": {"range": {"rule.level": {"gte": 12}}},
                        "high": {"range": {"rule.level": {"gte": 10, "lt": 12}}},
                        "medium": {"range": {"rule.level": {"gte": 7, "lt": 10}}},
                    }
                }
            },
            "daily": {
                "date_histogram": {
                    "field": "@timestamp",
                    "calendar_interval": "day",
                    "time_zone": "+08:00",
                }
            },
            "top_rules": {"terms": {"field": "rule.id", "size": 5}},
        },
    }

    workloads = {}
    workloads["indexer_healthz"] = _measure_queries(
        "soar-indexer-rs GET /healthz",
        lambda: (isinstance((r := http_json(f"{SOAR_INDEXER_URL}/healthz", timeout=10))[0], dict) and not r[0].get("error"), r[1]),
        n,
    )
    workloads["indexer_recent_20"] = _measure_queries(
        "soar-indexer-rs POST _search (match_all size=20)",
        lambda: (isinstance((r := http_json(f"{SOAR_INDEXER_URL}/wazuh-alerts-*/_search", method="POST", payload=recent_dsl, headers=idx_headers, timeout=30))[0], dict) and not r[0].get("error"), r[1]),
        n,
    )
    workloads["indexer_agg_30d"] = _measure_queries(
        "soar-indexer-rs POST _search (30d covering agg + date_histogram)",
        lambda: (isinstance((r := http_json(f"{SOAR_INDEXER_URL}/wazuh-alerts-*/_search", method="POST", payload=agg_dsl, headers=idx_headers, timeout=30))[0], dict) and not r[0].get("error"), r[1]),
        n,
    )
    workloads["indexer_mitre_hits"] = _measure_queries(
        "soar-indexer-rs GET /api/mitre/hits",
        lambda: (isinstance((r := http_json(f"{SOAR_INDEXER_URL}/api/mitre/hits?limit=50", headers=idx_headers, timeout=30))[0], dict) and not r[0].get("error"), r[1]),
        n,
    )

    if FLEET_COMMAND_TOKEN:
        fleet_headers = {"Authorization": f"Bearer {FLEET_COMMAND_TOKEN}"}
        workloads["fleet_history_30d"] = _measure_queries(
            "fleet-monitor GET /api/events/history?period=30d&limit=50",
            lambda: (isinstance((r := http_json(f"{FLEET_BASE_URL}/api/events/history?period=30d&limit=50", headers=fleet_headers, timeout=30))[0], dict) and not r[0].get("error"), r[1]),
            n,
        )
        workloads["fleet_mitre_hits"] = _measure_queries(
            "fleet-monitor GET /api/mitre/hits?limit=50",
            lambda: (isinstance((r := http_json(f"{FLEET_BASE_URL}/api/mitre/hits?limit=50", headers=fleet_headers, timeout=30))[0], dict) and not r[0].get("error"), r[1]),
            n,
        )

    # Concurrent read throughput test on soar-indexer-rs
    conc_latencies = []
    conc_errors = 0
    wall0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futs = [
            pool.submit(
                http_json,
                f"{SOAR_INDEXER_URL}/wazuh-alerts-*/_search",
                "POST",
                recent_dsl,
                idx_headers,
                30,
            )
            for _ in range(n)
        ]
        for fut in as_completed(futs):
            resp, ms = fut.result()
            conc_latencies.append(ms)
            if isinstance(resp, dict) and resp.get("error"):
                conc_errors += 1
    wall_ms = (time.monotonic() - wall0) * 1000
    conc_stats = stats_summary(conc_latencies, f"soar-indexer-rs Concurrent Read (concurrency={concurrency})")
    conc_stats["unit"] = "ms"
    conc_stats["errors"] = conc_errors
    conc_stats["wall_total_ms"] = round(wall_ms, 2)
    conc_stats["throughput_per_sec"] = round(n / (wall_ms / 1000), 2) if wall_ms > 0 else 0
    print_table(conc_stats, "ms")
    print(f"  Throughput baca: {conc_stats['throughput_per_sec']:.2f} query/detik\n", file=sys.stderr)

    return {
        "mode": "native_core",
        "indexer_url": SOAR_INDEXER_URL,
        "indexed_docs": docs_count,
        "engine": health_data.get("engine") if isinstance(health_data, dict) else "unknown",
        "workloads": workloads,
        "concurrent_read": conc_stats,
    }


# ─── Mode: All ─────────────────────────────────────────────────────────


def bench_all(n, delay=2, concurrency=5, samples_path=None):
    """Jalankan semua mode secara berurutan."""
    results = {}
    print("\n" + "=" * 60, file=sys.stderr)
    print("  FULL BENCHMARK — SOAR Open-Source", file=sys.stderr)
    print(f"  {ts_now()}", file=sys.stderr)
    print("=" * 60 + "\n", file=sys.stderr)

    results["mttr_malware"] = bench_mttr_malware(n, delay)
    results["mttr_phishing"] = bench_mttr_phishing(min(n, 10), delay)
    results["load"] = bench_load(n, concurrency)
    results["mttr_hitl"] = bench_mttr_hitl(min(n, 10), delay)
    results["vt_cold_vs_cache"] = bench_vt_cold(min(n, 10), delay)
    results["fn_rate"] = bench_fn_rate(min(n, 15), delay, samples_path)

    return results


# ─── Main ───────────────────────────────────────────────────────────────


def main():
    parser = argparse.ArgumentParser(description="Benchmark & load-test SOAR")
    parser.add_argument(
        "--mode",
        choices=[
            "mttr-malware",
            "mttr-fleet",
            "mttr-phishing",
            "mttr-phishing-e2e",
            "mttr-hitl",
            "load",
            "vt-cold",
            "fn-rate",
            "mttr-drop",
            "native-core",
            "all",
        ],
        default="all",
        help="Mode benchmark",
    )
    parser.add_argument("--n", type=int, default=30, help="Jumlah sampel (N)")
    parser.add_argument("--delay", type=float, default=2, help="Jeda antar-run (detik)")
    parser.add_argument(
        "--concurrency", type=int, default=5, help="Thread parallel (load test)"
    )
    parser.add_argument(
        "--output", type=str, default=None, help="Output file JSON (default: stdout)"
    )
    parser.add_argument(
        "--samples", help="fn-rate: file hash malware berlabel, satu sha256[,ekstensi] per baris"
    )
    parser.add_argument(
        "--drop-dir", default="~/Downloads", help="mttr-drop: folder yang dipantau agent"
    )
    args = parser.parse_args()

    print(f"Benchmark SOAR — mode={args.mode}, N={args.n}", file=sys.stderr)
    print(f"Webhook malware : {N8N_WEBHOOK_MALWARE}", file=sys.stderr)
    print(f"Webhook phishing: {N8N_WEBHOOK_PHISHING}", file=sys.stderr)
    print(f"Agent           : {AGENT_NAME} (id={AGENT_ID})\n", file=sys.stderr)

    if args.mode in ("mttr-fleet", "mttr-phishing-e2e", "vt-cold", "fn-rate", "all"):
        require_events_api()

    if args.mode == "mttr-malware":
        result = bench_mttr_malware(args.n, args.delay)
    elif args.mode == "mttr-fleet":
        result = bench_mttr_fleet(args.n, args.delay)
    elif args.mode == "mttr-phishing":
        result = bench_mttr_phishing(args.n, args.delay)
    elif args.mode == "mttr-phishing-e2e":
        result = bench_mttr_phishing_e2e(args.n, args.delay)
    elif args.mode == "mttr-hitl":
        result = bench_mttr_hitl(args.n, args.delay)
    elif args.mode == "load":
        result = bench_load(args.n, args.concurrency)
    elif args.mode == "vt-cold":
        result = bench_vt_cold(args.n, args.delay)
    elif args.mode == "fn-rate":
        result = bench_fn_rate(args.n, args.delay, args.samples)
    elif args.mode == "mttr-drop":
        result = bench_mttr_drop(args.n, args.delay, args.drop_dir)
    elif args.mode == "native-core":
        result = bench_native_core(args.n, args.concurrency)
    else:
        result = bench_all(args.n, args.delay, args.concurrency, args.samples)

    # Tambah metadata
    result["metadata"] = {
        "timestamp": ts_now(),
        "mode": args.mode,
        "n": args.n,
        "agent": AGENT_NAME,
        "n8n_webhook_malware": N8N_WEBHOOK_MALWARE,
        "n8n_webhook_phishing": N8N_WEBHOOK_PHISHING,
    }

    output = json.dumps(result, indent=2, ensure_ascii=False)
    if args.output:
        with open(args.output, "w") as f:
            f.write(output)
        print(f"\nHasil disimpan ke {args.output}", file=sys.stderr)
    else:
        print(output)

    print("\n✅ Benchmark selesai.", file=sys.stderr)


if __name__ == "__main__":
    main()
