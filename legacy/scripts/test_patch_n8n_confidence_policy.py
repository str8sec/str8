#!/usr/bin/env python3
"""Unit test untuk patch-n8n-confidence-policy.py dan workflow deteksi-malware.json.

Memverifikasi:
1. Idempotensi patch pada n8n-workflows/deteksi-malware.json.
2. Perilaku JS aktual via Node.js:
   - Trojan.Yogi (16/71 + popular_threat_classification) -> CRITICAL, auto-critical, should_active_response=true.
   - Malware 2/71 (default min_engines_high=2) -> HIGH, auto-high, should_active_response=true.
   - Malware 1/71 dengan label Trojan di last_analysis_results -> HIGH, auto-high, should_active_response=true.
   - Generic 1/71 tanpa label keluarga malware -> MEDIUM (weak-indicator), hitl-review, should_active_response=false.
   - Double extension (.png.exe) meski 0/71 di VT -> HIGH, auto-high, should_active_response=true.
   - VT cache hit tetap membawa threat_label & threat_categories untuk klasifikasi CRITICAL.
   - Threshold dinamis dari /api/settings/runtime-config dihormati oleh Rangkum Hasil.
   - Build Payload menampilkan status OTOMATIS DIKARANTINA vs MENUNGGU PERSETUJUAN ANALIS (HITL).
"""

import importlib.util
import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WF_PATH = ROOT / "n8n-workflows" / "deteksi-malware.json"
PATCH_PATH = Path(__file__).with_name("patch-n8n-confidence-policy.py")

SPEC = importlib.util.spec_from_file_location("patch_confidence", PATCH_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def load_wf():
    return json.loads(WF_PATH.read_text(encoding="utf-8"))


def node_js(wf, name):
    return next(n["parameters"]["jsCode"] for n in wf["nodes"] if n["name"] == name)


JS_HARNESS = r"""
const AsyncFunction = Object.getPrototypeOf(async function(){}).constructor;
const CODE = __CODE__;
async function callNode(code, $json, nodes, helpers, env) {
  const $ = (name) => {
    if (!(name in nodes)) throw new Error('node tidak disediakan: ' + name);
    return { first: () => ({ json: nodes[name] }), item: { json: nodes[name] } };
  };
  const $input = { first: () => ({ json: $json }) };
  const fn = new AsyncFunction('$json', '$', '$input', '$env', 'helpers', code);
  return fn.call({ helpers: helpers || {} }, $json, $, $input, env || {}, helpers || {});
}
__RUN__
"""


def run_js(body_js, wf):
    codes = {
        "ekstrak": node_js(wf, "Ekstrak Alert"),
        "cek_cache": node_js(wf, "Cek Cache VT"),
        "simpan_cache": node_js(wf, "Simpan Cache VT"),
        "rangkum": node_js(wf, "Rangkum Hasil"),
        "otonomi": node_js(wf, "Tentukan Otonomi"),
        "build": node_js(wf, "Build Payload"),
    }
    program = JS_HARNESS.replace("__CODE__", json.dumps(codes)).replace("__RUN__", body_js)
    proc = subprocess.run(["node", "-e", program], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise AssertionError("node gagal:\n" + proc.stderr[:2000])
    return json.loads(proc.stdout.strip())


RUN_JS = r"""
(async () => {
  const mbNone = { query_status: 'no_results' };
  const mispNone = { found: false, matches: [] };
  const dl = '/home/ravi/Downloads/Telegram Desktop/';

  const makeAlert = (filename, ruleId, level) => ({
    body: {
      rule: { id: ruleId || '554', level: level || 5, description: 'FIM' },
      syscheck: { path: dl + filename, sha256_after: 'a'.repeat(64), event: 'added' },
      agent: { id: '009', name: 'nixbox' },
      timestamp: '2026-11-30T12:00:00Z',
    },
  });

  async function runCase(alert, vtJson, opts = {}) {
    const ex = (await callNode(CODE.ekstrak, alert, {}, {}, {}))[0].json;
    const cacheResp = opts.cacheResp || { hit: false };
    const cekCache = (await callNode(CODE.cek_cache, ex, {}, {
      httpRequest: async () => cacheResp,
    }, { FLEET_COMMAND_TOKEN: 'tok' }))[0].json;

    const nodes = {
      'Ekstrak Alert': ex,
      'Cek Cache VT': cekCache,
      'MalwareBazaar Lookup': mbNone,
    };
    if (!cekCache.cache_hit) {
      nodes['Scan VirusTotal'] = vtJson;
    }

    const rangkumHelpers = opts.runtimeTi ? {
      httpRequest: async (req) => {
        if (String(req.url || '').includes('/api/settings/runtime-config')) {
          return { threat_intel: opts.runtimeTi };
        }
        return {};
      }
    } : {};

    const rk = (await callNode(CODE.rangkum, mispNone, nodes, rangkumHelpers,
      opts.runtimeTi ? { FLEET_COMMAND_TOKEN: 'tok' } : {}))[0].json;
    const ot = (await callNode(CODE.otonomi, rk, {}, {}, {}))[0].json;

    const buildNodes = {
      'Rangkum Hasil': rk,
      'Ekstrak Alert': ex,
      'Tentukan Otonomi': ot,
    };
    if (ot.should_active_response) {
      buildNodes['Fleet Quarantine'] = opts.fleetResult || {
        status: 'failed',
        fleet_quarantine: { attempted: true, result: 'queued' },
      };
    }
    const bp = (await callNode(CODE.build, ot, buildNodes, {}, {}))[0].json;
    return { ex, cekCache, rk, ot, bp };
  }

  const trojanYogi = await runCase(
    makeAlert('image_2026-11-01_11-39-51.png.exe', '100005', 8),
    {
      data: {
        attributes: {
          last_analysis_stats: { malicious: 16, suspicious: 0, undetected: 55 },
          popular_threat_classification: {
            suggested_threat_label: 'trojan.yogi/gencirc',
            popular_threat_category: [{ value: 'trojan', count: 10 }],
          },
          last_analysis_results: {
            Arcabit: { category: 'malicious', result: 'Trojan.Yogi.D1C04F' },
          },
        },
      },
    }
  );

  const vtTwoEngines = await runCase(
    makeAlert('invoice_dropper.exe'),
    {
      data: {
        attributes: {
          last_analysis_stats: { malicious: 2, suspicious: 0, undetected: 68 },
          last_analysis_results: {},
        },
      },
    }
  );

  const vtOneTrojan = await runCase(
    makeAlert('updater_baru.exe'),
    {
      data: {
        attributes: {
          last_analysis_stats: { malicious: 1, suspicious: 0, undetected: 70 },
          last_analysis_results: {
            BitDefender: { category: 'malicious', result: 'Trojan.GenericKD.99999' },
          },
        },
      },
    }
  );

  const vtOneGeneric = await runCase(
    makeAlert('setup_vendor.exe'),
    {
      data: {
        attributes: {
          last_analysis_stats: { malicious: 1, suspicious: 0, undetected: 70 },
          last_analysis_results: {
            Trapmine: { category: 'malicious', result: 'suspicious.low.ml.score' },
          },
        },
      },
    }
  );

  const doubleExtUnknown = await runCase(
    makeAlert('foto_keluarga.png.exe', '100005', 8),
    { error: { code: 'NotFoundError' }, data: null }
  );

  const cachedTrojan = await runCase(
    makeAlert('cached_stealer.exe'),
    null,
    {
      cacheResp: {
        hit: true,
        stats: { malicious: 6, suspicious: 0, undetected: 60 },
        threat_label: 'infostealer.redline',
        threat_categories: ['infostealer'],
        age_secs: 30,
      },
    }
  );

  const customThreshold = await runCase(
    makeAlert('low_hit.exe'),
    {
      data: {
        attributes: {
          last_analysis_stats: { malicious: 3, suspicious: 0, undetected: 65 },
          last_analysis_results: {},
        },
      },
    },
    {
      runtimeTi: {
        sources: {
          virustotal: { min_engines_high: 5, min_engines_critical: 15 },
          malwarebazaar: { auto_escalate: true },
          alienvault_otx: { min_pulses: 1 },
        },
      },
    }
  );

  let storedPayload = null;
  await callNode(CODE.simpan_cache, {
    data: {
      attributes: {
        last_analysis_stats: { malicious: 16, suspicious: 0, undetected: 55, harmless: 0, timeout: 0 },
        popular_threat_classification: {
          suggested_threat_label: 'trojan.yogi/gencirc',
          popular_threat_category: [{ value: 'trojan', count: 10 }],
        },
      },
    },
  }, {
    'Ekstrak Alert': { hash: 'b'.repeat(64) },
  }, {
    httpRequest: async (req) => { storedPayload = JSON.parse(req.body); return { status: 'ok' }; },
  }, { FLEET_COMMAND_TOKEN: 'tok' });

  console.log(JSON.stringify({
    trojanYogi,
    vtTwoEngines,
    vtOneTrojan,
    vtOneGeneric,
    doubleExtUnknown,
    cachedTrojan,
    customThreshold,
    storedPayload,
  }));
})().catch((e) => { console.error('ERR', (e && e.stack) || e); process.exit(1); });
"""


class ConfidencePolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.wf = load_wf()
        cls.out = run_js(RUN_JS, cls.wf)

    def test_patch_is_idempotent_on_repo_workflow(self):
        wf = load_wf()
        _, changes = MODULE.patch(wf)
        self.assertEqual(changes, [])

    def test_trojan_yogi_is_critical_and_auto_quarantined(self):
        c = self.out["trojanYogi"]
        self.assertEqual(c["rk"]["severity"], "CRITICAL")
        self.assertTrue(c["rk"]["vt_confirmed_malware"])
        self.assertEqual(c["rk"]["vt_threat_label"], "trojan.yogi/gencirc")
        self.assertEqual(c["ot"]["policy_tier"], "auto-critical")
        self.assertEqual(c["ot"]["confidence"], "high")
        self.assertEqual(c["ot"]["autonomy"], "auto")
        self.assertTrue(c["ot"]["should_active_response"])
        self.assertIn("OTOMATIS DIKARANTINA", c["bp"]["quarantine_status"])
        self.assertIn("trojan.yogi/gencirc", c["bp"]["detection_text"])

    def test_two_vt_engines_is_high_and_auto_quarantined(self):
        c = self.out["vtTwoEngines"]
        self.assertEqual(c["rk"]["severity"], "HIGH")
        self.assertEqual(c["ot"]["policy_tier"], "auto-high")
        self.assertTrue(c["ot"]["should_active_response"])

    def test_one_vt_engine_with_trojan_family_is_auto_quarantined(self):
        c = self.out["vtOneTrojan"]
        self.assertEqual(c["rk"]["severity"], "HIGH")
        self.assertTrue(c["rk"]["vt_confirmed_malware"])
        self.assertEqual(c["ot"]["autonomy"], "auto")
        self.assertTrue(c["ot"]["should_active_response"])

    def test_one_vt_engine_generic_only_stays_hitl(self):
        c = self.out["vtOneGeneric"]
        self.assertEqual(c["rk"]["severity"], "MEDIUM")
        self.assertEqual(c["rk"]["decision"], "weak-indicator")
        self.assertFalse(c["rk"]["vt_confirmed_malware"])
        self.assertEqual(c["ot"]["policy_tier"], "hitl-review")
        self.assertEqual(c["ot"]["autonomy"], "hitl")
        self.assertFalse(c["ot"]["should_active_response"])
        self.assertIn("MENUNGGU PERSETUJUAN ANALIS", c["bp"]["quarantine_status"])

    def test_double_extension_unknown_is_auto_quarantined(self):
        c = self.out["doubleExtUnknown"]
        self.assertEqual(c["rk"]["severity"], "HIGH")
        self.assertEqual(c["ot"]["policy_tier"], "auto-high")
        self.assertEqual(c["ot"]["autonomy"], "auto")
        self.assertTrue(c["ot"]["should_active_response"])

    def test_vt_cache_hit_preserves_threat_label_for_critical(self):
        c = self.out["cachedTrojan"]
        self.assertTrue(c["rk"]["cache_hit"])
        self.assertTrue(c["rk"]["vt_confirmed_malware"])
        self.assertEqual(c["rk"]["severity"], "CRITICAL")
        self.assertEqual(c["ot"]["policy_tier"], "auto-critical")

    def test_runtime_config_thresholds_are_respected(self):
        c = self.out["customThreshold"]
        self.assertEqual(c["rk"]["vt_high_threshold"], 5)
        self.assertEqual(c["rk"]["vt_critical_threshold"], 15)
        self.assertEqual(c["rk"]["severity"], "MEDIUM")
        self.assertEqual(c["ot"]["autonomy"], "hitl")

    def test_simpan_cache_stores_threat_label_and_categories(self):
        p = self.out["storedPayload"]
        self.assertEqual(p["threat_label"], "trojan.yogi/gencirc")
        self.assertEqual(p["threat_categories"], ["trojan"])

    def test_log_ke_fleet_runs_after_ai_and_reports_quarantine_status(self):
        conns = self.wf["connections"]
        to_targets = [t["node"] for t in conns["Tentukan Otonomi"]["main"][0]]
        self.assertEqual(to_targets, ["Cek Ancaman"])

        ai_targets = [t["node"] for t in conns["AI Generate"]["main"][0]]
        self.assertIn("Send Telegram Alert", ai_targets)
        self.assertIn("Log ke Fleet", ai_targets)

        pn_false = [t["node"] for t in conns["Perlu Notifikasi?"]["main"][1]]
        self.assertEqual(pn_false, ["Log ke Fleet"])

        log_node = next(n for n in self.wf["nodes"] if n["name"] == "Log ke Fleet")
        expr = log_node["parameters"]["jsonBody"][3:-2]
        prog = r"""
(() => {
  const mk$ = (nodes) => (name) => {
    if (!(name in nodes)) throw new Error('not executed: ' + name);
    return { first: () => ({ json: nodes[name] }) };
  };
  const baseSrc = {
    agent_name: 'nixbox',
    agent_id: '009',
    filepath: '/home/ravi/Downloads/Telegram Desktop/image.png.exe',
    hash: 'a'.repeat(64),
    severity: 'CRITICAL',
    policy_tier: 'auto-critical',
    policy_reason: 'indikator kuat',
    decision: 'threat-critical',
    rule_id: '100005',
    rule_level: 8,
    rule_description: 'Deceptive double extension detected (T1036.007).',
  };
  const qRes = JSON.parse((new Function('$json', '$', 'return (' + __EXPR__ + ')'))(
    { ai_response: 'Trojan berbahaya telah dikarantina otomatis.' },
    mk$({
      'Tentukan Otonomi': baseSrc,
      'AI Generate': { ai_response: 'Trojan berbahaya telah dikarantina otomatis.' },
      'Build Payload': { alert_title: 'INDIKASI MALWARE' },
      'Fleet Quarantine': { status: 'failed', fleet_quarantine: { attempted: true, result: 'queued' } },
    })
  ));
  const silentRes = JSON.parse((new Function('$json', '$', 'return (' + __EXPR__ + ')'))(
    { notify: false },
    mk$({
      'Tentukan Otonomi': {
        ...baseSrc,
        filepath: '/home/ravi/Downloads/video.mp4',
        severity: 'INFO',
        policy_tier: 'observe',
        policy_reason: 'tanpa indikator malware: dicatat untuk observasi',
        decision: 'no-indicator',
      },
      'Build Payload': { alert_title: 'TANPA INDIKASI MALWARE' },
    })
  ));
  console.log(JSON.stringify({ qRes, silentRes }));
})();
""".replace("__EXPR__", json.dumps(expr))
        proc = subprocess.run(["node", "-e", prog], capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout.strip())
        self.assertEqual(res["qRes"]["status"], "quarantined")
        self.assertEqual(res["qRes"]["verdict"], "MALICIOUS")
        self.assertEqual(res["qRes"]["ai"], "Trojan berbahaya telah dikarantina otomatis.")
        self.assertEqual(res["qRes"]["agent_id"], "009")
        self.assertEqual(res["silentRes"]["status"], "detected")
        self.assertEqual(res["silentRes"]["verdict"], "BENIGN")
        self.assertIn("tanpa indikator", res["silentRes"]["ai"])


if __name__ == "__main__":
    unittest.main()
