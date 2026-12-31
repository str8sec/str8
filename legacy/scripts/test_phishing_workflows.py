#!/usr/bin/env python3
"""Behavioral and structural tests for phishing n8n workflows and callback handler."""

import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PHISH_WF = ROOT / "n8n-workflows" / "deteksi-phishing.json"
PROAKTIF_WF = ROOT / "n8n-workflows" / "proaktif-phishing.json"
CALLBACK_WF = ROOT / "n8n-workflows" / "telegram-callback-handler.json"


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _node(wf, name):
    return next(n for n in wf["nodes"] if n["name"] == name)


JS_HARNESS = r"""
const AsyncFunction = Object.getPrototypeOf(async function(){}).constructor;
const CODE = __CODE__;
async function callNode(code, $json, nodes, helpers, env) {
  const $ = (name) => {
    if (!(name in nodes)) throw new Error('node tidak disediakan: ' + name);
    return { first: () => ({ json: nodes[name] }), item: { json: nodes[name] } };
  };
  const $input = {
    first: () => ({ json: $json }),
    all: () => (Array.isArray($json) ? $json.map((x) => ({ json: x })) : [{ json: $json }]),
  };
  const $getWorkflowStaticData = () => ({});
  const fn = new AsyncFunction('$json', '$', '$input', '$env', '$getWorkflowStaticData', 'helpers', code);
  return fn.call({ helpers: helpers || {} }, $json, $, $input, env || {}, $getWorkflowStaticData, helpers || {});
}
__RUN__
"""

RUN_JS = r"""
(async () => {
  const alertBase = {
    url: 'https://login-fake.example.test/auth?u=1',
    srcip: '192.168.1.50',
    source_file: '/home/u1/Downloads/invoice.html',
    rule_id: '100002',
    rule_level: 10,
    agent_id: '009',
    agent_name: 'nixbox',
    timestamp: '2026-12-05T10:00:00Z',
  };

  // 1. Rangkum Phishing: GSB threat (no forceReview ReferenceError!)
  const rGsb = (await callNode(CODE.rangkum, {}, {
    'Ekstrak Alert Phishing': alertBase,
    'Cek Cache URL': { _cacheHit: false, _cachedStats: null },
    'GSB Lookup': { statusCode: 200, body: { matches: [{ threatType: 'SOCIAL_ENGINEERING' }] } },
  }))[0].json;

  // 2. Rangkum Phishing: Unverified when both GSB unavailable and URLScan not ready
  const rUnv = (await callNode(CODE.rangkum, {}, {
    'Ekstrak Alert Phishing': alertBase,
    'Cek Cache URL': { _cacheHit: false, _cachedStats: null },
    'GSB Lookup': { statusCode: 500, body: {} },
    'URLScan Result': { statusCode: 404, body: {} },
  }))[0].json;

  // 3. Rangkum Phishing: Clean when GSB clean
  const rClean = (await callNode(CODE.rangkum, {}, {
    'Ekstrak Alert Phishing': alertBase,
    'Cek Cache URL': { _cacheHit: false, _cachedStats: null },
    'GSB Lookup': { statusCode: 200, body: {} },
    'URLScan Result': { statusCode: 200, body: { verdicts: { overall: { malicious: false, score: 0 } } } },
  }))[0].json;

  // 4. Trigger Active Response: Wazuh disabled -> fallback to fleet-monitor /api/commands
  const arRequests = [];
  const arFleet = (await callNode(CODE.phishAr, {}, {
    'Rangkum Phishing': rGsb,
    'Get Wazuh Token': { error: 'ECONNREFUSED' },
  }, {
    httpRequest: async (opts) => {
      arRequests.push(opts);
      return { ok: true, status: 'queued' };
    },
  }, { FLEET_COMMAND_TOKEN: 'tok' }))[0].json;

  // 5. Trigger Active Response: IP literal skipped cleanly
  const arIp = (await callNode(CODE.phishAr, {}, {
    'Rangkum Phishing': { ...rGsb, domain: '192.168.1.99', is_ip_literal: true },
    'Get Wazuh Token': {},
  }, { httpRequest: async () => ({ ok: true }) }))[0].json;

  // 6. Catat Keputusan Tertunda for phishing HITL
  const pendingCalls = [];
  const regOut = (await callNode(CODE.phishReg, { alert_title: 'ALERT PHISHING - PERLU VERIFIKASI' }, {
    'Rangkum Phishing': rUnv,
  }, {
    httpRequest: async (opts) => {
      pendingCalls.push(opts);
      return { ok: true, did: 'phishdid12345678' };
    },
  }))[0].json;

  // 7. AI Generate dynamic runtime-config fallback
  const aiCalls = [];
  const aiOut = (await callNode(CODE.phishAi, { prompt: 'Analisis URL phishing' }, {}, {
    httpRequest: async (opts) => {
      aiCalls.push(opts);
      if (opts.url.includes('/api/settings/runtime-config')) {
        return {
          ai: {
            enabled: true,
            provider: 'openai',
            model: 'gpt-5-mini',
            api_key: 'sk-test',
            temperature: 0.2,
            max_tokens: 400,
          },
        };
      }
      return { choices: [{ message: { content: 'URL berbahaya, segera blokir domain.' } }] };
    },
  }, { FLEET_COMMAND_TOKEN: 'tok' }))[0].json;

  // 8. Telegram Callback Handler: pblk:<agent_id>:<did> resolves via alert-log and queues sinkhole
  const cbParsed = (await callNode(CODE.cbParse, {
    body: {
      callback_query: {
        id: 'cb99',
        data: 'pblk:009:phishdid12345678',
        from: { first_name: 'Ravi' },
        message: {
          chat: { id: 1 },
          message_id: 42,
          text: 'ALERT PHISHING\nURL: https://login-fake.example.test/auth?u=1',
        },
      },
    },
  }, {}, {}))[0].json;

  const cbClaimCalls = [];
  const cbClaimed = (await callNode(CODE.cbClaim, {}, {
    'Parse Keputusan': cbParsed,
  }, {
    httpRequest: async (opts) => {
      cbClaimCalls.push(opts);
      if (opts.url.includes('/decision/resolve')) {
        return {
          ok: true,
          found: true,
          filepath: 'https://login-fake.example.test/auth?u=1',
          agent_id: '009',
          hash: 'phish:0123456789abcdef',
          severity: 'UNVERIFIED',
        };
      }
      return { ok: true };
    },
  }))[0].json;

  const cbArCalls = [];
  const cbAr = (await callNode(CODE.cbAr, {}, {
    'Catat Keputusan': cbClaimed,
    'Get Wazuh Token': { error: 'disabled' },
  }, {
    httpRequest: async (opts) => {
      cbArCalls.push(opts);
      return { ok: true, status: 'queued' };
    },
  }, { FLEET_COMMAND_TOKEN: 'tok' }))[0].json;

  console.log(JSON.stringify({
    rGsb, rUnv, rClean, arFleet, arRequests, arIp,
    regOut, pendingCalls, aiOut, aiCalls,
    cbParsed, cbClaimed, cbClaimCalls, cbAr, cbArCalls,
  }));
})().catch((e) => { console.error(e); process.exit(1); });
"""


class PhishingWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.phish = _load(PHISH_WF)
        cls.proaktif = _load(PROAKTIF_WF)
        cls.cb = _load(CALLBACK_WF)
        codes = {
            "rangkum": _node(cls.phish, "Rangkum Phishing")["parameters"]["jsCode"],
            "phishAr": _node(cls.phish, "Trigger Active Response")["parameters"]["jsCode"],
            "phishReg": _node(cls.phish, "Catat Keputusan Tertunda")["parameters"]["jsCode"],
            "phishAi": _node(cls.phish, "AI Generate")["parameters"]["jsCode"],
            "cbParse": _node(cls.cb, "Parse Keputusan")["parameters"]["jsCode"],
            "cbClaim": _node(cls.cb, "Catat Keputusan")["parameters"]["jsCode"],
            "cbAr": _node(cls.cb, "Jalankan AR")["parameters"]["jsCode"],
        }
        prog = JS_HARNESS.replace("__CODE__", json.dumps(codes)).replace("__RUN__", RUN_JS)
        proc = subprocess.run(["node", "-e", prog], capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            raise AssertionError(f"node failed:\n{proc.stderr}")
        cls.out = json.loads(proc.stdout.strip())

    def test_structural_fixes_in_phishing_and_proaktif(self):
        # Duplicate cache hit branch must NOT route to Rangkum Phishing (which faked 'aman')
        cache_conns = self.phish["connections"]["Cache Hit URL?"]["main"]
        self.assertEqual(cache_conns[0], [])
        self.assertEqual(cache_conns[1][0]["node"], "GSB Lookup")

        # Log ke Fleet must run after AI Generate & AR (and never on benign/SAFE branch)
        rangkum_targets = [c["node"] for c in self.phish["connections"]["Rangkum Phishing"]["main"][0]]
        self.assertEqual(rangkum_targets, ["Cek Ancaman"])
        threat_targets = [c["node"] for c in self.phish["connections"]["Cek Ancaman"]["main"][0]]
        self.assertNotIn("Log ke Fleet", threat_targets)
        ai_targets = [c["node"] for c in self.phish["connections"]["AI Generate"]["main"][0]]
        self.assertIn("Log ke Fleet", ai_targets)
        log_body = _node(self.phish, "Log ke Fleet")["parameters"]["jsonBody"]
        self.assertIn("ai_response", log_body)
        self.assertIn("ar_status", log_body)

        # Orphan VT nodes removed, dynamic AI Generate & Catat Keputusan Tertunda wired
        names = {n["name"] for n in self.phish["nodes"]}
        self.assertNotIn("Submit URL VirusTotal", names)
        self.assertNotIn("Get URL Report", names)
        self.assertNotIn("Gemini Generate", names)
        self.assertIn("AI Generate", names)
        self.assertIn("Catat Keputusan Tertunda", names)
        self.assertEqual(_node(self.phish, "Get Wazuh Token").get("onError"), "continueRegularOutput")
        self.assertEqual(_node(self.cb, "Get Wazuh Token").get("onError"), "continueRegularOutput")

        # Telegram buttons carry did
        buttons = _node(self.phish, "Send Telegram Alert")["parameters"]["inlineKeyboard"]["rows"][0]["row"]["buttons"]
        self.assertIn("decision_did", buttons[0]["additionalFields"]["callback_data"])
        self.assertIn("pblk:", buttons[0]["additionalFields"]["callback_data"])

        # Proaktif summary uses checked instead of undefined total_checked
        notif_text = _node(self.proaktif, "Notif Ringkasan")["parameters"]["text"]
        self.assertIn("$json.checked", notif_text)

    def test_rangkum_phishing_verdicts_without_forcereview_error(self):
        gsb = self.out["rGsb"]
        self.assertEqual(gsb["verdict"], "malicious")
        self.assertTrue(gsb["auto_block"])
        self.assertEqual(gsb["domain"], "login-fake.example.test")
        self.assertEqual(gsb["status_fleet"], "blocked")

        unv = self.out["rUnv"]
        self.assertEqual(unv["verdict"], "unverified")
        self.assertTrue(unv["needs_decision"])
        self.assertTrue(unv["degraded"])
        self.assertEqual(unv["action_kind"], "sinkhole")
        self.assertTrue(unv["decision_key"].startswith("phish:"))

        clean = self.out["rClean"]
        self.assertEqual(clean["verdict"], "aman")
        self.assertFalse(clean["is_threat"])

    def test_auto_block_falls_back_to_fleet_commands_and_skips_ip_literal(self):
        self.assertEqual(self.out["arFleet"]["status"], "queued-fleet")
        req_body = json.loads(self.out["arRequests"][0]["body"])
        self.assertEqual(req_body["action"], "sinkhole")
        self.assertEqual(req_body["target"], "login-fake.example.test")
        self.assertEqual(self.out["arIp"]["status"], "skipped-ip-literal")

    def test_hitl_pending_registration_and_dynamic_ai(self):
        self.assertEqual(self.out["regOut"]["decision_did"], "phishdid12345678")
        pending_body = self.out["pendingCalls"][0]["body"]
        self.assertEqual(pending_body["action_kind"], "sinkhole")
        self.assertEqual(pending_body["filepath"], "https://login-fake.example.test/auth?u=1")

        self.assertEqual(self.out["aiOut"]["llm_model"], "openai:gpt-5-mini")
        self.assertIn("blokir domain", self.out["aiOut"]["ai_response"])
        openai_body = json.loads(self.out["aiCalls"][1]["body"])
        self.assertEqual(openai_body["max_completion_tokens"], 400)

    def test_telegram_pblk_callback_resolves_and_queues_sinkhole(self):
        p = self.out["cbParsed"]
        self.assertEqual(p["action"], "pblk")
        self.assertEqual(p["did"], "phishdid12345678")
        self.assertEqual(p["registryAction"], "sinkhole")
        self.assertEqual(p["logStatus"], "analyst-sinkhole")

        resolve_call = next(c for c in self.out["cbClaimCalls"] if "/decision/resolve" in c["url"])
        self.assertEqual(resolve_call["body"]["action"], "sinkhole")
        self.assertEqual(resolve_call["body"]["hash"], "phishdid12345678")

        self.assertEqual(self.out["cbAr"]["status"], "diantrekan-fleet")
        self.assertEqual(self.out["cbAr"]["command"], "!block-domain")
        self.assertEqual(self.out["cbAr"]["arg"], "login-fake.example.test")
        fleet_body = json.loads(self.out["cbArCalls"][0]["body"])
        self.assertEqual(fleet_body["action"], "sinkhole")
        self.assertEqual(fleet_body["target"], "login-fake.example.test")


if __name__ == "__main__":
    unittest.main(verbosity=2)
