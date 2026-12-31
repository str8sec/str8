import assert from "node:assert/strict";
import test from "node:test";
import { SESSION_COOKIE_NAME, parseSession } from "../../../../lib/session.ts";
import {
  GET,
  resetConsumedHandoffJtis,
  signCloudHandoffToken,
} from "./route.ts";

const HANDOFF_SECRET = "handoff-test-secret-" + "h".repeat(32);
const LOGIN_SECRET = "login-test-secret-" + "l".repeat(32);

const originalEnv = {
  STR8_CLOUD_HANDOFF_SECRET: process.env.STR8_CLOUD_HANDOFF_SECRET,
  DASHBOARD_LOGIN_TOKEN: process.env.DASHBOARD_LOGIN_TOKEN,
  PUBLIC_SOAR_URL: process.env.PUBLIC_SOAR_URL,
};

test.beforeEach(() => {
  resetConsumedHandoffJtis();
  process.env.STR8_CLOUD_HANDOFF_SECRET = HANDOFF_SECRET;
  process.env.DASHBOARD_LOGIN_TOKEN = LOGIN_SECRET;
  process.env.PUBLIC_SOAR_URL = "https://acme.str8sec.id";
});

test.after(() => {
  for (const [k, v] of Object.entries(originalEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

test("returns 404 when STR8_CLOUD_HANDOFF_SECRET is unset", async () => {
  delete process.env.STR8_CLOUD_HANDOFF_SECRET;
  const req = new Request("https://acme.str8sec.id/api/auth/cloud-handoff?token=abc");
  const res = await GET(req);
  assert.equal(res.status, 404);
});

test("valid token sets soar_session cookie, redirects to /, and blocks replay", async () => {
  const now = Math.floor(Date.now() / 1000);
  const token = signCloudHandoffToken(
    {
      jti: "jti-valid-0001",
      email: "owner@acme.example",
      name: "Acme Owner",
      host: "acme.str8sec.id",
      iat: now,
      exp: now + 60,
    },
    HANDOFF_SECRET,
  );

  const req = new Request(`https://acme.str8sec.id/api/auth/cloud-handoff?token=${encodeURIComponent(token)}`);
  const res = await GET(req);
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("Location"), "/");
  assert.equal(res.headers.get("Cache-Control"), "no-store");

  const setCookie = res.headers.get("Set-Cookie") ?? "";
  assert.ok(setCookie.startsWith(`${SESSION_COOKIE_NAME}=`));
  const cookieVal = setCookie.split(";")[0].slice(SESSION_COOKIE_NAME.length + 1);
  const parsed = parseSession(cookieVal, LOGIN_SECRET);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.user?.email, "owner@acme.example");
  assert.equal(parsed.user?.role, "admin");

  const replayRes = await GET(req);
  assert.equal(replayRes.status, 401);
});

test("rejects expired, tampered, and wrong-host tokens", async () => {
  const now = Math.floor(Date.now() / 1000);

  const expired = signCloudHandoffToken(
    {
      jti: "jti-expired-01",
      email: "owner@acme.example",
      host: "acme.str8sec.id",
      iat: now - 90,
      exp: now - 10,
    },
    HANDOFF_SECRET,
  );
  assert.equal(
    (await GET(new Request(`https://acme.str8sec.id/api/auth/cloud-handoff?token=${expired}`))).status,
    401,
  );

  const wrongHost = signCloudHandoffToken(
    {
      jti: "jti-wronghost-01",
      email: "owner@acme.example",
      host: "other.str8sec.id",
      iat: now,
      exp: now + 60,
    },
    HANDOFF_SECRET,
  );
  assert.equal(
    (await GET(new Request(`https://acme.str8sec.id/api/auth/cloud-handoff?token=${wrongHost}`))).status,
    401,
  );

  const valid = signCloudHandoffToken(
    {
      jti: "jti-tampered-01",
      email: "owner@acme.example",
      host: "acme.str8sec.id",
      iat: now,
      exp: now + 60,
    },
    HANDOFF_SECRET,
  );
  const tampered = valid.slice(0, -1) + (valid.endsWith("a") ? "b" : "a");
  assert.equal(
    (await GET(new Request(`https://acme.str8sec.id/api/auth/cloud-handoff?token=${tampered}`))).status,
    401,
  );
});
