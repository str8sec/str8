import assert from "node:assert/strict";
import test from "node:test";
import {
  clearAllCachedEmailSessions,
  MFA_CHALLENGE_COOKIE_NAME,
  parseSession,
  resolveAuthorizedSession,
  resolveSessionState,
  SESSION_COOKIE_NAME,
} from "../../../../lib/session.ts";
import { POST as mfaVerifyPost } from "../mfa/verify/route.ts";
import {
  GET,
  resetConsumedHandoffJtis,
  signCloudHandoffToken,
} from "./route.ts";

const HANDOFF_SECRET = "handoff-test-secret-" + "h".repeat(32);
const LOGIN_SECRET = "login-test-secret-" + "l".repeat(32);
const FLEET_TOKEN = "fleet-test-command-token-123456";

const originalEnv = {
  STR8_CLOUD_HANDOFF_SECRET: process.env.STR8_CLOUD_HANDOFF_SECRET,
  DASHBOARD_LOGIN_TOKEN: process.env.DASHBOARD_LOGIN_TOKEN,
  DASHBOARD_ALLOWED_ORIGINS: process.env.DASHBOARD_ALLOWED_ORIGINS,
  FLEET_COMMAND_TOKEN: process.env.FLEET_COMMAND_TOKEN,
  PUBLIC_SOAR_URL: process.env.PUBLIC_SOAR_URL,
};

test.beforeEach(() => {
  resetConsumedHandoffJtis();
  clearAllCachedEmailSessions();
  process.env.STR8_CLOUD_HANDOFF_SECRET = HANDOFF_SECRET;
  process.env.DASHBOARD_LOGIN_TOKEN = LOGIN_SECRET;
  process.env.DASHBOARD_ALLOWED_ORIGINS = "https://acme.str8sec.id";
  process.env.FLEET_COMMAND_TOKEN = FLEET_TOKEN;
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

test("valid token looks up local user, uses real role/tokenVersion, redirects to /, and blocks replay", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/api/users/lookup")) {
      return Response.json({
        user: {
          username: "acme_analyst",
          role: "analyst",
          email: "owner@acme.example",
          name: "Acme Analyst",
          active: true,
          totp_enabled: false,
          token_version: 4,
        },
      });
    }
    if (url.endsWith("/api/users")) {
      return Response.json({ success: true });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }) as typeof fetch;

  try {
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

    const cookies = res.headers.getSetCookie();
    const sessionHeader = cookies.find((c) => c.startsWith(`${SESSION_COOKIE_NAME}=`)) ?? "";
    assert.ok(sessionHeader);
    const cookieVal = sessionHeader.split(";")[0].slice(SESSION_COOKIE_NAME.length + 1);
    const parsed = parseSession(cookieVal, LOGIN_SECRET);
    assert.equal(parsed.valid, true);
    assert.equal(parsed.user?.username, "acme_analyst");
    assert.equal(parsed.user?.email, "owner@acme.example");
    assert.equal(parsed.user?.role, "analyst");
    assert.equal(parsed.user?.tokenVersion, 4);

    const replayRes = await GET(req);
    assert.equal(replayRes.status, 401);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("enforces TOTP MFA challenge when local account has totp_enabled=true", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/api/users/lookup")) {
      return Response.json({
        user: {
          username: "sec_admin",
          role: "admin",
          email: "sec@acme.example",
          name: "Sec Admin",
          active: true,
          totp_enabled: true,
          token_version: 2,
        },
      });
    }
    if (url.endsWith("/api/auth/mfa/verify")) {
      return Response.json({
        success: true,
        method: "totp",
        user: {
          username: "sec_admin",
          role: "admin",
          email: "sec@acme.example",
          name: "Sec Admin",
          token_version: 2,
        },
      });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }) as typeof fetch;

  try {
    const now = Math.floor(Date.now() / 1000);
    const token = signCloudHandoffToken(
      {
        jti: "jti-mfa-0001",
        email: "sec@acme.example",
        host: "acme.str8sec.id",
        iat: now,
        exp: now + 60,
      },
      HANDOFF_SECRET,
    );

    const res = await GET(
      new Request(`https://acme.str8sec.id/api/auth/cloud-handoff?token=${encodeURIComponent(token)}`),
    );
    assert.equal(res.status, 302);
    assert.equal(res.headers.get("Location"), "/");

    const cookies = res.headers.getSetCookie();
    const challengeHeader = cookies.find((c) => c.startsWith(`${MFA_CHALLENGE_COOKIE_NAME}=`)) ?? "";
    assert.ok(challengeHeader, "must issue soar_mfa_challenge cookie");
    const sessionHeader = cookies.find((c) => c.startsWith(`${SESSION_COOKIE_NAME}=`)) ?? "";
    assert.match(sessionHeader, /Max-Age=0/, "must not issue an active session cookie before MFA");

    const challengeCookiePair = challengeHeader.split(";")[0];
    const pendingReq = new Request("https://acme.str8sec.id/api/fleet", {
      headers: { cookie: challengeCookiePair },
    });
    const pendingState = await resolveSessionState(pendingReq, LOGIN_SECRET);
    assert.equal(pendingState.mfaPending, true);
    assert.equal(pendingState.user?.username, "sec_admin");
    assert.equal(await resolveAuthorizedSession(pendingReq, LOGIN_SECRET), null);

    const verifyRes = await mfaVerifyPost(
      new Request("https://acme.str8sec.id/api/auth/mfa/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://acme.str8sec.id",
          cookie: challengeCookiePair,
        },
        body: JSON.stringify({ code: "123456" }),
      }),
    );
    assert.equal(verifyRes.status, 200);
    const verifyCookies = verifyRes.headers.getSetCookie();
    assert.ok(verifyCookies.some((c) => c.startsWith(`${SESSION_COOKIE_NAME}=`) && !c.includes("Max-Age=0")));
    assert.ok(verifyCookies.some((c) => c.startsWith(`${MFA_CHALLENGE_COOKIE_NAME}=`) && c.includes("Max-Age=0")));
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("rejects unknown or inactive local users with 403", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/api/users/lookup")) {
      return Response.json({ user: null });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }) as typeof fetch;

  try {
    const now = Math.floor(Date.now() / 1000);
    const token = signCloudHandoffToken(
      {
        jti: "jti-unknown-01",
        email: "stranger@acme.example",
        host: "acme.str8sec.id",
        iat: now,
        exp: now + 60,
      },
      HANDOFF_SECRET,
    );
    const res = await GET(
      new Request(`https://acme.str8sec.id/api/auth/cloud-handoff?token=${encodeURIComponent(token)}`),
    );
    assert.equal(res.status, 403);
    assert.equal(res.headers.get("Set-Cookie"), null);
  } finally {
    globalThis.fetch = originalFetch;
  }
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
