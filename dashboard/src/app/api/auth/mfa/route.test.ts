import assert from "node:assert/strict";
import test from "node:test";
import {
  clearAllCachedEmailSessions,
  clearCachedEmailSession,
  createMfaChallengeToken,
  createMfaSessionCookieValue,
  isValidMfaSessionCookie,
  MFA_COOKIE_NAME,
  mfaSessionCookie,
  parseMfaChallengeToken,
  resolveAuthorizedSession,
  resolveSessionState,
} from "../../../../lib/session.ts";
import { POST as loginPost } from "../login/route.ts";
import { POST as mfaSetupPost } from "./setup/route.ts";
import { POST as mfaVerifyPost } from "./verify/route.ts";

const originalEnv = {
  DASHBOARD_LOGIN_TOKEN: process.env.DASHBOARD_LOGIN_TOKEN,
  DASHBOARD_ALLOWED_ORIGINS: process.env.DASHBOARD_ALLOWED_ORIGINS,
  FLEET_COMMAND_TOKEN: process.env.FLEET_COMMAND_TOKEN,
  ALLOW_UNVERIFIED_CF_HEADERS: process.env.ALLOW_UNVERIFIED_CF_HEADERS,
  ADMIN_EMAIL: process.env.ADMIN_EMAIL,
  CF_ACCESS_TEAM_DOMAIN: process.env.CF_ACCESS_TEAM_DOMAIN,
  CF_ACCESS_AUD: process.env.CF_ACCESS_AUD,
};

const validSecret = "mfa-test-secret-token-" + "z".repeat(32);

test.beforeEach(() => {
  process.env.DASHBOARD_LOGIN_TOKEN = validSecret;
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://dashboard.test";
  process.env.FLEET_COMMAND_TOKEN = "test-fleet-command-token-123456";
  delete process.env.CF_ACCESS_TEAM_DOMAIN;
  delete process.env.CF_ACCESS_AUD;
  clearCachedEmailSession("admin@example.com");
});

test.after(() => {
  for (const [key, value] of Object.entries(originalEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

test("MFA challenge token lifecycle and expiry", () => {
  const now = Date.now();
  const token = createMfaChallengeToken(
    validSecret,
    { username: "analyst1", role: "analyst", email: "analyst1@example.com", name: "Analyst 1" },
    now,
  );
  const parsed = parseMfaChallengeToken(token, validSecret, now + 60_000);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.user?.username, "analyst1");
  assert.equal(parsed.user?.role, "analyst");

  // Expired after 5 minutes
  const expired = parseMfaChallengeToken(token, validSecret, now + 6 * 60_000);
  assert.equal(expired.valid, false);
});

test("MFA session cookie binds to user identity", () => {
  const now = Date.now();
  const val = createMfaSessionCookieValue(validSecret, "Admin@Example.com", now);
  assert.equal(isValidMfaSessionCookie(val, validSecret, "admin@example.com", now + 10_000), true);
  assert.equal(isValidMfaSessionCookie(val, validSecret, "other@example.com", now + 10_000), false);
});

test("login with TOTP enabled returns mfa_required without issuing session cookie, then mfa/verify issues cookies", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.endsWith("/api/auth/login")) {
      return Response.json({
        success: true,
        mfa_required: true,
        user: {
          id: "usr_1",
          username: "ravi",
          role: "admin",
          email: "ravi@example.com",
          name: "Ravi",
          totp_enabled: true,
        },
      });
    }
    if (url.endsWith("/api/auth/mfa/verify")) {
      return Response.json({
        success: true,
        method: "totp",
        recovery_remaining: 8,
        user: {
          id: "usr_1",
          username: "ravi",
          role: "admin",
          email: "ravi@example.com",
          name: "Ravi",
          totp_enabled: true,
        },
      });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }) as typeof fetch;

  try {
    const loginReq = new Request("http://dashboard.test/api/auth/login", {
      method: "POST",
      headers: { "content-type": "application/json", origin: "http://dashboard.test" },
      body: JSON.stringify({ username: "ravi", password: "StrongPassword123!" }),
    });
    const loginRes = await loginPost(loginReq);
    assert.equal(loginRes.status, 200);
    assert.equal(loginRes.headers.get("set-cookie"), null);
    const loginBody = (await loginRes.json()) as {
      mfa_required?: boolean;
      mfa_token?: string;
    };
    assert.equal(loginBody.mfa_required, true);
    assert.ok(loginBody.mfa_token);

    const verifyReq = new Request("http://dashboard.test/api/auth/mfa/verify", {
      method: "POST",
      headers: { "content-type": "application/json", origin: "http://dashboard.test" },
      body: JSON.stringify({ mfa_token: loginBody.mfa_token, code: "123456" }),
    });
    const verifyRes = await mfaVerifyPost(verifyReq);
    assert.equal(verifyRes.status, 200);
    const setCookie = verifyRes.headers.get("set-cookie") ?? "";
    assert.match(setCookie, /soar_mfa=/);
    assert.match(setCookie, /soar_session=/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Cloudflare Access SSO enforces MFA challenge when totp_enabled=true until soar_mfa cookie is present", async () => {
  process.env.ALLOW_UNVERIFIED_CF_HEADERS = "true";
  process.env.ADMIN_EMAIL = "admin@example.com";

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/api/auth/mfa/status")) {
      return Response.json({ exists: true, totp_enabled: true, recovery_remaining: 8 });
    }
    if (url.includes("/api/users")) {
      return Response.json({ success: true });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }) as typeof fetch;

  try {
    const reqWithoutMfa = new Request("http://dashboard.test/api/fleet", {
      headers: { "cf-access-authenticated-user-email": "admin@example.com" },
    });
    const statePending = await resolveSessionState(reqWithoutMfa, validSecret);
    assert.equal(statePending.mfaPending, true);
    assert.equal(await resolveAuthorizedSession(reqWithoutMfa, validSecret), null);

    const mfaVal = createMfaSessionCookieValue(validSecret, "admin@example.com");
    const cookieHeader = mfaSessionCookie(mfaVal, false).split(";")[0];
    assert.ok(cookieHeader.startsWith(`${MFA_COOKIE_NAME}=`));

    const reqWithMfa = new Request("http://dashboard.test/api/fleet", {
      headers: {
        "cf-access-authenticated-user-email": "admin@example.com",
        cookie: cookieHeader,
      },
    });
    const stateOk = await resolveSessionState(reqWithMfa, validSecret);
    assert.equal(stateOk.mfaPending, false);
    const authorized = await resolveAuthorizedSession(reqWithMfa, validSecret);
    assert.equal(authorized?.username, "admin");
    assert.equal(authorized?.role, "admin");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Cloudflare Access MFA fails closed when DASHBOARD_LOGIN_TOKEN is missing or invalid", async () => {
  process.env.ALLOW_UNVERIFIED_CF_HEADERS = "true";
  process.env.ADMIN_EMAIL = "admin@example.com";
  clearAllCachedEmailSessions();

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/api/auth/mfa/status")) {
      return Response.json({ exists: true, totp_enabled: true, recovery_remaining: 8 });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }) as typeof fetch;

  try {
    const req = new Request("http://dashboard.test/api/fleet", {
      headers: { "cf-access-authenticated-user-email": "admin@example.com" },
    });
    const state = await resolveSessionState(req, "invalid-short-secret");
    assert.equal(state.mfaPending, true);
    assert.equal(await resolveAuthorizedSession(req, "invalid-short-secret"), null);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("MFA setup rate limits repeated failed disable attempts", async () => {
  process.env.ALLOW_UNVERIFIED_CF_HEADERS = "true";
  process.env.ADMIN_EMAIL = "admin@example.com";
  clearAllCachedEmailSessions();

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/api/auth/mfa/status")) {
      return Response.json({ exists: true, totp_enabled: false, recovery_remaining: 0 });
    }
    if (url.endsWith("/api/users")) {
      return Response.json({ success: true });
    }
    if (url.endsWith("/api/auth/mfa/setup")) {
      return Response.json({ error: "Invalid verification code" }, { status: 400 });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }) as typeof fetch;

  try {
    for (let i = 0; i < 10; i += 1) {
      const res = await mfaSetupPost(
        new Request("http://dashboard.test/api/auth/mfa/setup", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "http://dashboard.test",
            "cf-access-authenticated-user-email": "admin@example.com",
            "cf-connecting-ip": "198.51.100.77",
          },
          body: JSON.stringify({ action: "disable", code: "000000" }),
        }),
      );
      assert.equal(res.status, 400);
    }

    const blocked = await mfaSetupPost(
      new Request("http://dashboard.test/api/auth/mfa/setup", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "http://dashboard.test",
          "cf-access-authenticated-user-email": "admin@example.com",
          "cf-connecting-ip": "198.51.100.77",
        },
        body: JSON.stringify({ action: "disable", code: "000000" }),
      }),
    );
    assert.equal(blocked.status, 429);
    assert.ok(Number(blocked.headers.get("retry-after")) > 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Cloudflare Access fails closed when MFA status lookup fails and does not cache stale in-flight lookup", async () => {
  process.env.ALLOW_UNVERIFIED_CF_HEADERS = "true";
  process.env.ADMIN_EMAIL = "admin@example.com";
  clearAllCachedEmailSessions();

  const originalFetch = globalThis.fetch;
  let mode: "fail" | "stale_race" | "fresh" = "fail";
  const pendingResolvers: Array<() => void> = [];
  let lookupCount = 0;

  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/api/auth/mfa/status")) {
      if (mode === "fail") {
        return Response.json({ error: "backend down" }, { status: 500 });
      }
      lookupCount += 1;
      if (mode === "stale_race" && lookupCount === 1) {
        await new Promise<void>((resolve) => {
          pendingResolvers.push(resolve);
        });
        return Response.json({ exists: true, totp_enabled: false, recovery_remaining: 0 });
      }
      return Response.json({ exists: true, totp_enabled: true, recovery_remaining: 8 });
    }
    if (url.endsWith("/api/users")) {
      return Response.json({ success: true });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }) as typeof fetch;

  try {
    // 1. Backend MFA status error -> fail closed
    const reqFail = new Request("http://dashboard.test/api/fleet", {
      headers: { "cf-access-authenticated-user-email": "admin@example.com" },
    });
    const failedState = await resolveSessionState(reqFail, validSecret);
    assert.equal(failedState.user, null);
    assert.equal(failedState.authSource, null);

    // 2. Stale in-flight lookup invalidated mid-flight must not poison cache
    mode = "stale_race";
    const slowPromise = resolveSessionState(reqFail, validSecret);
    // Allow fetch to start and suspend before invalidating
    await new Promise((r) => setTimeout(r, 15));
    clearCachedEmailSession("admin@example.com");
    mode = "fresh";
    pendingResolvers.shift()?.();
    await slowPromise;

    const freshState = await resolveSessionState(reqFail, validSecret);
    assert.equal(freshState.mfaPending, true);
    assert.equal(freshState.user?.totpEnabled, true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("disabling MFA clears soar_mfa and soar_mfa_challenge cookies and invalidates cached session", async () => {
  const testEmail = "mfa-disable-admin@example.com";
  const prevAdminEmail = process.env.ADMIN_EMAIL;
  process.env.ALLOW_UNVERIFIED_CF_HEADERS = "true";
  process.env.ADMIN_EMAIL = testEmail;
  clearAllCachedEmailSessions();

  let totpEnabled = true;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/api/auth/mfa/status")) {
      return Response.json({ exists: true, totp_enabled: totpEnabled, recovery_remaining: totpEnabled ? 8 : 0 });
    }
    if (url.endsWith("/api/users")) {
      return Response.json({ success: true });
    }
    if (url.endsWith("/api/auth/mfa/setup")) {
      totpEnabled = false;
      return Response.json({ success: true, totp_enabled: false });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }) as typeof fetch;

  try {
    const mfaVal = createMfaSessionCookieValue(validSecret, testEmail);
    const cookieHeader = mfaSessionCookie(mfaVal, false).split(";")[0];

    const res = await mfaSetupPost(
      new Request("http://dashboard.test/api/auth/mfa/setup", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "http://dashboard.test",
          "cf-access-authenticated-user-email": testEmail,
          cookie: cookieHeader,
        },
        body: JSON.stringify({ action: "disable", code: "123456" }),
      }),
    );
    assert.equal(res.status, 200);
    const setCookies = res.headers.getSetCookie();
    assert.ok(setCookies.some((c) => c.startsWith(`${MFA_COOKIE_NAME}=`) && c.includes("Max-Age=0")));
    assert.ok(setCookies.some((c) => c.startsWith("soar_mfa_challenge=") && c.includes("Max-Age=0")));

    // Cached session must be invalidated so subsequent lookup reflects totp_enabled=false without needing soar_mfa
    const nextState = await resolveSessionState(
      new Request("http://dashboard.test/api/fleet", {
        headers: { "cf-access-authenticated-user-email": testEmail },
      }),
      validSecret,
    );
    assert.equal(nextState.mfaPending, false);
    assert.equal(nextState.user?.totpEnabled, false);
  } finally {
    globalThis.fetch = originalFetch;
    if (prevAdminEmail === undefined) delete process.env.ADMIN_EMAIL;
    else process.env.ADMIN_EMAIL = prevAdminEmail;
  }
});
