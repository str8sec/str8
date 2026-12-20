import assert from "node:assert/strict";
import { createSign, generateKeyPairSync, type JsonWebKey } from "node:crypto";
import test from "node:test";
import {
  clearAllCachedEmailSessions,
  clearCachedUserSession,
  createSessionToken,
  isValidSession,
  parseSession,
  getAuthorizedSession,
  resolveAuthorizedSession,
  verifyCloudflareAccessJwt,
} from "../../../lib/session.ts";
import { clientIpFromCf, originAllowed } from "../../../lib/requestGuard.ts";
import type { SessionUser } from "../../../lib/session.ts";

const secret = "testing-rbac-secret-token-" + "x".repeat(32);

test("RBAC session token generation, parsing, and unverified CF header rejection", async () => {
  const legacyToken = createSessionToken(secret);
  assert.equal(isValidSession(legacyToken, secret), true);
  const legacyParsed = parseSession(legacyToken, secret);
  assert.equal(legacyParsed.valid, true);
  assert.equal(legacyParsed.user?.role, "admin");

  const analystUser: SessionUser = {
    username: "analyst1",
    role: "analyst",
    email: "analyst1@soar.local",
    name: "Tier 2 Responder",
  };
  const analystToken = createSessionToken(secret, analystUser);
  assert.equal(isValidSession(analystToken, secret), true);
  const analystParsed = parseSession(analystToken, secret);
  assert.equal(analystParsed.valid, true);
  assert.equal(analystParsed.user?.username, "analyst1");
  assert.equal(analystParsed.user?.role, "analyst");

  const viewerUser: SessionUser = {
    username: "auditor1",
    role: "viewer",
    name: "SOC Auditor",
  };
  const viewerToken = createSessionToken(secret, viewerUser);
  assert.equal(isValidSession(viewerToken, secret), true);

  // Tampered token payload
  const [expires, , sig] = viewerToken.split(".");
  const tamperedPayload = Buffer.from(
    JSON.stringify({ username: "hacker", role: "admin" }),
  ).toString("base64url");
  const tamperedToken = `${expires}.${tamperedPayload}.${sig}`;
  assert.equal(isValidSession(tamperedToken, secret), false);

  // Expired token
  const pastTime = Date.now() - 10 * 60 * 60 * 1000;
  const expiredToken = createSessionToken(secret, viewerUser, pastTime);
  assert.equal(isValidSession(expiredToken, secret), false);

  // Cookie session authorized
  const req = new Request("http://localhost:3000/api/commands", {
    headers: { cookie: `soar_session=${analystToken}; other=value` },
  });
  const authorized = getAuthorizedSession(req, secret);
  assert.equal(authorized?.username, "analyst1");
  assert.equal(authorized?.role, "analyst");

  // Raw cf-access-authenticated-user-email TANPA JWT harus DITOLAK (anti header spoofing)
  delete process.env.ALLOW_UNVERIFIED_CF_HEADERS;
  delete process.env.CF_ACCESS_TEAM_DOMAIN;
  delete process.env.CF_ACCESS_AUD;
  process.env.ADMIN_EMAIL = "admin@example.com";
  const spoofReq = new Request("http://localhost:3000/api/commands", {
    headers: { "cf-access-authenticated-user-email": "admin@example.com" },
  });
  assert.equal(await resolveAuthorizedSession(spoofReq, secret), null);
  assert.equal(getAuthorizedSession(spoofReq, secret), null);
});

test("Cloudflare Access JWT RS256 signature, audience, and expiry verification", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...(publicKey.export({ format: "jwk" }) as JsonWebKey), kid: "kid-test-1" };

  function signJwt(payloadObj: Record<string, unknown>, kid = "kid-test-1"): string {
    const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT", kid })).toString("base64url");
    const payload = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
    const signer = createSign("RSA-SHA256");
    signer.update(`${header}.${payload}`);
    signer.end();
    const signature = signer.sign(privateKey).toString("base64url");
    return `${header}.${payload}.${signature}`;
  }

  const now = Date.now();
  const validJwt = signJwt({
    aud: ["aud-soar-123"],
    email: "admin@example.com",
    exp: Math.floor(now / 1000) + 3600,
  });

  const okRes = await verifyCloudflareAccessJwt(validJwt, "team.cloudflareaccess.com", "aud-soar-123", now, [jwk]);
  assert.equal(okRes.valid, true);
  assert.equal(okRes.email, "admin@example.com");

  // Wrong AUD rejected
  const badAud = await verifyCloudflareAccessJwt(validJwt, "team.cloudflareaccess.com", "wrong-aud", now, [jwk]);
  assert.equal(badAud.valid, false);

  // Expired JWT rejected
  const expiredJwt = signJwt({
    aud: ["aud-soar-123"],
    email: "admin@example.com",
    exp: Math.floor(now / 1000) - 10,
  });
  const expRes = await verifyCloudflareAccessJwt(expiredJwt, "team.cloudflareaccess.com", "aud-soar-123", now, [jwk]);
  assert.equal(expRes.valid, false);
});

test("WS6 proxy routes enforce authentication, RBAC viewer restrictions, and CSRF origin checks", async () => {
  const { GET: getAudit } = await import("../audit/route.ts");
  const { POST: postTriage } = await import("../triage/route.ts");
  const { POST: postHitl } = await import("../hitl/route.ts");
  const { POST: postEnroll } = await import("../enroll/route.ts");

  process.env.DASHBOARD_LOGIN_TOKEN = secret;
  process.env.FLEET_COMMAND_TOKEN = "cmd-" + "k".repeat(48);
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://localhost:3000";

  const viewerToken = createSessionToken(secret, {
    username: "viewer1",
    role: "viewer",
    email: "viewer1@soar.local",
  });
  const analystToken = createSessionToken(secret, {
    username: "analyst1",
    role: "analyst",
    email: "analyst1@soar.local",
  });

  // 1. Unauthenticated audit GET -> 401
  const unauthAudit = await getAudit(new Request("http://localhost:3000/api/audit"));
  assert.equal(unauthAudit.status, 401);

  // 2. Viewer audit GET -> 403
  const viewerAudit = await getAudit(
    new Request("http://localhost:3000/api/audit", {
      headers: { cookie: `soar_session=${viewerToken}` },
    }),
  );
  assert.equal(viewerAudit.status, 403);

  // 3. Viewer triage POST -> 403
  const viewerTriage = await postTriage(
    new Request("http://localhost:3000/api/triage", {
      method: "POST",
      headers: {
        origin: "http://localhost:3000",
        "content-type": "application/json",
        cookie: `soar_session=${viewerToken}`,
      },
      body: JSON.stringify({ event_key: "evt1", status: "resolved" }),
    }),
  );
  assert.equal(viewerTriage.status, 403);

  // 4. Viewer HITL resolve POST -> 403
  const viewerHitl = await postHitl(
    new Request("http://localhost:3000/api/hitl", {
      method: "POST",
      headers: {
        origin: "http://localhost:3000",
        "content-type": "application/json",
        cookie: `soar_session=${viewerToken}`,
      },
      body: JSON.stringify({ did: "did1", action: "quarantine" }),
    }),
  );
  assert.equal(viewerHitl.status, 403);

  // 5. Analyst enroll rotate POST -> 403 (admin only)
  const analystRotate = await postEnroll(
    new Request("http://localhost:3000/api/enroll", {
      method: "POST",
      headers: {
        origin: "http://localhost:3000",
        "content-type": "application/json",
        cookie: `soar_session=${analystToken}`,
      },
      body: JSON.stringify({ action: "rotate", agent_id: "009" }),
    }),
  );
  assert.equal(analystRotate.status, 403);
});

test("SA-09: cookie session with tokenVersion revalidates active=1 and token_version against SQLite", async () => {
  const originalFetch = globalThis.fetch;
  const prevCommandToken = process.env.FLEET_COMMAND_TOKEN;
  process.env.FLEET_COMMAND_TOKEN = "cmd-" + "v".repeat(48);
  clearAllCachedEmailSessions();

  let dbUser: Record<string, unknown> | null = {
    id: "usr_rv",
    username: "reval1",
    role: "analyst",
    email: "reval1@example.com",
    name: "Reval User",
    active: true,
    totp_enabled: false,
    token_version: 1,
  };

  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/api/users/lookup?username=reval1")) {
      return Response.json({ user: dbUser });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }) as typeof fetch;

  try {
    const v1Cookie = createSessionToken(secret, {
      username: "reval1",
      role: "analyst",
      email: "reval1@example.com",
      tokenVersion: 1,
    });
    const req = new Request("http://localhost:3000/api/fleet", {
      headers: { cookie: `soar_session=${v1Cookie}` },
    });

    const okUser = await resolveAuthorizedSession(req, secret);
    assert.equal(okUser?.username, "reval1");
    assert.equal(okUser?.role, "analyst");
    assert.equal(okUser?.tokenVersion, 1);

    // Role / token_version berubah dan cache diinvalidasi -> cookie v1 ditolak
    dbUser = { ...dbUser, role: "viewer", token_version: 2 };
    clearCachedUserSession({ username: "reval1", email: "reval1@example.com" });
    assert.equal(await resolveAuthorizedSession(req, secret), null);

    // Cookie v2 yang baru diizinkan dengan role terbaru
    const v2Cookie = createSessionToken(secret, {
      username: "reval1",
      role: "viewer",
      email: "reval1@example.com",
      tokenVersion: 2,
    });
    const reqV2 = new Request("http://localhost:3000/api/fleet", {
      headers: { cookie: `soar_session=${v2Cookie}` },
    });
    const okV2 = await resolveAuthorizedSession(reqV2, secret);
    assert.equal(okV2?.role, "viewer");

    // Akun dihapus / nonaktif -> ditolak setelah invalidasi
    dbUser = null;
    clearAllCachedEmailSessions();
    assert.equal(await resolveAuthorizedSession(reqV2, secret), null);
  } finally {
    globalThis.fetch = originalFetch;
    clearAllCachedEmailSessions();
    if (prevCommandToken === undefined) delete process.env.FLEET_COMMAND_TOKEN;
    else process.env.FLEET_COMMAND_TOKEN = prevCommandToken;
  }
});

test("SA-10: originAllowed rejects spoofed X-Forwarded-Host when allowlist configured and clientIpFromCf respects trusted proxy flag", () => {
  const prevOrigins = process.env.DASHBOARD_ALLOWED_ORIGINS;
  const prevTrust = process.env.TRUST_PROXY_IP_HEADERS;
  try {
    process.env.DASHBOARD_ALLOWED_ORIGINS = "https://soar.raviarnan.dev";
    const spoofed = new Request("http://127.0.0.1:3000/api/users", {
      method: "POST",
      headers: {
        origin: "https://evil.example",
        host: "evil.example",
        "x-forwarded-host": "evil.example",
      },
    });
    assert.equal(originAllowed(spoofed), false);

    const allowed = new Request("http://127.0.0.1:3000/api/users", {
      method: "POST",
      headers: { origin: "https://soar.raviarnan.dev" },
    });
    assert.equal(originAllowed(allowed), true);

    delete process.env.TRUST_PROXY_IP_HEADERS;
    delete process.env.CF_ACCESS_AUD;
    delete process.env.TRUST_CF_HEADERS;
    const untrustedXff = new Request("http://127.0.0.1:3000/api/auth/login", {
      headers: { "x-forwarded-for": "203.0.113.9", "x-real-ip": "203.0.113.8" },
    });
    assert.equal(clientIpFromCf(untrustedXff), "local-client");

    const untrustedCf = new Request("http://127.0.0.1:3000/api/auth/login", {
      headers: { "cf-connecting-ip": "198.51.100.44" },
    });
    assert.equal(clientIpFromCf(untrustedCf), "local-client");

    process.env.TRUST_CF_HEADERS = "true";
    assert.equal(clientIpFromCf(untrustedCf), "198.51.100.44");
    delete process.env.TRUST_CF_HEADERS;

    process.env.TRUST_PROXY_IP_HEADERS = "true";
    assert.equal(clientIpFromCf(untrustedXff), "203.0.113.8");
    assert.equal(clientIpFromCf(untrustedCf), "198.51.100.44");
  } finally {
    if (prevOrigins === undefined) delete process.env.DASHBOARD_ALLOWED_ORIGINS;
    else process.env.DASHBOARD_ALLOWED_ORIGINS = prevOrigins;
    if (prevTrust === undefined) delete process.env.TRUST_PROXY_IP_HEADERS;
    else process.env.TRUST_PROXY_IP_HEADERS = prevTrust;
    delete process.env.TRUST_CF_HEADERS;
  }
});

test("Hardening Track 1B: M2M Bearer, users action allowlist, vt-cache lookup, and public config redaction", async () => {
  const { GET: getConfigPublic } = await import("../config/public/route.ts");
  const { POST: postUsers } = await import("../users/route.ts");
  const { GET: getFleet } = await import("../fleet/route.ts");
  const { GET: getInv, POST: postInv } = await import("../investigations/route.ts");
  const { POST: postVtLookup } = await import("../vt-cache/lookup/route.ts");

  const originalFetch = globalThis.fetch;
  process.env.DASHBOARD_LOGIN_TOKEN = secret;
  process.env.FLEET_COMMAND_TOKEN = "cmd-" + "m".repeat(48);
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://localhost:3000";
  process.env.PUBLIC_SOAR_URL = "https://soar.example.com/";
  process.env.PUBLIC_ENROLL_URL = "https://enroll.example.com/";
  process.env.WAZUH_MANAGER_HOST = "10.0.0.99";
  process.env.ADMIN_EMAIL = "secret-admin@example.com";

  try {
    // 1. /api/config/public omits wazuhManagerHost & adminEmailMasked
    const pubRes = await getConfigPublic();
    const pubBody = (await pubRes.json()) as Record<string, unknown>;
    assert.deepEqual(pubBody, {
      publicSoarUrl: "https://soar.example.com",
      publicEnrollUrl: "https://enroll.example.com",
    });

    // 2. /api/users blocks touch_login with 400 and overrides actor from session
    const adminToken = createSessionToken(secret, {
      username: "admin1",
      role: "admin",
      email: "admin1@soar.local",
    });
    const blockedAction = await postUsers(
      new Request("http://localhost:3000/api/users", {
        method: "POST",
        headers: {
          origin: "http://localhost:3000",
          "content-type": "application/json",
          cookie: `soar_session=${adminToken}`,
        },
        body: JSON.stringify({ action: "touch_login", username: "admin1" }),
      }),
    );
    assert.equal(blockedAction.status, 400);

    let forwardedUserBody: Record<string, unknown> = {};
    let receivedM2mAuth = "";
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      receivedM2mAuth = (init?.headers as Record<string, string>)?.Authorization ?? "";
      if (url.endsWith("/api/users")) {
        forwardedUserBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return Response.json({ success: true });
      }
      if (url.includes("/api/fleet")) {
        return Response.json({ agents: [] });
      }
      if (url.includes("/api/investigations")) {
        return Response.json({ success: true, investigations: [] });
      }
      if (url.endsWith("/api/vt-cache/lookup")) {
        return Response.json({ hit: false, hash: "a".repeat(64) });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    }) as typeof fetch;

    const okUserCreate = await postUsers(
      new Request("http://localhost:3000/api/users", {
        method: "POST",
        headers: {
          origin: "http://localhost:3000",
          "content-type": "application/json",
          cookie: `soar_session=${adminToken}`,
        },
        body: JSON.stringify({ action: "create", username: "u2", actor: "spoofed" }),
      }),
    );
    assert.equal(okUserCreate.status, 200);
    assert.equal(forwardedUserBody.actor, "admin1@soar.local");

    // 3. M2M Bearer works on /api/fleet GET, /api/investigations GET/POST, /api/vt-cache/lookup POST
    const fleetM2m = await getFleet(
      new Request("http://localhost:3000/api/fleet", {
        headers: { authorization: "Bearer soar_live_fleet_key_999" },
      }),
    );
    assert.equal(fleetM2m.status, 200);
    assert.equal(receivedM2mAuth, "Bearer soar_live_fleet_key_999");

    const invGetM2m = await getInv(
      new Request("http://localhost:3000/api/investigations", {
        headers: { "x-api-key": "soar_live_inv_read_key" },
      }),
    );
    assert.equal(invGetM2m.status, 200);
    assert.equal(receivedM2mAuth, "Bearer soar_live_inv_read_key");

    const invPostM2m = await postInv(
      new Request("http://localhost:3000/api/investigations", {
        method: "POST",
        headers: {
          authorization: "Bearer soar_live_inv_write_key",
          "content-type": "application/json",
        },
        body: JSON.stringify({ title: "AI triage" }),
      }),
    );
    assert.equal(invPostM2m.status, 200);
    assert.equal(receivedM2mAuth, "Bearer soar_live_inv_write_key");

    const vtM2m = await postVtLookup(
      new Request("http://localhost:3000/api/vt-cache/lookup", {
        method: "POST",
        headers: {
          authorization: "Bearer soar_live_vt_key",
          "content-type": "application/json",
        },
        body: JSON.stringify({ hash: "a".repeat(64) }),
      }),
    );
    assert.equal(vtM2m.status, 200);
    assert.equal(receivedM2mAuth, "Bearer soar_live_vt_key");
  } finally {
    globalThis.fetch = originalFetch;
  }
});
