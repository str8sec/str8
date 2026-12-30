import assert from "node:assert/strict";
import test from "node:test";
import { createSessionToken } from "../../../lib/session.ts";
import { GET, POST } from "./route.ts";

const originalFetch = globalThis.fetch;
const originalToken = process.env.FLEET_COMMAND_TOKEN;
const originalFleetUrl = process.env.FLEET_API_URL;
const originalOrigins = process.env.DASHBOARD_ALLOWED_ORIGINS;
const originalLoginToken = process.env.DASHBOARD_LOGIN_TOKEN;
const loginToken = "server-login-" + "a".repeat(32);
const sessionCookie = createSessionToken(loginToken);
process.env.DASHBOARD_LOGIN_TOKEN = loginToken;

test.after(() => {
  globalThis.fetch = originalFetch;
  process.env.FLEET_COMMAND_TOKEN = originalToken;
  process.env.FLEET_API_URL = originalFleetUrl;
  process.env.DASHBOARD_ALLOWED_ORIGINS = originalOrigins;
  if (originalLoginToken === undefined) {
    delete process.env.DASHBOARD_LOGIN_TOKEN;
  } else {
    process.env.DASHBOARD_LOGIN_TOKEN = originalLoginToken;
  }
});

test("returns 503 when server command credentials are missing", { concurrency: false }, async () => {
  delete process.env.FLEET_COMMAND_TOKEN;
  process.env.FLEET_API_URL = "http://fleet.test";
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://dashboard.test";
  const request = new Request("http://dashboard.test/api/commands", {
    method: "POST",
    headers: {
      cookie: `soar_session=${sessionCookie}`,
      "content-type": "application/json",
      origin: "http://dashboard.test",
    },
    body: JSON.stringify({ agent_id: "009", action: "scan", target: "/home/ravi/Downloads" }),
  });

  const response = await POST(request);

  assert.equal(response.status, 503);
});

test("forwards only a server-side bearer token and authenticated session actor", { concurrency: false }, async () => {
  process.env.FLEET_COMMAND_TOKEN = "server-token";
  process.env.FLEET_API_URL = "http://fleet.test";
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://dashboard.test";
  let receivedUrl = "";
  let receivedInit: RequestInit | undefined;
  globalThis.fetch = async (input, init) => {
    receivedUrl = String(input);
    receivedInit = init;
    return new Response(JSON.stringify({ status: "queued" }), { status: 200 });
  };
  const request = new Request("http://dashboard.test/api/commands", {
    method: "POST",
    headers: {
      authorization: "Bearer client-token",
      cookie: `soar_session=${sessionCookie}`,
      "content-type": "application/json",
      origin: "http://dashboard.test",
    },
    body: JSON.stringify({
      agent_id: "009",
      action: "quarantine",
      target: "/home/ravi/Downloads/eicar.com",
      by: "forged-client",
    }),
  });

  const response = await POST(request);
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.deepEqual(body, { status: "queued" });
  assert.equal(receivedUrl, "http://fleet.test/api/commands");
  assert.equal((receivedInit?.headers as Record<string, string>).Authorization, "Bearer server-token");
  assert.deepEqual(JSON.parse(String(receivedInit?.body)), {
    agent_id: "009",
    action: "quarantine",
    target: "/home/ravi/Downloads/eicar.com",
    by: "master_admin",
  });
});

test("rejects a command request without an authenticated identity", { concurrency: false }, async () => {
  process.env.FLEET_COMMAND_TOKEN = "server-token";
  process.env.FLEET_API_URL = "http://fleet.test";
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://dashboard.test";
  const request = new Request("http://dashboard.test/api/commands", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: "http://dashboard.test",
    },
    body: JSON.stringify({ agent_id: "009", action: "scan", target: "/home/ravi/Downloads" }),
  });

  const response = await POST(request);

  assert.equal(response.status, 401);
});

test("rejects a command request without an authenticated browser origin", { concurrency: false }, async () => {
  process.env.FLEET_COMMAND_TOKEN = "server-token";
  process.env.FLEET_API_URL = "http://fleet.test";
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://dashboard.test";
  const request = new Request("http://dashboard.test/api/commands", {
    method: "POST",
    headers: {
      cookie: `soar_session=${sessionCookie}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ agent_id: "009", action: "scan", target: "/home/ravi/Downloads" }),
  });

  const response = await POST(request);

  assert.equal(response.status, 403);
});

test("rejects a request from an unconfigured origin", { concurrency: false }, async () => {
  process.env.FLEET_COMMAND_TOKEN = "server-token";
  process.env.FLEET_API_URL = "http://fleet.test";
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://dashboard.test";
  const request = new Request("http://dashboard.test/api/commands", {
    method: "POST",
    headers: {
      cookie: `soar_session=${sessionCookie}`,
      "content-type": "application/json",
      origin: "https://evil.example",
    },
    body: JSON.stringify({ agent_id: "009", action: "scan", target: "/home/ravi/Downloads" }),
  });

  const response = await POST(request);

  assert.equal(response.status, 403);
});

test("maps an upstream rejection to a generic gateway error", { concurrency: false }, async () => {
  process.env.FLEET_COMMAND_TOKEN = "server-token";
  process.env.FLEET_API_URL = "http://fleet.test";
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://dashboard.test";
  globalThis.fetch = async () =>
    new Response(JSON.stringify({ error: "internal detail" }), { status: 500 });
  const request = new Request("http://dashboard.test/api/commands", {
    method: "POST",
    headers: {
      cookie: `soar_session=${sessionCookie}`,
      "content-type": "application/json",
      origin: "http://dashboard.test",
    },
    body: JSON.stringify({ agent_id: "009", action: "scan", target: "/home/ravi/Downloads" }),
  });

  const response = await POST(request);
  const body = await response.json();

  assert.equal(response.status, 502);
  assert.deepEqual(body, { error: "the fleet monitor rejected the command" });
});

test("GET proxies agent command polling with agent bearer token", { concurrency: false }, async () => {
  process.env.FLEET_API_URL = "http://fleet.test";
  let receivedUrl = "";
  let receivedAuth = "";
  globalThis.fetch = async (input, init) => {
    receivedUrl = String(input);
    receivedAuth = (init?.headers as Record<string, string>).Authorization ?? "";
    return new Response(JSON.stringify({ commands: [{ id: "cmd-1", action: "scan" }] }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  const unauthRes = await GET(new Request("http://dashboard.test/api/commands?agent_id=009"));
  assert.equal(unauthRes.status, 401);

  const okRes = await GET(
    new Request("http://dashboard.test/api/commands?agent_id=009", {
      headers: { authorization: "Bearer agent-poll-secret" },
    }),
  );
  const body = await okRes.json();

  assert.equal(okRes.status, 200);
  assert.equal(receivedUrl, "http://fleet.test/api/commands?agent_id=009");
  assert.equal(receivedAuth, "Bearer agent-poll-secret");
  assert.deepEqual(body, { commands: [{ id: "cmd-1", action: "scan" }] });
});

test("POST rejects deactivated or revoked user cookie session even with valid HMAC", { concurrency: false }, async () => {
  process.env.FLEET_COMMAND_TOKEN = "server-token";
  process.env.FLEET_API_URL = "http://fleet.test";
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://dashboard.test";
  const userCookie = createSessionToken(loginToken, {
    username: "revoked_analyst",
    role: "analyst",
    email: "revoked@example.com",
    tokenVersion: 1,
  });
  globalThis.fetch = async (input) => {
    const url = String(input);
    if (url.includes("/api/users/lookup")) {
      return new Response(
        JSON.stringify({
          user: {
            username: "revoked_analyst",
            role: "analyst",
            email: "revoked@example.com",
            active: false,
            token_version: 1,
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    throw new Error(`unexpected fetch to ${url}`);
  };
  const request = new Request("http://dashboard.test/api/commands", {
    method: "POST",
    headers: {
      cookie: `soar_session=${userCookie}`,
      "content-type": "application/json",
      origin: "http://dashboard.test",
    },
    body: JSON.stringify({ agent_id: "009", action: "scan", target: "/home/ravi/Downloads" }),
  });

  const response = await POST(request);
  assert.equal(response.status, 401);
});

test("POST supports M2M soar_live_ bearer token without browser origin or session cookie", { concurrency: false }, async () => {
  process.env.FLEET_API_URL = "http://fleet.test";
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://dashboard.test";
  let receivedAuth = "";
  globalThis.fetch = async (_input, init) => {
    receivedAuth = (init?.headers as Record<string, string>).Authorization ?? "";
    return new Response(JSON.stringify({ status: "queued", agent_id: "009", action: "unsinkhole" }), {
      status: 200,
    });
  };
  const request = new Request("http://dashboard.test/api/commands", {
    method: "POST",
    headers: {
      authorization: "Bearer soar_live_test_m2m_key_123456",
      "content-type": "application/json",
    },
    body: JSON.stringify({ agent_id: "009", action: "unsinkhole", target: "evil.example" }),
  });

  const response = await POST(request);
  assert.equal(response.status, 200);
  assert.equal(receivedAuth, "Bearer soar_live_test_m2m_key_123456");
});

test("POST forwards upstream 404/429 safe errors and handles non-JSON upstream body", { concurrency: false }, async () => {
  process.env.FLEET_COMMAND_TOKEN = "server-token";
  process.env.FLEET_API_URL = "http://fleet.test";
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://dashboard.test";

  globalThis.fetch = async () =>
    new Response(JSON.stringify({ error: "agent not enrolled" }), { status: 404 });
  const res404 = await POST(
    new Request("http://dashboard.test/api/commands", {
      method: "POST",
      headers: {
        cookie: `soar_session=${sessionCookie}`,
        "content-type": "application/json",
        origin: "http://dashboard.test",
      },
      body: JSON.stringify({ agent_id: "404", action: "scan", target: "/tmp" }),
    }),
  );
  assert.equal(res404.status, 404);
  assert.deepEqual(await res404.json(), { error: "agent not enrolled" });

  globalThis.fetch = async () =>
    new Response(JSON.stringify({ error: "the agent queue is full" }), { status: 429 });
  const res429 = await POST(
    new Request("http://dashboard.test/api/commands", {
      method: "POST",
      headers: {
        cookie: `soar_session=${sessionCookie}`,
        "content-type": "application/json",
        origin: "http://dashboard.test",
      },
      body: JSON.stringify({ agent_id: "009", action: "scan", target: "/tmp" }),
    }),
  );
  assert.equal(res429.status, 429);
  assert.deepEqual(await res429.json(), { error: "the agent queue is full" });

  globalThis.fetch = async () => new Response("<html>Bad Gateway</html>", { status: 502 });
  const resHtml = await POST(
    new Request("http://dashboard.test/api/commands", {
      method: "POST",
      headers: {
        cookie: `soar_session=${sessionCookie}`,
        "content-type": "application/json",
        origin: "http://dashboard.test",
      },
      body: JSON.stringify({ agent_id: "009", action: "scan", target: "/tmp" }),
    }),
  );
  assert.equal(resHtml.status, 502);
  assert.deepEqual(await resHtml.json(), { error: "invalid response from the fleet monitor" });
});
