import assert from "node:assert/strict";
import test from "node:test";
import { GET, POST } from "./route.ts";

const originalEnv = {
  DASHBOARD_ALLOWED_ORIGINS: process.env.DASHBOARD_ALLOWED_ORIGINS,
  DASHBOARD_LOGIN_TOKEN: process.env.DASHBOARD_LOGIN_TOKEN,
  FLEET_COMMAND_TOKEN: process.env.FLEET_COMMAND_TOKEN,
  FLEET_API_URL: process.env.FLEET_API_URL,
};
const originalFetch = globalThis.fetch;

test.beforeEach(() => {
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://localhost:3000";
  process.env.DASHBOARD_LOGIN_TOKEN = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0";
  process.env.FLEET_COMMAND_TOKEN = "test-command-token-1234567890";
  process.env.FLEET_API_URL = "http://fleet.test";
});

test.afterEach(() => {
  globalThis.fetch = originalFetch;
});

test.after(() => {
  for (const [k, v] of Object.entries(originalEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

test("setup POST rejects missing or disallowed origin", async () => {
  const req = new Request("http://localhost:3000/api/auth/setup", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "admin", password: "StrongPassword123!" }),
  });
  const res = await POST(req);
  assert.equal(res.status, 403);
});

test("setup GET fails closed when upstream errors or returns false", async () => {
  globalThis.fetch = (async () => new Response("{}", { status: 500 })) as typeof fetch;
  const res = await GET();
  assert.equal(res.status, 200);
  const body = (await res.json()) as { setup_required: boolean };
  assert.equal(body.setup_required, false);
});

test("setup POST creates first admin and sets session cookie", async () => {
  let seenAuth = "";
  globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    seenAuth = headers.get("Authorization") ?? "";
    return Response.json(
      {
        success: true,
        user: {
          username: "admin",
          role: "admin",
          email: "admin@company.com",
          name: "First Admin",
          totp_enabled: false,
          token_version: 1,
        },
      },
      { status: 201 },
    );
  }) as typeof fetch;

  const req = new Request("http://localhost:3000/api/auth/setup", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      origin: "http://localhost:3000",
    },
    body: JSON.stringify({
      username: "admin",
      password: "StrongPassword123!",
      email: "admin@company.com",
      name: "First Admin",
    }),
  });
  const res = await POST(req);
  assert.equal(res.status, 201);
  assert.equal(seenAuth, "Bearer test-command-token-1234567890");
  const setCookie = res.headers.get("set-cookie") ?? "";
  assert.match(setCookie, /^soar_session=/);
  const body = (await res.json()) as { success: boolean; user: { role: string; username: string } };
  assert.equal(body.success, true);
  assert.equal(body.user.role, "admin");
  assert.equal(body.user.username, "admin");
});

test("setup POST surfaces 409 conflict when admin already exists", async () => {
  globalThis.fetch = (async () =>
    Response.json(
      { error: "Setup awal sudah selesai karena akun admin sudah tersedia" },
      { status: 409 },
    )) as typeof fetch;

  const req = new Request("http://localhost:3000/api/auth/setup", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      origin: "http://localhost:3000",
    },
    body: JSON.stringify({
      username: "admin",
      password: "StrongPassword123!",
    }),
  });
  const res = await POST(req);
  assert.equal(res.status, 409);
});
