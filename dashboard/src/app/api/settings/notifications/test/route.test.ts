import assert from "node:assert/strict";
import test from "node:test";
import { createSessionToken } from "../../../../../lib/session.ts";
import { POST } from "./route.ts";

const originalFetch = globalThis.fetch;
const originalToken = process.env.FLEET_COMMAND_TOKEN;
const originalFleetUrl = process.env.FLEET_API_URL;
const originalOrigins = process.env.DASHBOARD_ALLOWED_ORIGINS;
const originalLoginToken = process.env.DASHBOARD_LOGIN_TOKEN;
const loginToken = "server-notif-login-" + "a".repeat(32);
const adminCookie = createSessionToken(loginToken);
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

test("notifications test route rejects unauthenticated requests with 401", { concurrency: false }, async () => {
  process.env.FLEET_COMMAND_TOKEN = "server-token";
  process.env.FLEET_API_URL = "http://fleet.test";
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://dashboard.test";
  const req = new Request("http://dashboard.test/api/settings/notifications/test", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: "http://dashboard.test",
    },
    body: JSON.stringify({ channel: "slack" }),
  });

  const res = await POST(req);
  assert.equal(res.status, 401);
});

test("notifications test route forwards admin request to fleet backend", { concurrency: false }, async () => {
  process.env.FLEET_COMMAND_TOKEN = "server-token";
  process.env.FLEET_API_URL = "http://fleet.test";
  process.env.DASHBOARD_ALLOWED_ORIGINS = "http://dashboard.test";
  let receivedUrl = "";
  let receivedAuth = "";
  globalThis.fetch = async (input, init) => {
    receivedUrl = String(input);
    const hdrs = new Headers(init?.headers);
    receivedAuth = hdrs.get("authorization") || "";
    return new Response(JSON.stringify({ success: true, ok: true, status: 200 }), { status: 200 });
  };
  const req = new Request("http://dashboard.test/api/settings/notifications/test", {
    method: "POST",
    headers: {
      cookie: `soar_session=${adminCookie}`,
      "content-type": "application/json",
      origin: "http://dashboard.test",
    },
    body: JSON.stringify({ channel: "discord", config: { webhook_url: "https://discord.com/api/webhooks/1/2" } }),
  });

  const res = await POST(req);
  assert.equal(res.status, 200);
  assert.equal(receivedUrl, "http://fleet.test/api/notifications/test");
  assert.equal(receivedAuth, "Bearer server-token");
  const body = (await res.json()) as { success?: boolean };
  assert.equal(body.success, true);
});
