import { createHmac } from "node:crypto";
import { isHttpsRequest } from "../../../../lib/requestGuard.ts";
import {
  createSessionToken,
  secretMatches,
  sessionCookie,
  validLoginToken,
  type SessionUser,
} from "../../../../lib/session.ts";

export const runtime = "nodejs";

const MAX_HANDOFF_TTL_SECONDS = 120;
const MAX_CLOCK_SKEW_SECONDS = 15;
const HANDOFF_SIGNING_PREFIX = "str8-cloud-handoff:";

export interface CloudHandoffPayload {
  jti: string;
  email: string;
  name?: string;
  username?: string;
  host: string;
  iat: number;
  exp: number;
}

const consumedJtis = new Map<string, number>();

export function resetConsumedHandoffJtis(): void {
  consumedJtis.clear();
}

function pruneConsumedJtis(nowSec: number): void {
  for (const [jti, exp] of consumedJtis.entries()) {
    if (exp <= nowSec) {
      consumedJtis.delete(jti);
    }
  }
}

export function signCloudHandoffToken(payload: CloudHandoffPayload, secret: string): string {
  const payloadEncoded = Buffer.from(JSON.stringify(payload), "utf-8").toString("base64url");
  const sig = createHmac("sha256", secret)
    .update(`${HANDOFF_SIGNING_PREFIX}${payloadEncoded}`)
    .digest("base64url");
  return `${payloadEncoded}.${sig}`;
}

export function verifyCloudHandoffToken(
  token: string,
  secret: string,
  expectedHost: string,
  nowMs = Date.now(),
): { ok: true; payload: CloudHandoffPayload } | { ok: false; error: string } {
  if (!token || !secret || !expectedHost) {
    return { ok: false, error: "Invalid handoff token" };
  }
  const parts = token.split(".");
  if (parts.length !== 2) {
    return { ok: false, error: "Malformed handoff token" };
  }
  const [payloadEncoded, sig] = parts;
  if (!payloadEncoded || !sig) {
    return { ok: false, error: "Malformed handoff token" };
  }
  const expectedSig = createHmac("sha256", secret)
    .update(`${HANDOFF_SIGNING_PREFIX}${payloadEncoded}`)
    .digest("base64url");
  if (!secretMatches(sig, expectedSig)) {
    return { ok: false, error: "Invalid handoff signature" };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(payloadEncoded, "base64url").toString("utf-8"));
  } catch {
    return { ok: false, error: "Invalid handoff payload" };
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { ok: false, error: "Invalid handoff payload" };
  }
  const data = parsed as Partial<CloudHandoffPayload>;
  const nowSec = Math.floor(nowMs / 1000);
  pruneConsumedJtis(nowSec);

  if (typeof data.jti !== "string" || data.jti.trim().length < 8) {
    return { ok: false, error: "Missing handoff token identifier" };
  }
  if (typeof data.email !== "string" || !data.email.includes("@")) {
    return { ok: false, error: "Missing handoff account email" };
  }
  if (typeof data.host !== "string" || !data.host.trim()) {
    return { ok: false, error: "Missing handoff target host" };
  }
  if (typeof data.iat !== "number" || typeof data.exp !== "number") {
    return { ok: false, error: "Missing handoff timestamps" };
  }
  if (data.exp <= data.iat || data.exp - data.iat > MAX_HANDOFF_TTL_SECONDS) {
    return { ok: false, error: "Invalid handoff lifetime" };
  }
  if (data.iat > nowSec + MAX_CLOCK_SKEW_SECONDS) {
    return { ok: false, error: "Handoff token not yet valid" };
  }
  if (data.exp <= nowSec) {
    return { ok: false, error: "Handoff token expired" };
  }
  if (data.host.trim().toLowerCase() !== expectedHost.trim().toLowerCase()) {
    return { ok: false, error: "Handoff target host mismatch" };
  }
  if (consumedJtis.has(data.jti)) {
    return { ok: false, error: "Handoff token already used" };
  }

  consumedJtis.set(data.jti, data.exp);
  return {
    ok: true,
    payload: {
      jti: data.jti,
      email: data.email.trim().toLowerCase(),
      name: typeof data.name === "string" && data.name.trim() ? data.name.trim() : undefined,
      username: typeof data.username === "string" && data.username.trim() ? data.username.trim() : undefined,
      host: data.host.trim().toLowerCase(),
      iat: data.iat,
      exp: data.exp,
    },
  };
}

function resolveExpectedHost(request: Request): string {
  const configured = (process.env.PUBLIC_SOAR_URL ?? "").trim();
  if (configured) {
    try {
      return new URL(configured).hostname.toLowerCase();
    } catch {
      // Fall through to request host header.
    }
  }
  const rawHost = request.headers.get("host") || new URL(request.url).hostname;
  return rawHost.split(",")[0].trim().replace(/:\d+$/, "").toLowerCase();
}

export async function GET(request: Request): Promise<Response> {
  const handoffSecret = process.env.STR8_CLOUD_HANDOFF_SECRET ?? "";
  if (!validLoginToken(handoffSecret)) {
    return Response.json(
      { error: "Not found" },
      { status: 404, headers: { "Cache-Control": "no-store" } },
    );
  }

  const loginToken = process.env.DASHBOARD_LOGIN_TOKEN ?? "";
  if (!validLoginToken(loginToken)) {
    return Response.json(
      { error: "Dashboard authentication is not configured" },
      { status: 503, headers: { "Cache-Control": "no-store" } },
    );
  }

  const url = new URL(request.url);
  const token = url.searchParams.get("token") ?? "";
  const expectedHost = resolveExpectedHost(request);
  const verified = verifyCloudHandoffToken(token, handoffSecret, expectedHost);
  if (!verified.ok) {
    return Response.json(
      { error: verified.error },
      { status: 401, headers: { "Cache-Control": "no-store" } },
    );
  }

  const sessionUser: SessionUser = {
    username: verified.payload.username || "admin",
    role: "admin",
    email: verified.payload.email,
    name: verified.payload.name || verified.payload.email,
    tokenVersion: 1,
  };
  const cookieToken = createSessionToken(loginToken, sessionUser);
  const secure = isHttpsRequest(request);

  return new Response(null, {
    status: 302,
    headers: {
      Location: "/",
      "Set-Cookie": sessionCookie(cookieToken, secure),
      "Cache-Control": "no-store",
    },
  });
}
