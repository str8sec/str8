import {
  clientIpFromCf,
  fleetBaseUrl,
  isHttpsRequest,
  originAllowed,
  readBoundedJson,
  SlidingWindowLimiter,
} from "../../../../lib/requestGuard.ts";
import {
  createSessionToken,
  sessionCookie,
  validLoginToken,
  type SessionUser,
} from "../../../../lib/session.ts";

export const runtime = "nodejs";

const MAX_BODY_BYTES = 4096;
const setupLimiter = new SlidingWindowLimiter(10, 15 * 60 * 1000);

function errorResponse(message: string, status: number): Response {
  return Response.json({ error: message }, { status });
}

export async function GET(): Promise<Response> {
  const commandToken = process.env.FLEET_COMMAND_TOKEN ?? "";
  if (!commandToken) {
    return Response.json({ setup_required: false }, { status: 200 });
  }
  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/auth/setup`, {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
      },
      cache: "no-store",
      signal: AbortSignal.timeout(3_000),
    });
    if (!upstream.ok) {
      return Response.json({ setup_required: false }, { status: 200 });
    }
    const data = (await upstream.json()) as { setup_required?: boolean };
    return Response.json(
      { setup_required: Boolean(data.setup_required) },
      { status: 200 },
    );
  } catch {
    return Response.json({ setup_required: false }, { status: 200 });
  }
}

export async function POST(request: Request): Promise<Response> {
  if (!originAllowed(request)) {
    return errorResponse("origin not allowed", 403);
  }

  const expectedSecret = process.env.DASHBOARD_LOGIN_TOKEN ?? "";
  if (!validLoginToken(expectedSecret)) {
    return errorResponse("dashboard authentication is not configured on the server", 503);
  }

  const commandToken = process.env.FLEET_COMMAND_TOKEN ?? "";
  if (!commandToken) {
    return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);
  }

  const clientIp = clientIpFromCf(request);
  const rlKey = `setup:${clientIp}`;
  const rl = setupLimiter.check(rlKey);
  if (!rl.allowed) {
    return Response.json(
      { error: "Too many setup attempts. Try again later." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSecs) } },
    );
  }

  const parsed = await readBoundedJson(request, MAX_BODY_BYTES);
  if (!parsed.ok) {
    return errorResponse(parsed.error, parsed.status);
  }

  const body = parsed.data;
  if (typeof body !== "object" || body === null) {
    return errorResponse("Invalid setup request", 400);
  }

  const raw = body as Record<string, unknown>;
  const username = typeof raw.username === "string" ? raw.username.trim() : "admin";
  const password = typeof raw.password === "string" ? raw.password : "";
  const email = typeof raw.email === "string" ? raw.email.trim() : "";
  const name = typeof raw.name === "string" ? raw.name.trim() : "";

  if (!username || !password) {
    return errorResponse("Username and password are required", 400);
  }
  if (password.length < 8) {
    return errorResponse("The password must be at least 8 characters", 400);
  }

  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/auth/setup`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
      },
      body: JSON.stringify({
        username,
        password,
        email,
        name,
        actor_ip: clientIp,
      }),
      cache: "no-store",
      signal: AbortSignal.timeout(5_000),
    });

    const resData = (await upstream.json().catch(() => ({}))) as {
      success?: boolean;
      error?: string;
      user?: {
        username?: string;
        role?: string;
        email?: string;
        name?: string;
        totp_enabled?: boolean;
        token_version?: number;
      };
    };

    if (!upstream.ok || !resData.success || !resData.user?.username) {
      setupLimiter.recordFailure(rlKey);
      const safeStatus =
        upstream.status === 400 ||
        upstream.status === 403 ||
        upstream.status === 409 ||
        upstream.status === 429
          ? upstream.status
          : 502;
      return errorResponse(resData.error || "Could not create the first admin account", safeStatus);
    }

    setupLimiter.clear(rlKey);
    const sessionUser: SessionUser = {
      username: resData.user.username,
      role: "admin",
      email: resData.user.email || "",
      name: resData.user.name || resData.user.username,
      totpEnabled: Boolean(resData.user.totp_enabled),
      tokenVersion: Number(resData.user.token_version ?? 1),
    };
    const token = createSessionToken(expectedSecret, sessionUser);
    const secure = isHttpsRequest(request);

    return Response.json(
      { success: true, user: sessionUser },
      {
        status: 201,
        headers: { "Set-Cookie": sessionCookie(token, secure) },
      },
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return errorResponse(`Could not reach the fleet backend for the first setup: ${msg}`, 502);
  }
}
