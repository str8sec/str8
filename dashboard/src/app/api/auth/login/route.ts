import {
  clientIpFromCf,
  fleetBaseUrl,
  isHttpsRequest,
  originAllowed,
  readBoundedJson,
  readUpstreamJsonSafe,
  SlidingWindowLimiter,
} from "../../../../lib/requestGuard.ts";
import {
  createMfaChallengeToken,
  createSessionToken,
  sessionCookie,
  validLoginToken,
  type SessionUser,
} from "../../../../lib/session.ts";

export const runtime = "nodejs";

const MAX_BODY_BYTES = 4096;
const loginLimiter = new SlidingWindowLimiter(5, 15 * 60 * 1000);

function errorResponse(message: string, status: number): Response {
  return Response.json({ error: message }, { status });
}

export async function POST(request: Request): Promise<Response> {
  if (!originAllowed(request)) {
    return errorResponse("origin not allowed", 403);
  }

  const expectedSecret = process.env.DASHBOARD_LOGIN_TOKEN ?? "";
  if (!validLoginToken(expectedSecret)) {
    return errorResponse("dashboard authentication is not configured on the server", 503);
  }

  const parsed = await readBoundedJson(request, MAX_BODY_BYTES);
  if (!parsed.ok) {
    return errorResponse(parsed.error, parsed.status);
  }

  const body = parsed.data;
  if (
    typeof body !== "object" ||
    body === null ||
    !("username" in body) ||
    !("password" in body) ||
    typeof (body as { username?: unknown }).username !== "string" ||
    typeof (body as { password?: unknown }).password !== "string"
  ) {
    return errorResponse("Username and password are required", 400);
  }

  const username = (body as { username: string }).username.trim();
  const password = (body as { password: string }).password;
  const clientIp = clientIpFromCf(request);
  const rlKey = `${clientIp}:${username.toLowerCase()}`;
  const rl = loginLimiter.check(rlKey);
  if (!rl.allowed) {
    return Response.json(
      { error: "Too many failed sign-ins. Try again later." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSecs) } },
    );
  }

  const commandToken = process.env.FLEET_COMMAND_TOKEN ?? "";
  if (!commandToken) {
    return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);
  }

  const upstreamUrl = `${fleetBaseUrl()}/api/auth/login`;
  try {
    const upstream = await fetch(upstreamUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
      },
      body: JSON.stringify({ username, password, actor_ip: clientIp }),
      cache: "no-store",
      signal: AbortSignal.timeout(5_000),
    });

    const parsedRes = await readUpstreamJsonSafe<{
      success?: boolean;
      error?: string;
      mfa_required?: boolean;
      user?: {
        username: string;
        role: SessionUser["role"];
        email?: string;
        name?: string;
        totp_enabled?: boolean;
        token_version?: number;
      };
    }>(upstream);
    if (!parsedRes.ok) {
      return errorResponse("Invalid response from the sign-in backend", 502);
    }
    const resData = parsedRes.data;
    if (!upstream.ok || !resData.success || !resData.user) {
      loginLimiter.recordFailure(rlKey);
      return errorResponse(resData.error || "Wrong username or password", upstream.status === 429 ? 429 : 401);
    }

    loginLimiter.clear(rlKey);
    const sessionUser: SessionUser = {
      username: resData.user.username,
      role: resData.user.role,
      email: resData.user.email || "",
      name: resData.user.name || resData.user.username,
      totpEnabled: Boolean(resData.user.totp_enabled),
      tokenVersion: Number(resData.user.token_version ?? 1),
    };

    if (resData.mfa_required || resData.user.totp_enabled) {
      const mfaToken = createMfaChallengeToken(expectedSecret, {
        username: sessionUser.username,
        role: sessionUser.role,
        email: sessionUser.email,
        name: sessionUser.name,
      });
      return Response.json(
        {
          success: true,
          mfa_required: true,
          mfa_token: mfaToken,
          user: sessionUser,
        },
        { status: 200 },
      );
    }

    const token = createSessionToken(expectedSecret, sessionUser);
    const secure = isHttpsRequest(request);

    return Response.json(
      { success: true, mfa_required: false, user: sessionUser },
      {
        status: 200,
        headers: { "Set-Cookie": sessionCookie(token, secure) },
      },
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return errorResponse(`Could not verify the credentials with the fleet backend: ${msg}`, 502);
  }
}
