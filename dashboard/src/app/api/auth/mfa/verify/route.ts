import {
  clientIpFromCf,
  fleetBaseUrl,
  isHttpsRequest,
  originAllowed,
  readBoundedJson,
  readUpstreamJsonSafe,
  SlidingWindowLimiter,
} from "../../../../../lib/requestGuard.ts";
import {
  clearCachedUserSession,
  clearCookieHeader,
  createMfaSessionCookieValue,
  createSessionToken,
  MFA_CHALLENGE_COOKIE_NAME,
  mfaSessionCookie,
  parseMfaChallengeToken,
  resolveSessionState,
  sessionCookie,
  validLoginToken,
  type SessionUser,
} from "../../../../../lib/session.ts";

export const runtime = "nodejs";
const MAX_BODY_BYTES = 4096;
const mfaLimiter = new SlidingWindowLimiter(10, 15 * 60 * 1000);

function errorResponse(message: string, status: number): Response {
  return Response.json({ error: message }, { status });
}

export async function POST(request: Request): Promise<Response> {
  if (!originAllowed(request)) {
    return errorResponse("Origin not allowed", 403);
  }

  const expectedSecret = process.env.DASHBOARD_LOGIN_TOKEN ?? "";
  if (!validLoginToken(expectedSecret)) {
    return errorResponse("Dashboard authentication is not configured on the server", 503);
  }

  const commandToken = process.env.FLEET_COMMAND_TOKEN ?? "";
  if (!commandToken) {
    return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);
  }

  const parsed = await readBoundedJson(request, MAX_BODY_BYTES);
  if (!parsed.ok) return errorResponse(parsed.error, parsed.status);
  if (typeof parsed.data !== "object" || parsed.data === null || Array.isArray(parsed.data)) {
    return errorResponse("The body must be a JSON object", 400);
  }

  const body = parsed.data as { code?: unknown; mfa_token?: unknown };
  const code = typeof body.code === "string" ? body.code.trim() : "";
  if (!code) {
    return errorResponse("Enter an authenticator code or a recovery code", 400);
  }

  const mfaToken = typeof body.mfa_token === "string" ? body.mfa_token.trim() : "";
  let targetUser: SessionUser | null = null;
  let isLocalLogin = false;
  let fromChallengeCookie = false;

  if (mfaToken) {
    const parsedChallenge = parseMfaChallengeToken(mfaToken, expectedSecret);
    if (!parsedChallenge.valid || !parsedChallenge.user) {
      return errorResponse("The MFA challenge has expired. Sign in again.", 401);
    }
    targetUser = {
      ...parsedChallenge.user,
      totpEnabled: true,
    };
    isLocalLogin = true;
  } else {
    const state = await resolveSessionState(request, expectedSecret);
    if (!state.user) {
      return errorResponse("Sign in before verifying MFA.", 401);
    }
    targetUser = state.user;
    if (state.authSource === "cookie" && state.mfaPending) {
      isLocalLogin = true;
      fromChallengeCookie = true;
    }
  }

  const clientIp = clientIpFromCf(request);
  const identityKey = (targetUser.email || targetUser.username).toLowerCase();
  const rlKey = `${clientIp}:${identityKey}`;
  const rl = mfaLimiter.check(rlKey);
  if (!rl.allowed) {
    return Response.json(
      { error: "Too many failed MFA codes. Try again later." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSecs) } },
    );
  }

  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/auth/mfa/verify`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
      },
      body: JSON.stringify({
        username: targetUser.username,
        email: targetUser.email || "",
        code,
        complete_login: isLocalLogin,
        actor_ip: clientIp,
      }),
      cache: "no-store",
      signal: AbortSignal.timeout(8_000),
    });

    const parsedUpstream = await readUpstreamJsonSafe<{
      success?: boolean;
      error?: string;
      method?: string;
      recovery_remaining?: number;
      user?: {
        username?: string;
        role?: SessionUser["role"];
        email?: string;
        name?: string;
        token_version?: number;
      };
    }>(upstream);
    if (!parsedUpstream.ok) {
      return errorResponse("Invalid response from the MFA backend", 502);
    }
    const resData = parsedUpstream.data;
    if (!upstream.ok || !resData.success) {
      mfaLimiter.recordFailure(rlKey);
      return errorResponse(
        resData.error || "Invalid authenticator code or recovery code",
        upstream.status === 429 ? 429 : 401,
      );
    }

    mfaLimiter.clear(rlKey);
    const verifiedUser: SessionUser = {
      username: resData.user?.username || targetUser.username,
      role: resData.user?.role || targetUser.role,
      email: resData.user?.email || targetUser.email || "",
      name: resData.user?.name || targetUser.name || targetUser.username,
      totpEnabled: true,
      tokenVersion: Number(resData.user?.token_version ?? targetUser.tokenVersion ?? 1),
    };

    clearCachedUserSession({
      email: verifiedUser.email,
      username: verifiedUser.username,
    });

    const secure = isHttpsRequest(request);
    const headers = new Headers();
    const mfaCookieVal = createMfaSessionCookieValue(
      expectedSecret,
      verifiedUser.email || verifiedUser.username,
    );
    headers.append("Set-Cookie", mfaSessionCookie(mfaCookieVal, secure));

    if (isLocalLogin) {
      const sessionToken = createSessionToken(expectedSecret, verifiedUser);
      headers.append("Set-Cookie", sessionCookie(sessionToken, secure));
    }
    if (fromChallengeCookie) {
      headers.append("Set-Cookie", clearCookieHeader(MFA_CHALLENGE_COOKIE_NAME, secure));
    }

    return Response.json(
      {
        success: true,
        method: resData.method || "totp",
        recovery_remaining: resData.recovery_remaining,
        user: verifiedUser,
      },
      { status: 200, headers },
    );
  } catch (err) {
    return errorResponse(
      `Could not verify MFA with the fleet backend: ${err instanceof Error ? err.message : String(err)}`,
      502,
    );
  }
}
