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
  MFA_CHALLENGE_COOKIE_NAME,
  MFA_COOKIE_NAME,
  mfaSessionCookie,
  resolveAuthorizedSession,
  validLoginToken,
} from "../../../../../lib/session.ts";

export const runtime = "nodejs";
const MAX_BODY_BYTES = 4096;
const mfaSetupLimiter = new SlidingWindowLimiter(10, 15 * 60 * 1000);
const RATE_LIMITED_ACTIONS = new Set(["confirm", "disable", "regenerate_recovery"]);

function errorResponse(message: string, status: number): Response {
  return Response.json({ error: message }, { status });
}

export async function GET(request: Request): Promise<Response> {
  const user = await resolveAuthorizedSession(request);
  if (!user) return errorResponse("Sign in to the dashboard first", 401);

  const commandToken = process.env.FLEET_COMMAND_TOKEN ?? "";
  if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);

  try {
    const qs = new URLSearchParams({
      username: user.username,
      email: user.email || "",
    });
    const upstream = await fetch(`${fleetBaseUrl()}/api/auth/mfa/status?${qs.toString()}`, {
      method: "GET",
      headers: { Accept: "application/json", Authorization: `Bearer ${commandToken}` },
      cache: "no-store",
      signal: AbortSignal.timeout(8_000),
    });
    const parsedUpstream = await readUpstreamJsonSafe(upstream);
    if (!parsedUpstream.ok) {
      return errorResponse("Invalid response from the MFA backend", 502);
    }
    return Response.json(parsedUpstream.data, { status: upstream.status });
  } catch (err) {
    return errorResponse(
      `Could not reach the fleet backend: ${err instanceof Error ? err.message : String(err)}`,
      502,
    );
  }
}

export async function POST(request: Request): Promise<Response> {
  if (!originAllowed(request)) return errorResponse("Origin not allowed", 403);
  const user = await resolveAuthorizedSession(request);
  if (!user) return errorResponse("Sign in to the dashboard first", 401);

  const commandToken = process.env.FLEET_COMMAND_TOKEN ?? "";
  if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);

  const parsed = await readBoundedJson(request, MAX_BODY_BYTES);
  if (!parsed.ok) return errorResponse(parsed.error, parsed.status);
  if (typeof parsed.data !== "object" || parsed.data === null || Array.isArray(parsed.data)) {
    return errorResponse("The body must be a JSON object", 400);
  }

  const body = parsed.data as Record<string, unknown>;
  const action = typeof body.action === "string" ? body.action.trim() : "start";
  if (!["start", "confirm", "disable", "regenerate_recovery"].includes(action)) {
    return errorResponse(`Unknown MFA action '${action}'`, 400);
  }

  const clientIp = clientIpFromCf(request);
  const rlKey = `${clientIp}:${(user.email || user.username).toLowerCase()}`;
  if (RATE_LIMITED_ACTIONS.has(action)) {
    const rl = mfaSetupLimiter.check(rlKey);
    if (!rl.allowed) {
      return Response.json(
        { error: "Too many failed MFA codes. Try again later." },
        { status: 429, headers: { "Retry-After": String(rl.retryAfterSecs) } },
      );
    }
  }

  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/auth/mfa/setup`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
      },
      body: JSON.stringify({
        action,
        username: user.username,
        email: user.email || "",
        code: typeof body.code === "string" ? body.code.trim() : "",
        actor_ip: clientIp,
      }),
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });

    const parsedUpstream = await readUpstreamJsonSafe(upstream);
    if (!parsedUpstream.ok) {
      return errorResponse("Invalid response from the MFA backend", 502);
    }
    const resData = parsedUpstream.data;
    if (!upstream.ok) {
      if (RATE_LIMITED_ACTIONS.has(action) && (upstream.status === 400 || upstream.status === 401)) {
        mfaSetupLimiter.recordFailure(rlKey);
      }
      return Response.json(resData, { status: upstream.status });
    }
    if (RATE_LIMITED_ACTIONS.has(action)) {
      mfaSetupLimiter.clear(rlKey);
    }

    if (action === "confirm" || action === "disable") {
      clearCachedUserSession({
        email: user.email,
        username: user.username,
      });
    }

    const headers = new Headers();
    const secure = isHttpsRequest(request);
    const secret = process.env.DASHBOARD_LOGIN_TOKEN ?? "";
    if (action === "confirm" && validLoginToken(secret)) {
      const identity = user.email || user.username;
      const mfaVal = createMfaSessionCookieValue(secret, identity);
      headers.append("Set-Cookie", mfaSessionCookie(mfaVal, secure));
    } else if (action === "disable") {
      headers.append("Set-Cookie", clearCookieHeader(MFA_COOKIE_NAME, secure));
      headers.append("Set-Cookie", clearCookieHeader(MFA_CHALLENGE_COOKIE_NAME, secure));
    }

    return Response.json(resData, { status: 200, headers });
  } catch (err) {
    return errorResponse(
      `Could not reach the fleet backend: ${err instanceof Error ? err.message : String(err)}`,
      502,
    );
  }
}
