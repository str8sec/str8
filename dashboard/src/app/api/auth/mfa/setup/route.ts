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
  clearCachedEmailSession,
  createMfaSessionCookieValue,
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
  if (!user) return errorResponse("Login dashboard diperlukan", 401);

  const commandToken = process.env.FLEET_COMMAND_TOKEN ?? "";
  if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN belum dikonfigurasi", 503);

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
      return errorResponse("Respons backend MFA tidak valid", 502);
    }
    return Response.json(parsedUpstream.data, { status: upstream.status });
  } catch (err) {
    return errorResponse(
      `Gagal menghubungi backend fleet: ${err instanceof Error ? err.message : String(err)}`,
      502,
    );
  }
}

export async function POST(request: Request): Promise<Response> {
  if (!originAllowed(request)) return errorResponse("Origin tidak diizinkan", 403);
  const user = await resolveAuthorizedSession(request);
  if (!user) return errorResponse("Login dashboard diperlukan", 401);

  const commandToken = process.env.FLEET_COMMAND_TOKEN ?? "";
  if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN belum dikonfigurasi", 503);

  const parsed = await readBoundedJson(request, MAX_BODY_BYTES);
  if (!parsed.ok) return errorResponse(parsed.error, parsed.status);
  if (typeof parsed.data !== "object" || parsed.data === null || Array.isArray(parsed.data)) {
    return errorResponse("Body harus berupa object JSON", 400);
  }

  const body = parsed.data as Record<string, unknown>;
  const action = typeof body.action === "string" ? body.action.trim() : "start";
  if (!["start", "confirm", "disable", "regenerate_recovery"].includes(action)) {
    return errorResponse(`Aksi MFA '${action}' tidak dikenal`, 400);
  }

  const clientIp = clientIpFromCf(request);
  const rlKey = `${clientIp}:${(user.email || user.username).toLowerCase()}`;
  if (RATE_LIMITED_ACTIONS.has(action)) {
    const rl = mfaSetupLimiter.check(rlKey);
    if (!rl.allowed) {
      return Response.json(
        { error: "Terlalu banyak percobaan kode MFA gagal. Coba lagi nanti." },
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
      return errorResponse("Respons backend MFA tidak valid", 502);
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
      clearCachedEmailSession(user.email);
    }

    const headers = new Headers();
    const secret = process.env.DASHBOARD_LOGIN_TOKEN ?? "";
    if (action === "confirm" && validLoginToken(secret)) {
      const identity = user.email || user.username;
      const mfaVal = createMfaSessionCookieValue(secret, identity);
      headers.append("Set-Cookie", mfaSessionCookie(mfaVal, isHttpsRequest(request)));
    }

    return Response.json(resData, { status: 200, headers });
  } catch (err) {
    return errorResponse(
      `Gagal menghubungi backend fleet: ${err instanceof Error ? err.message : String(err)}`,
      502,
    );
  }
}
