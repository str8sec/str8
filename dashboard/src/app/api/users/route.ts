import {
  fleetBaseUrl,
  originAllowed,
  readBoundedJson,
  readUpstreamJsonSafe,
} from "../../../lib/requestGuard.ts";
import {
  clearAllCachedEmailSessions,
  clearCachedUserSession,
  resolveAuthorizedSession,
} from "../../../lib/session.ts";

export const runtime = "nodejs";
const MAX_BODY_BYTES = 16 * 1024;
const ALLOWED_USER_ACTIONS = new Set([
  "create",
  "update",
  "delete",
  "reset_mfa",
  "sync_cloudflare",
  "sync_cf",
]);

function errorResponse(message: string, status: number): Response {
  return Response.json({ error: message }, { status });
}

export async function GET(request: Request): Promise<Response> {
  const user = await resolveAuthorizedSession(request);
  if (!user) return errorResponse("Sign in to the dashboard first", 401);
  if (user.role !== "admin") {
    return errorResponse("Access denied: only admins can manage users", 403);
  }
  const commandToken = process.env.FLEET_COMMAND_TOKEN;
  if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);

  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/users`, {
      method: "GET",
      headers: { Accept: "application/json", Authorization: `Bearer ${commandToken}` },
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
    const parsedUpstream = await readUpstreamJsonSafe(upstream);
    if (!parsedUpstream.ok) {
      return errorResponse("Invalid response from the fleet backend", 502);
    }
    return Response.json(parsedUpstream.data, { status: upstream.status });
  } catch (err) {
    return errorResponse(`Could not reach the fleet backend: ${err instanceof Error ? err.message : String(err)}`, 502);
  }
}

export async function POST(request: Request): Promise<Response> {
  if (!originAllowed(request)) return errorResponse("Origin not allowed", 403);
  const user = await resolveAuthorizedSession(request);
  if (!user) return errorResponse("Sign in to the dashboard first", 401);
  if (user.role !== "admin") {
    return errorResponse("Access denied: only admins can manage users", 403);
  }
  const commandToken = process.env.FLEET_COMMAND_TOKEN;
  if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);

  const parsed = await readBoundedJson(request, MAX_BODY_BYTES);
  if (!parsed.ok) return errorResponse(parsed.error, parsed.status);
  if (typeof parsed.data !== "object" || parsed.data === null || Array.isArray(parsed.data)) {
    return errorResponse("The body must be a JSON object", 400);
  }

  const payloadObj = parsed.data as Record<string, unknown>;
  const action = typeof payloadObj.action === "string" ? payloadObj.action.trim() : "";
  if (!ALLOWED_USER_ACTIONS.has(action)) {
    return errorResponse("User action not allowed", 400);
  }

  const upstreamAction = action === "sync_cf" ? "sync_cloudflare" : action;
  const forwardedBody = {
    ...payloadObj,
    action: upstreamAction,
    actor: user.email || user.username,
  };

  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/users`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
      },
      body: JSON.stringify(forwardedBody),
      cache: "no-store",
      signal: AbortSignal.timeout(35_000),
    });
    const parsedUpstream = await readUpstreamJsonSafe<Record<string, unknown>>(upstream);
    if (!parsedUpstream.ok) {
      return errorResponse("Invalid response from the fleet backend", 502);
    }
    const resData = parsedUpstream.data;
    if (upstream.ok) {
      if (action === "update" || action === "delete" || action === "reset_mfa") {
        const resUser = (resData as { user?: { email?: unknown; username?: unknown } })?.user;
        const targetEmail =
          typeof resUser?.email === "string"
            ? resUser.email
            : typeof payloadObj.email === "string"
              ? payloadObj.email
              : "";
        const targetUsername =
          typeof resUser?.username === "string"
            ? resUser.username
            : typeof payloadObj.username === "string"
              ? payloadObj.username
              : "";
        if (targetEmail || targetUsername) {
          clearCachedUserSession({ email: targetEmail, username: targetUsername });
        } else {
          clearAllCachedEmailSessions();
        }
      }
    }
    return Response.json(resData, { status: upstream.status });
  } catch (err) {
    return errorResponse(`Could not reach the fleet backend: ${err instanceof Error ? err.message : String(err)}`, 502);
  }
}
