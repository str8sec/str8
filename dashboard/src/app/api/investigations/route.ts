import {
  extractM2MBearer,
  fleetBaseUrl,
  originAllowed,
  readBoundedJson,
  readUpstreamJsonSafe,
} from "../../../lib/requestGuard.ts";
import { resolveAuthorizedSession, sessionFromRequest } from "../../../lib/session.ts";

export const runtime = "nodejs";
const MAX_BODY_BYTES = 128 * 1024;

function errorResponse(message: string, status: number): Response {
  return Response.json({ error: message }, { status });
}

export async function GET(request: Request): Promise<Response> {
  const m2mKey = extractM2MBearer(request);
  let upstreamAuth = "";
  if (m2mKey) {
    upstreamAuth = `Bearer ${m2mKey}`;
  } else {
    const user = await resolveAuthorizedSession(request);
    if (!user) return errorResponse("Sign in to the dashboard first", 401);
    const commandToken = process.env.FLEET_COMMAND_TOKEN;
    if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);
    upstreamAuth = `Bearer ${commandToken}`;
  }

  const url = new URL(request.url);
  const qs = url.searchParams.toString();
  const upstreamUrl = `${fleetBaseUrl()}/api/investigations${qs ? `?${qs}` : ""}`;

  try {
    const upstream = await fetch(upstreamUrl, {
      method: "GET",
      headers: { Accept: "application/json", Authorization: upstreamAuth },
      cache: "no-store",
      signal: AbortSignal.timeout(8_000),
    });
    const parsedUpstream = await readUpstreamJsonSafe(upstream);
    if (!parsedUpstream.ok) {
      return errorResponse("Invalid response from the investigation backend", 502);
    }
    return Response.json(parsedUpstream.data, { status: upstream.status });
  } catch (err) {
    return errorResponse(`Could not load AI agent investigations: ${err instanceof Error ? err.message : String(err)}`, 502);
  }
}

export async function POST(request: Request): Promise<Response> {
  const m2mKey = extractM2MBearer(request);
  const isM2M = Boolean(m2mKey && !sessionFromRequest(request));

  let user: Awaited<ReturnType<typeof resolveAuthorizedSession>> = null;
  let commandToken = "";

  if (!isM2M) {
    if (!originAllowed(request)) return errorResponse("Origin not allowed", 403);
    user = await resolveAuthorizedSession(request);
    if (!user) return errorResponse("Sign in to the dashboard first", 401);
    commandToken = process.env.FLEET_COMMAND_TOKEN ?? "";
    if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);
  }

  const parsed = await readBoundedJson(request, MAX_BODY_BYTES);
  if (!parsed.ok) return errorResponse(parsed.error, parsed.status);
  if (typeof parsed.data !== "object" || parsed.data === null || Array.isArray(parsed.data)) {
    return errorResponse("The body must be a JSON object", 400);
  }
  const body = parsed.data as Record<string, unknown>;

  const action = typeof body.action === "string" ? body.action.trim().toLowerCase() : "create";
  if (action === "delete") {
    if (isM2M || !user || user.role !== "admin") {
      return errorResponse("Only admins can delete investigation reports", 403);
    }
    try {
      const upstream = await fetch(`${fleetBaseUrl()}/api/investigations/delete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          Authorization: `Bearer ${commandToken}`,
        },
        body: JSON.stringify({ id: body.id }),
        cache: "no-store",
        signal: AbortSignal.timeout(8_000),
      });
      const parsedUpstream = await readUpstreamJsonSafe(upstream);
      if (!parsedUpstream.ok) {
        return errorResponse("Invalid response from the investigation backend", 502);
      }
      return Response.json(parsedUpstream.data, { status: upstream.status });
    } catch (err) {
      return errorResponse(`Could not delete the investigation: ${err instanceof Error ? err.message : String(err)}`, 502);
    }
  }

  if (!isM2M && (!user || (user.role !== "admin" && user.role !== "analyst"))) {
    return errorResponse("Access denied: viewers are read-only", 403);
  }

  const upstreamAuth = isM2M && m2mKey ? `Bearer ${m2mKey}` : `Bearer ${commandToken}`;
  // Untuk sesi browser, paksa identitas actor dari sesi terautentikasi (cegah created_by spoofing);
  // untuk M2M, backend fleet-monitor menetapkan created_by dari identitas API key.
  const forwardedBody = isM2M ? body : { ...body, created_by: `dashboard:${user!.username}` };
  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/investigations`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: upstreamAuth,
      },
      body: JSON.stringify(forwardedBody),
      cache: "no-store",
      signal: AbortSignal.timeout(8_000),
    });
    const parsedUpstream = await readUpstreamJsonSafe(upstream);
    if (!parsedUpstream.ok) {
      return errorResponse("Invalid response from the investigation backend", 502);
    }
    return Response.json(parsedUpstream.data, { status: upstream.status });
  } catch (err) {
    return errorResponse(`Could not save the investigation: ${err instanceof Error ? err.message : String(err)}`, 502);
  }
}
