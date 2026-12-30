import {
  fleetBaseUrl,
  originAllowed,
  readBoundedJson,
  readUpstreamJsonSafe,
} from "../../../../lib/requestGuard.ts";
import { resolveAuthorizedSession } from "../../../../lib/session.ts";

export const runtime = "nodejs";
const MAX_BODY_BYTES = 2 * 1024 * 1024;

function errorResponse(message: string, status: number): Response {
  return Response.json({ error: message }, { status });
}

export async function GET(request: Request): Promise<Response> {
  const user = await resolveAuthorizedSession(request);
  if (!user) return errorResponse("Sign in to the dashboard first", 401);
  if (user.role !== "admin" && user.role !== "analyst") {
    return errorResponse("Access denied: AI and threat intel settings are only for admins and analysts", 403);
  }
  const commandToken = process.env.FLEET_COMMAND_TOKEN;
  if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);

  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/settings/threat-intel`, {
      method: "GET",
      headers: { Accept: "application/json", Authorization: `Bearer ${commandToken}` },
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
    const parsedUpstream = await readUpstreamJsonSafe(upstream);
    if (!parsedUpstream.ok) {
      return errorResponse("Invalid response from the settings backend", 502);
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
    return errorResponse("Access denied: only admins can change system settings", 403);
  }
  const commandToken = process.env.FLEET_COMMAND_TOKEN;
  if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);

  const parsed = await readBoundedJson(request, MAX_BODY_BYTES);
  if (!parsed.ok) return errorResponse(parsed.error, parsed.status);
  if (typeof parsed.data !== "object" || parsed.data === null || Array.isArray(parsed.data)) {
    return errorResponse("The body must be a JSON object", 400);
  }

  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/settings/threat-intel`, {
      method: "POST",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        ...(parsed.data as Record<string, unknown>),
        updated_by: user.username || user.email,
      }),
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
    const parsedUpstream = await readUpstreamJsonSafe(upstream);
    if (!parsedUpstream.ok) {
      return errorResponse("Invalid response from the settings backend", 502);
    }
    return Response.json(parsedUpstream.data, { status: upstream.status });
  } catch (err) {
    return errorResponse(`Could not update the settings: ${err instanceof Error ? err.message : String(err)}`, 502);
  }
}
