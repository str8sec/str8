import {
  fleetBaseUrl,
  originAllowed,
  proxyAuthenticatedFleetGet,
  readBoundedJson,
  readUpstreamJsonSafe,
} from "../../../lib/requestGuard.ts";
import { resolveAuthorizedSession } from "../../../lib/session.ts";

export const runtime = "nodejs";
const MAX_BODY_BYTES = 16 * 1024;

export async function GET(request: Request): Promise<Response> {
  return proxyAuthenticatedFleetGet(request, "/api/hitl/decisions", resolveAuthorizedSession);
}

export async function POST(request: Request): Promise<Response> {
  if (!originAllowed(request)) {
    return Response.json({ error: "Origin not allowed" }, { status: 403 });
  }
  const user = await resolveAuthorizedSession(request);
  if (!user) {
    return Response.json({ error: "Sign in to the dashboard first" }, { status: 401 });
  }
  if (user.role === "viewer") {
    return Response.json({ error: "Access denied: the viewer role cannot make HITL decisions" }, { status: 403 });
  }
  const commandToken = process.env.FLEET_COMMAND_TOKEN;
  if (!commandToken) {
    return Response.json({ error: "FLEET_COMMAND_TOKEN is not configured" }, { status: 503 });
  }
  const parsed = await readBoundedJson(request, MAX_BODY_BYTES);
  if (!parsed.ok) {
    return Response.json({ error: parsed.error }, { status: parsed.status });
  }
  if (typeof parsed.data !== "object" || parsed.data === null || Array.isArray(parsed.data)) {
    return Response.json({ error: "The body must be a JSON object" }, { status: 400 });
  }
  const body = parsed.data as Record<string, unknown>;
  const actor = user.email || user.username || "analyst";
  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/hitl/resolve`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
      },
      body: JSON.stringify({
        ...body,
        by: `dashboard:${actor}`,
        actor,
      }),
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
    const parsedUpstream = await readUpstreamJsonSafe(upstream);
    if (!parsedUpstream.ok) {
      return Response.json({ error: "Invalid response from the HITL backend" }, { status: 502 });
    }
    return Response.json(parsedUpstream.data, { status: upstream.status });
  } catch (err) {
    return Response.json(
      { error: `Could not process the HITL decision: ${err instanceof Error ? err.message : String(err)}` },
      { status: 502 },
    );
  }
}
