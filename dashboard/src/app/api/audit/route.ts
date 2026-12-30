import { fleetBaseUrl, readUpstreamJsonSafe } from "../../../lib/requestGuard.ts";
import { resolveAuthorizedSession } from "../../../lib/session.ts";

export const runtime = "nodejs";

export async function GET(request: Request): Promise<Response> {
  const user = await resolveAuthorizedSession(request);
  if (!user) {
    return Response.json({ error: "Sign in to the dashboard first" }, { status: 401 });
  }
  if (user.role !== "admin" && user.role !== "analyst") {
    return Response.json({ error: "Access denied: only admins and analysts can view the audit trail" }, { status: 403 });
  }
  const commandToken = process.env.FLEET_COMMAND_TOKEN;
  if (!commandToken) {
    return Response.json({ error: "FLEET_COMMAND_TOKEN is not configured" }, { status: 503 });
  }
  const url = new URL(request.url);
  const qs = url.searchParams.toString();
  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/audit${qs ? `?${qs}` : ""}`, {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
      },
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
    const parsedUpstream = await readUpstreamJsonSafe(upstream);
    if (!parsedUpstream.ok) {
      return Response.json({ error: "Invalid response from the audit backend" }, { status: 502 });
    }
    return Response.json(parsedUpstream.data, { status: upstream.status });
  } catch (err) {
    return Response.json(
      { error: `Could not load the audit log: ${err instanceof Error ? err.message : String(err)}` },
      { status: 502 },
    );
  }
}
