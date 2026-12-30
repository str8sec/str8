import {
  fleetBaseUrl,
  originAllowed,
  readBoundedJson,
  readUpstreamJsonSafe,
} from "../../../lib/requestGuard.ts";
import { resolveAuthorizedSession } from "../../../lib/session.ts";

export const runtime = "nodejs";
const MAX_BODY_BYTES = 8 * 1024;

function errorResponse(message: string, status: number): Response {
  return Response.json({ error: message }, { status });
}

export async function GET(request: Request): Promise<Response> {
  const user = await resolveAuthorizedSession(request);
  if (!user) return errorResponse("Sign in to the dashboard first", 401);
  if (user.role !== "admin" && user.role !== "analyst") {
    return errorResponse("Access denied: only admins and analysts can view the install queue", 403);
  }
  const commandToken = process.env.FLEET_COMMAND_TOKEN;
  if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);

  const url = new URL(request.url);
  const statusFilter = url.searchParams.get("status") || "";
  const upstreamUrl = `${fleetBaseUrl()}/api/enroll/requests${statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : ""}`;

  try {
    const upstream = await fetch(upstreamUrl, {
      method: "GET",
      headers: { Accept: "application/json", Authorization: `Bearer ${commandToken}` },
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
    const parsedUpstream = await readUpstreamJsonSafe(upstream);
    if (!parsedUpstream.ok) {
      return errorResponse("Invalid response from the enrollment backend", 502);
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
    return errorResponse("Access denied: only admins can approve or reject agent enrollment", 403);
  }
  const commandToken = process.env.FLEET_COMMAND_TOKEN;
  if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);

  const parsed = await readBoundedJson(request, MAX_BODY_BYTES);
  if (!parsed.ok) return errorResponse(parsed.error, parsed.status);
  if (typeof parsed.data !== "object" || parsed.data === null || Array.isArray(parsed.data)) {
    return errorResponse("The body must be a JSON object", 400);
  }

  const payload = parsed.data as Record<string, unknown>;
  const action = payload.action;
  if (action !== "approve" && action !== "reject" && action !== "revoke" && action !== "rotate") {
    return errorResponse("Action must be 'approve', 'reject', 'revoke' or 'rotate'", 400);
  }

  const upstreamPathMap: Record<string, string> = {
    approve: "/api/enroll/approve",
    reject: "/api/enroll/reject",
    revoke: "/api/enroll/revoke",
    rotate: "/api/enroll/rotate",
  };
  const upstreamPath = upstreamPathMap[String(action)];
  const actor = user.username || user.email || "admin";
  try {
    const upstream = await fetch(`${fleetBaseUrl()}${upstreamPath}`, {
      method: "POST",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        ...payload,
        approved_by: actor,
        rejected_by: actor,
        revoked_by: actor,
        rotated_by: actor,
        actor,
      }),
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
    const parsedUpstream = await readUpstreamJsonSafe(upstream);
    if (!parsedUpstream.ok) {
      return errorResponse("Invalid response from the enrollment backend", 502);
    }
    return Response.json(parsedUpstream.data, { status: upstream.status });
  } catch (err) {
    return errorResponse(`Could not process the request: ${err instanceof Error ? err.message : String(err)}`, 502);
  }
}
