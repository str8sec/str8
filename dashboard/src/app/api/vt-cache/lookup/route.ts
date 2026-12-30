import {
  extractM2MBearer,
  fleetBaseUrl,
  originAllowed,
  readBoundedJson,
  readUpstreamJsonSafe,
} from "../../../../lib/requestGuard.ts";
import { resolveAuthorizedSession, sessionFromRequest } from "../../../../lib/session.ts";

export const runtime = "nodejs";
const MAX_BODY_BYTES = 8 * 1024;

function errorResponse(message: string, status: number): Response {
  return Response.json({ error: message }, { status });
}

export async function POST(request: Request): Promise<Response> {
  const m2mKey = extractM2MBearer(request);
  const isM2M = Boolean(m2mKey && !sessionFromRequest(request));

  let upstreamAuth = "";
  if (isM2M && m2mKey) {
    upstreamAuth = `Bearer ${m2mKey}`;
  } else {
    if (!originAllowed(request)) {
      return errorResponse("Origin not allowed", 403);
    }
    const user = await resolveAuthorizedSession(request);
    if (!user) {
      return errorResponse("Sign in to the dashboard first", 401);
    }
    const commandToken = process.env.FLEET_COMMAND_TOKEN;
    if (!commandToken) {
      return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);
    }
    upstreamAuth = `Bearer ${commandToken}`;
  }

  const parsed = await readBoundedJson(request, MAX_BODY_BYTES);
  if (!parsed.ok) return errorResponse(parsed.error, parsed.status);
  if (typeof parsed.data !== "object" || parsed.data === null || Array.isArray(parsed.data)) {
    return errorResponse("The body must be a JSON object", 400);
  }

  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/vt-cache/lookup`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: upstreamAuth,
      },
      body: JSON.stringify(parsed.data),
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
    const parsedUpstream = await readUpstreamJsonSafe(upstream);
    if (!parsedUpstream.ok) {
      return errorResponse("Invalid response from the vt-cache backend", 502);
    }
    return Response.json(parsedUpstream.data, { status: upstream.status });
  } catch (err) {
    return errorResponse(
      `Could not reach the vt-cache backend: ${err instanceof Error ? err.message : String(err)}`,
      502,
    );
  }
}
