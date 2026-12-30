import {
  fleetBaseUrl,
  originAllowed,
  readBoundedJson,
  readUpstreamJsonSafe,
} from "../../../../../lib/requestGuard.ts";
import { resolveAuthorizedSession } from "../../../../../lib/session.ts";

export const runtime = "nodejs";
const MAX_BODY_BYTES = 16 * 1024;

function errorResponse(message: string, status: number): Response {
  return Response.json({ error: message }, { status });
}

export async function POST(request: Request): Promise<Response> {
  if (!originAllowed(request)) return errorResponse("Origin not allowed", 403);
  const user = await resolveAuthorizedSession(request);
  if (!user) return errorResponse("Sign in to the dashboard first", 401);
  if (user.role !== "admin" && user.role !== "analyst") {
    return errorResponse("Access denied: only admins and analysts can load AI models", 403);
  }
  const commandToken = process.env.FLEET_COMMAND_TOKEN;
  if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN is not configured", 503);

  const parsed = await readBoundedJson(request, MAX_BODY_BYTES);
  if (!parsed.ok) return errorResponse(parsed.error, parsed.status);

  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/settings/ai/models`, {
      method: "POST",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(parsed.data),
      cache: "no-store",
      signal: AbortSignal.timeout(25_000),
    });
    const parsedUpstream = await readUpstreamJsonSafe(upstream);
    if (!parsedUpstream.ok) {
      return errorResponse("Invalid response from the AI model backend", 502);
    }
    return Response.json(parsedUpstream.data, { status: upstream.status });
  } catch (err) {
    return errorResponse(`Could not load AI models: ${err instanceof Error ? err.message : String(err)}`, 502);
  }
}
