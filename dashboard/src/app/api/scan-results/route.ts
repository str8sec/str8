import {
  fleetBaseUrl,
  originAllowed,
  proxyAuthenticatedFleetGet,
  readBoundedJson,
  readUpstreamJsonSafe,
} from "../../../lib/requestGuard.ts";
import { resolveAuthorizedSession } from "../../../lib/session.ts";

export const runtime = "nodejs";
const MAX_BODY_BYTES = 2048;

export async function GET(request: Request): Promise<Response> {
  return proxyAuthenticatedFleetGet(request, "/api/scan-results", resolveAuthorizedSession);
}

export async function POST(request: Request): Promise<Response> {
  if (!originAllowed(request)) {
    return Response.json({ error: "Origin tidak diizinkan" }, { status: 403 });
  }
  const user = await resolveAuthorizedSession(request);
  if (!user) {
    return Response.json({ error: "Login dashboard diperlukan" }, { status: 401 });
  }
  if (user.role !== "admin" && user.role !== "analyst") {
    return Response.json(
      { error: "Akses ditolak: Hanya role 'admin' atau 'analyst' yang dapat memicu analisis AI scan" },
      { status: 403 },
    );
  }
  const commandToken = process.env.FLEET_COMMAND_TOKEN;
  if (!commandToken) {
    return Response.json({ error: "FLEET_COMMAND_TOKEN belum dikonfigurasi" }, { status: 503 });
  }

  const parsed = await readBoundedJson(request, MAX_BODY_BYTES);
  if (!parsed.ok) {
    return Response.json({ error: parsed.error }, { status: parsed.status });
  }
  const body = parsed.data as Record<string, unknown>;
  const agentId = typeof body?.agent_id === "string" ? body.agent_id.trim() : "";
  if (!agentId) {
    return Response.json({ error: "Parameter 'agent_id' wajib diisi" }, { status: 400 });
  }

  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/scan-results/analyze`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
      },
      body: JSON.stringify({ agent_id: agentId }),
      cache: "no-store",
      signal: AbortSignal.timeout(55_000),
    });
    const parsedUpstream = await readUpstreamJsonSafe(upstream);
    if (!parsedUpstream.ok) {
      return Response.json({ error: "Respons backend analisis scan tidak valid" }, { status: 502 });
    }
    return Response.json(parsedUpstream.data, { status: upstream.status });
  } catch (err) {
    return Response.json(
      { error: `Gagal menjalankan analisis AI scan: ${err instanceof Error ? err.message : String(err)}` },
      { status: 502 },
    );
  }
}
