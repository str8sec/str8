import {
  extractM2MBearer,
  fleetBaseUrl,
  originAllowed,
  readUpstreamJsonSafe,
} from "../../../lib/requestGuard.ts";
import { resolveAuthorizedSession, sessionFromRequest } from "../../../lib/session.ts";

export const runtime = "nodejs";

const MAX_BODY_BYTES = 8 * 1024;
const MAX_AGENT_ID_LENGTH = 64;
const MAX_TARGET_LENGTH = 4096;
const ACTIONS = new Set(["quarantine", "sinkhole", "unsinkhole", "scan", "restore"]);

type CommandPayload = {
  agent_id: string;
  action: string;
  target: string;
  by: string;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fleetCommandUrl(value: string): URL | null {
  try {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol)) return null;
    if (url.username || url.password || url.search || url.hash) return null;
    return new URL('/api/commands', url);
  } catch {
    return null;
  }
}

function errorResponse(message: string, status: number): Response {
  return Response.json({ error: message }, { status });
}

async function readJsonBody(request: Request): Promise<unknown> {
  const declaredLength = request.headers.get("content-length");
  if (declaredLength !== null) {
    const length = Number(declaredLength);
    if (!Number.isSafeInteger(length) || length < 0) {
      throw new SyntaxError("Content-Length tidak valid");
    }
    if (length > MAX_BODY_BYTES) {
      throw new RangeError("body command terlalu besar");
    }
  }
  if (!request.body) {
    throw new SyntaxError("body command tidak valid");
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (true) {
    const result = await reader.read();
    if (result.done) break;
    size += result.value.byteLength;
    if (size > MAX_BODY_BYTES) {
      await reader.cancel();
      throw new RangeError("body command terlalu besar");
    }
    chunks.push(result.value);
  }
  const body = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return JSON.parse(new TextDecoder().decode(body));
}

export async function GET(request: Request): Promise<Response> {
  const authHeader = (request.headers.get("authorization") ?? "").trim();
  if (!authHeader.toLowerCase().startsWith("bearer ") || authHeader.length <= 7) {
    return errorResponse("unauthorized", 401);
  }
  const reqUrl = new URL(request.url);
  const agentId = (reqUrl.searchParams.get("agent_id") ?? "").trim();
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(agentId)) {
    return errorResponse("agent_id tidak valid", 400);
  }
  const commandUrl = fleetCommandUrl(process.env.FLEET_API_URL || fleetBaseUrl());
  if (!commandUrl) {
    return errorResponse("command service belum dikonfigurasi", 503);
  }
  commandUrl.searchParams.set("agent_id", agentId);
  try {
    const upstream = await fetch(commandUrl, {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: authHeader,
      },
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
    });
    const text = await upstream.text();
    return new Response(text, {
      status: upstream.status,
      headers: {
        "Content-Type": upstream.headers.get("content-type") || "application/json",
        "Cache-Control": "no-store",
      },
    });
  } catch {
    return errorResponse("fleet monitor tidak dapat dihubungi", 502);
  }
}

export async function POST(request: Request): Promise<Response> {
  const m2mKey = extractM2MBearer(request);
  const isM2M = Boolean(m2mKey && !sessionFromRequest(request));

  const fleetUrl = process.env.FLEET_API_URL || fleetBaseUrl();
  const commandUrl = fleetCommandUrl(fleetUrl);

  let upstreamAuth = "";
  let actor = "dashboard";

  if (isM2M && m2mKey) {
    if (!commandUrl) {
      return errorResponse("command service belum dikonfigurasi", 503);
    }
    upstreamAuth = `Bearer ${m2mKey}`;
    actor = "m2m";
  } else {
    const sessionUser = await resolveAuthorizedSession(request);
    if (!sessionUser) {
      return errorResponse("login dashboard diperlukan", 401);
    }
    if (sessionUser.role === "viewer") {
      return errorResponse(
        "Akses ditolak: Role 'viewer' tidak memiliki izin untuk mengeksekusi aksi mitigasi",
        403,
      );
    }
    if (!originAllowed(request)) {
      return errorResponse("origin tidak diizinkan", 403);
    }

    const commandToken = process.env.FLEET_COMMAND_TOKEN;
    if (!commandToken || !commandUrl) {
      return errorResponse("command service belum dikonfigurasi", 503);
    }
    upstreamAuth = `Bearer ${commandToken}`;
    actor = sessionUser.email || sessionUser.username;
  }

  const contentType = request.headers.get("content-type") ?? "";
  if (contentType.split(";", 1)[0].trim().toLowerCase() !== "application/json") {
    return errorResponse("Content-Type harus application/json", 415);
  }

  let body: unknown;
  try {
    body = await readJsonBody(request);
  } catch (error) {
    if (error instanceof RangeError) {
      return errorResponse(error.message, 413);
    }
    return errorResponse("body command tidak valid", 400);
  }
  if (!isRecord(body)) {
    return errorResponse("body command harus object", 400);
  }

  const { agent_id, action, target } = body;
  if (
    typeof agent_id !== "string" ||
    typeof action !== "string" ||
    typeof target !== "string"
  ) {
    return errorResponse("command tidak valid", 400);
  }
  const normalizedAgentId = agent_id.trim();
  const normalizedAction = action.trim();
  const normalizedTarget = target.trim();
  if (
    !/^[A-Za-z0-9._-]{1,64}$/.test(normalizedAgentId) ||
    normalizedAgentId.length > MAX_AGENT_ID_LENGTH ||
    !ACTIONS.has(normalizedAction) ||
    !normalizedTarget ||
    normalizedTarget.length > MAX_TARGET_LENGTH ||
    [...normalizedTarget].some((char) => char.charCodeAt(0) < 32)
  ) {
    return errorResponse("command tidak valid", 400);
  }

  const command: CommandPayload = {
    agent_id: normalizedAgentId,
    action: normalizedAction,
    target: normalizedTarget,
    by: actor,
  };

  let upstream: Response;
  try {
    upstream = await fetch(commandUrl, {
      method: "POST",
      headers: {
        Accept: "application/json",
        Authorization: upstreamAuth,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(command),
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    return errorResponse("fleet monitor tidak dapat dihubungi", 502);
  }

  const parsedUpstream = await readUpstreamJsonSafe<Record<string, unknown>>(upstream);
  if (!parsedUpstream.ok) {
    if (isM2M && (upstream.status === 401 || upstream.status === 403)) {
      return errorResponse("unauthorized", upstream.status);
    }
    return errorResponse("respons fleet monitor tidak valid", 502);
  }

  if (!upstream.ok) {
    const upstreamErr =
      typeof parsedUpstream.data?.error === "string" ? parsedUpstream.data.error.trim().slice(0, 240) : "";
    if (
      upstream.status === 400 ||
      upstream.status === 404 ||
      upstream.status === 429 ||
      (isM2M && (upstream.status === 401 || upstream.status === 403))
    ) {
      return errorResponse(upstreamErr || "fleet monitor menolak command", upstream.status);
    }
    return errorResponse("fleet monitor menolak command", 502);
  }

  return Response.json(parsedUpstream.data, { status: 200 });
}
