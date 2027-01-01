export function fleetBaseUrl(): string {
  const rawBase =
    process.env.FLEET_API_URL ||
    (process.env.NODE_ENV === "production"
      ? "http://host.docker.internal:8080"
      : "http://127.0.0.1:8080");
  return rawBase.split("?")[0].replace(/\/$/, "");
}

export function originAllowed(request: Request): boolean {
  const origin = request.headers.get("origin");
  if (!origin) return false;
  const configured = (process.env.DASHBOARD_ALLOWED_ORIGINS ?? "")
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
  if (configured.length > 0) {
    return configured.includes(origin);
  }
  // Fail-closed di produksi bila DASHBOARD_ALLOWED_ORIGINS belum diset;
  // di dev non-produksi, izinkan hanya same-origin lokal tanpa fallback X-Forwarded-Host.
  if (process.env.NODE_ENV === "production") return false;
  try {
    const parsedOrigin = new URL(origin);
    const parsedReq = new URL(request.url);
    return parsedOrigin.origin === parsedReq.origin;
  } catch {
    return false;
  }
}

export function isHttpsRequest(request: Request): boolean {
  try {
    if (new URL(request.url).protocol === "https:") return true;
  } catch {
    // ignore invalid URL
  }
  const xfProto = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
  if (xfProto === "https") return true;
  return request.headers.get("origin")?.startsWith("https://") === true;
}

const SAFE_HOST_RE = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::\d{1,5})?$/;

function isValidHostHeader(host: string): boolean {
  if (!host || !SAFE_HOST_RE.test(host) || host.includes("..")) return false;
  const colonIdx = host.lastIndexOf(":");
  if (colonIdx !== -1) {
    const port = Number(host.slice(colonIdx + 1));
    if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
  }
  return true;
}

export function resolveForwardedOrigin(request: Request): { host: string; proto: "http" | "https" } {
  for (const configured of [process.env.PUBLIC_ENROLL_URL, process.env.PUBLIC_SOAR_URL]) {
    const trimmed = (configured ?? "").trim();
    if (!trimmed) continue;
    try {
      const parsed = new URL(trimmed);
      if ((parsed.protocol === "http:" || parsed.protocol === "https:") && isValidHostHeader(parsed.host)) {
        return {
          host: parsed.host,
          proto: parsed.protocol === "https:" ? "https" : "http",
        };
      }
    } catch {
      // Ignore malformed configured URL and fall through.
    }
  }

  const reqUrl = new URL(request.url);
  const trustProxy = process.env.TRUST_PROXY_IP_HEADERS === "true";
  const rawHost =
    (
      (trustProxy ? request.headers.get("x-forwarded-host") : null) ||
      request.headers.get("host") ||
      reqUrl.host ||
      ""
    )
      .split(",")[0]
      ?.trim() || "";
  const host = isValidHostHeader(rawHost) ? rawHost : "";

  let proto: "http" | "https" = reqUrl.protocol === "https:" ? "https" : "http";
  if (trustProxy) {
    const rawProto = (request.headers.get("x-forwarded-proto") || "").split(",")[0]?.trim().toLowerCase();
    if (rawProto === "https" || rawProto === "http") {
      proto = rawProto;
    }
  }
  return { host, proto };
}

export function clientIpFromCf(request: Request): string {
  const trustCf =
    Boolean((process.env.CF_ACCESS_AUD ?? "").trim()) ||
    process.env.TRUST_CF_HEADERS === "true" ||
    process.env.TRUST_PROXY_IP_HEADERS === "true";
  if (trustCf) {
    const cf = request.headers.get("cf-connecting-ip")?.trim();
    if (cf && /^[0-9a-fA-F:.]{3,64}$/.test(cf)) return cf;
  }
  if (process.env.TRUST_PROXY_IP_HEADERS === "true") {
    const realIp = request.headers.get("x-real-ip")?.trim();
    if (realIp && /^[0-9a-fA-F:.]{3,64}$/.test(realIp)) return realIp;
    const xff = request.headers.get("x-forwarded-for");
    if (xff) {
      const parts = xff.split(",").map((p) => p.trim()).filter(Boolean);
      const rightmost = parts[parts.length - 1];
      if (rightmost && /^[0-9a-fA-F:.]{3,64}$/.test(rightmost)) return rightmost;
    }
  }
  return "local-client";
}

const M2M_KEY_PREFIX = "soar_live_";

export function extractM2MBearer(request: Request): string | null {
  const auth = (request.headers.get("authorization") ?? "").trim();
  if (auth.toLowerCase().startsWith("bearer ")) {
    const token = auth.slice(7).trim();
    if (token.startsWith(M2M_KEY_PREFIX) && token.length > M2M_KEY_PREFIX.length && !/\s/.test(token)) {
      return token;
    }
  }
  const apiKey = (request.headers.get("x-api-key") ?? "").trim();
  if (apiKey.startsWith(M2M_KEY_PREFIX) && apiKey.length > M2M_KEY_PREFIX.length && !/\s/.test(apiKey)) {
    return apiKey;
  }
  return null;
}

export async function readUpstreamJsonSafe<T = Record<string, unknown>>(
  res: Response,
): Promise<{ ok: true; data: T } | { ok: false; raw: string }> {
  let raw = "";
  try {
    raw = await res.text();
  } catch {
    return { ok: false, raw: "" };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, raw: "" };
  }
  try {
    return { ok: true, data: JSON.parse(trimmed) as T };
  } catch {
    return { ok: false, raw: trimmed.slice(0, 500) };
  }
}

export async function readBoundedJson(
  request: Request,
  maxBytes = 65536,
): Promise<{ ok: true; data: unknown } | { ok: false; status: number; error: string }> {
  const contentLength = request.headers.get("content-length");
  if (contentLength) {
    const declared = Number(contentLength);
    if (!Number.isFinite(declared) || declared < 0) {
      return { ok: false, status: 400, error: "Invalid Content-Length header" };
    }
    if (declared > maxBytes) {
      return { ok: false, status: 413, error: "The request is too large" };
    }
  }
  const reader = request.body?.getReader();
  if (!reader) {
    return { ok: true, data: {} };
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { ok: false, status: 413, error: "The request is too large" };
      }
      chunks.push(value);
    }
  }
  const raw = Buffer.concat(chunks).toString("utf-8").trim();
  if (!raw) return { ok: true, data: {} };
  try {
    return { ok: true, data: JSON.parse(raw) };
  } catch {
    return { ok: false, status: 400, error: "Invalid JSON" };
  }
}

export class SlidingWindowLimiter {
  private readonly buckets = new Map<string, number[]>();
  private readonly maxAttempts: number;
  private readonly windowMs: number;
  private readonly maxKeys: number;

  constructor(maxAttempts = 5, windowMs = 15 * 60 * 1000, maxKeys = 2000) {
    this.maxAttempts = maxAttempts;
    this.windowMs = windowMs;
    this.maxKeys = maxKeys;
  }

  check(key: string, now = Date.now()): { allowed: boolean; retryAfterSecs: number } {
    const recent = (this.buckets.get(key) ?? []).filter((ts) => now - ts < this.windowMs);
    if (recent.length >= this.maxAttempts) {
      const oldest = recent[0] ?? now;
      const retryAfterSecs = Math.max(1, Math.ceil((this.windowMs - (now - oldest)) / 1000));
      this.buckets.set(key, recent);
      return { allowed: false, retryAfterSecs };
    }
    if (recent.length > 0) {
      this.buckets.set(key, recent);
    } else {
      this.buckets.delete(key);
    }
    return { allowed: true, retryAfterSecs: 0 };
  }

  recordFailure(key: string, now = Date.now()): void {
    const recent = (this.buckets.get(key) ?? []).filter((ts) => now - ts < this.windowMs);
    recent.push(now);
    this.buckets.set(key, recent);
    if (this.buckets.size > this.maxKeys) {
      const firstKey = this.buckets.keys().next().value;
      if (firstKey !== undefined) this.buckets.delete(firstKey);
    }
  }

  clear(key: string): void {
    this.buckets.delete(key);
  }
}

export async function proxyAuthenticatedFleetGet(
  request: Request,
  upstreamPath: string,
  resolveSession: (req: Request) => Promise<{ username: string; role: string } | null>,
  timeoutMs = 15_000,
): Promise<Response> {
  const m2mKey = extractM2MBearer(request);
  let upstreamAuth = "";
  if (m2mKey) {
    upstreamAuth = `Bearer ${m2mKey}`;
  } else {
    const user = await resolveSession(request);
    if (!user) {
      return Response.json({ error: "Sign in to the dashboard first" }, { status: 401 });
    }
    const commandToken = process.env.FLEET_COMMAND_TOKEN;
    if (!commandToken) {
      return Response.json({ error: "FLEET_COMMAND_TOKEN is not configured" }, { status: 503 });
    }
    upstreamAuth = `Bearer ${commandToken}`;
  }
  const url = new URL(request.url);
  const qs = url.searchParams.toString();
  const target = `${fleetBaseUrl()}${upstreamPath}${qs ? `?${qs}` : ""}`;
  try {
    const upstream = await fetch(target, {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: upstreamAuth,
      },
      cache: "no-store",
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await upstream.text();
    return new Response(text, {
      status: upstream.status,
      headers: {
        "Content-Type": upstream.headers.get("content-type") || "application/json",
        "Cache-Control": "no-store",
      },
    });
  } catch (err) {
    return Response.json(
      { error: `Could not reach the fleet backend: ${err instanceof Error ? err.message : String(err)}` },
      { status: 502 },
    );
  }
}
