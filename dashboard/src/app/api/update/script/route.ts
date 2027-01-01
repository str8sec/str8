import { fleetBaseUrl, resolveForwardedOrigin } from "../../../../lib/requestGuard.ts";

export const runtime = "nodejs";

export async function GET(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const osParam = (url.searchParams.get("os") || "linux").toLowerCase();
  const scriptPaths: Record<string, string> = {
    linux: "/api/update/script/linux",
    windows: "/api/update/script/windows",
    macos: "/api/update/script/macos",
  };
  const scriptPath = scriptPaths[osParam] || "/api/update/script/linux";
  const upstreamUrl = `${fleetBaseUrl()}${scriptPath}`;

  const { host: safeHost, proto: safeProto } = resolveForwardedOrigin(request);

  try {
    const headers: Record<string, string> = { Accept: "text/plain" };
    if (safeHost) headers["X-Forwarded-Host"] = safeHost;
    headers["X-Forwarded-Proto"] = safeProto;

    const upstream = await fetch(upstreamUrl, {
      method: "GET",
      headers,
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });

    const scriptText = await upstream.text();
    return new Response(scriptText, {
      status: upstream.status,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-cache, no-store, must-revalidate",
      },
    });
  } catch {
    return new Response('echo "Could not download the update script from the str8 server"; exit 1\n', {
      status: 502,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  }
}
