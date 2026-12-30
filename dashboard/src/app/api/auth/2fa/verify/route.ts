import {
  clientIpFromCf,
  isHttpsRequest,
  originAllowed,
  readBoundedJson,
} from "../../../../../lib/requestGuard.ts";
import {
  createSessionToken,
  resolveAuthorizedSession,
  sessionCookie,
  touchUserLastLogin,
  validLoginToken,
} from "../../../../../lib/session.ts";
import { verifyStoredOtp } from "../../../../../lib/twoFactor.ts";

export const runtime = "nodejs";

export async function POST(request: Request): Promise<Response> {
  if (!originAllowed(request)) {
    return Response.json({ error: "Origin not allowed" }, { status: 403 });
  }

  const session = await resolveAuthorizedSession(request);
  if (!session) {
    return Response.json({ error: "Sign in before verifying 2FA." }, { status: 401 });
  }
  if (session.role !== "admin") {
    return Response.json({ error: "Access denied: admins only." }, { status: 403 });
  }

  const expectedToken = process.env.DASHBOARD_LOGIN_TOKEN ?? "";
  if (!validLoginToken(expectedToken)) {
    return Response.json({ error: "Dashboard authentication is not configured on the server" }, { status: 503 });
  }

  const parsed = await readBoundedJson(request, 2048);
  if (!parsed.ok) {
    return Response.json({ error: parsed.error }, { status: parsed.status });
  }

  const body = parsed.data;
  if (
    typeof body !== "object" ||
    body === null ||
    !("code" in body) ||
    typeof (body as { code?: unknown }).code !== "string"
  ) {
    return Response.json({ error: "Parameter 'code' is required" }, { status: 400 });
  }

  const clientIp = clientIpFromCf(request);
  const otpKey = `${session.username}:${clientIp}`;
  const result = verifyStoredOtp(otpKey, (body as { code: string }).code);

  if (!result.success) {
    return Response.json({ error: result.error || "Invalid verification code" }, { status: 401 });
  }

  const adminEmail = (session.email || process.env.ADMIN_EMAIL || "").trim();
  await touchUserLastLogin({ username: session.username, email: adminEmail });
  const token = createSessionToken(expectedToken, {
    username: session.username,
    role: "admin",
    email: adminEmail,
    name: session.name || "str8 Administrator",
    tokenVersion: session.tokenVersion ?? 1,
  });
  const secure = isHttpsRequest(request);

  return Response.json(
    { success: true, message: "2FA verified. Access granted." },
    {
      status: 200,
      headers: { "Set-Cookie": sessionCookie(token, secure) },
    },
  );
}
