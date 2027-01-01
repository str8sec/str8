import { isHttpsRequest, originAllowed } from "../../../../lib/requestGuard.ts";
import {
  clearCachedUserSession,
  clearCookieHeader,
  MFA_CHALLENGE_COOKIE_NAME,
  MFA_COOKIE_NAME,
  resolveSessionState,
  SESSION_COOKIE_NAME,
} from "../../../../lib/session.ts";

export const runtime = "nodejs";

export async function POST(request: Request): Promise<Response> {
  if (!originAllowed(request)) {
    return Response.json({ error: "Origin not allowed" }, { status: 403 });
  }

  const state = await resolveSessionState(request);
  const hasCfAccess = Boolean(
    (state.authSource === "cloudflare" && state.user) ||
      request.headers.get("cf-access-authenticated-user-email")?.trim() ||
      request.headers.get("cf-access-jwt-assertion")?.trim(),
  );

  if (state.user) {
    clearCachedUserSession({
      email: state.user.email,
      username: state.user.username,
    });
  }
  const secure = isHttpsRequest(request);
  const headers = new Headers();
  headers.append("Set-Cookie", clearCookieHeader(SESSION_COOKIE_NAME, secure));
  headers.append("Set-Cookie", clearCookieHeader(MFA_COOKIE_NAME, secure));
  headers.append("Set-Cookie", clearCookieHeader(MFA_CHALLENGE_COOKIE_NAME, secure));

  return Response.json(
    {
      success: true,
      message: "Signed out",
      cloudflareAccess: hasCfAccess,
      logoutUrl: hasCfAccess ? "/cdn-cgi/access/logout" : null,
    },
    {
      status: 200,
      headers,
    },
  );
}
