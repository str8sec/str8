import { fleetBaseUrl } from "../../../../lib/requestGuard.ts";
import { resolveSessionState } from "../../../../lib/session.ts";

export const runtime = "nodejs";

async function checkFirstRunSetupRequired(): Promise<boolean> {
  const commandToken = process.env.FLEET_COMMAND_TOKEN ?? "";
  if (!commandToken) return false;
  try {
    const res = await fetch(`${fleetBaseUrl()}/api/auth/setup`, {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
      },
      cache: "no-store",
      signal: AbortSignal.timeout(2_000),
    });
    if (!res.ok) return false;
    const data = (await res.json()) as { setup_required?: boolean };
    return Boolean(data.setup_required);
  } catch {
    return false;
  }
}

export async function GET(request: Request): Promise<Response> {
  const state = await resolveSessionState(request);
  if (!state.user) {
    const setupRequired = await checkFirstRunSetupRequired();
    return Response.json(
      {
        authenticated: false,
        mfa_required: false,
        setup_required: setupRequired,
        user: null,
      },
      { status: 200 },
    );
  }

  const publicUser = {
    username: state.user.username,
    role: state.user.role,
    email: state.user.email || "",
    name: state.user.name || state.user.username,
    totp_enabled: Boolean(state.user.totpEnabled || state.mfaPending),
  };

  if (state.mfaPending) {
    return Response.json(
      {
        authenticated: false,
        mfa_required: true,
        auth_source: state.authSource,
        user: publicUser,
      },
      { status: 200 },
    );
  }

  return Response.json(
    {
      authenticated: true,
      mfa_required: false,
      auth_source: state.authSource,
      user: publicUser,
    },
    { status: 200 },
  );
}
