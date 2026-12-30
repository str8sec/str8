import { clientIpFromCf, fleetBaseUrl, originAllowed } from "../../../../../lib/requestGuard.ts";
import { resolveAuthorizedSession } from "../../../../../lib/session.ts";
import {
  generateOtp,
  getOtpCooldown,
  maskEmail,
  sendResendEmail,
  sendTelegramOtp,
  storeOtp,
} from "../../../../../lib/twoFactor.ts";

export const runtime = "nodejs";

export async function POST(request: Request): Promise<Response> {
  if (!originAllowed(request)) {
    return Response.json({ error: "Origin not allowed" }, { status: 403 });
  }

  // Step-up 2FA: wajib sudah terautentikasi sebagai Admin terlebih dahulu (faktor pertama)
  const session = await resolveAuthorizedSession(request);
  if (!session) {
    return Response.json({ error: "Sign in before requesting a 2FA code." }, { status: 401 });
  }
  if (session.role !== "admin") {
    return Response.json({ error: "Access denied: administrative 2FA is only for admins." }, { status: 403 });
  }

  const clientIp = clientIpFromCf(request);
  const otpKey = `${session.username}:${clientIp}`;
  const cooldown = getOtpCooldown(otpKey);
  if (cooldown > 0) {
    return Response.json(
      {
        error: `Wait ${cooldown} seconds before requesting a new code.`,
        cooldown,
      },
      { status: 429 },
    );
  }

  const adminEmail = (session.email || process.env.ADMIN_EMAIL || "").trim();
  const resendKey = (process.env.RESEND_API_KEY ?? "").trim();
  let tgToken = (process.env.TELEGRAM_BOT_TOKEN ?? "").trim();
  let tgChatId = (process.env.TELEGRAM_CHAT_ID ?? "").trim();
  if (!tgToken || !tgChatId) {
    const commandToken = (process.env.FLEET_COMMAND_TOKEN ?? "").trim();
    if (commandToken) {
      try {
        const rtRes = await fetch(`${fleetBaseUrl()}/api/settings/runtime-config`, {
          method: "GET",
          headers: {
            Accept: "application/json",
            Authorization: `Bearer ${commandToken}`,
          },
          cache: "no-store",
          signal: AbortSignal.timeout(3_000),
        });
        if (rtRes.ok) {
          const rtData = (await rtRes.json()) as {
            telegram?: { bot_token?: string; chat_id?: string };
          };
          if (!tgToken && rtData.telegram?.bot_token) tgToken = String(rtData.telegram.bot_token).trim();
          if (!tgChatId && rtData.telegram?.chat_id) tgChatId = String(rtData.telegram.chat_id).trim();
        }
      } catch {
        // Fallback silently to env-only values
      }
    }
  }

  const otpCode = generateOtp();
  storeOtp(otpKey, otpCode);

  const [resendResult, tgResult] = await Promise.all([
    sendResendEmail(resendKey, adminEmail, otpCode, clientIp),
    sendTelegramOtp(tgToken, tgChatId, otpCode, clientIp),
  ]);

  const atLeastOneSent = resendResult.success || tgResult.success;
  if (!atLeastOneSent) {
    return Response.json(
      {
        error: "Could not send the verification code by email or Telegram.",
        details: {
          email_error: resendResult.message,
          telegram_error: tgResult.message,
        },
      },
      { status: 502 },
    );
  }

  let channelMsg = `Verification code sent to ${maskEmail(adminEmail)}`;
  if (resendResult.success && tgResult.success) {
    channelMsg = `Verification code sent to ${maskEmail(adminEmail)} and the Telegram bot.`;
  } else if (!resendResult.success && tgResult.success) {
    channelMsg = "Verification code sent to the admin Telegram bot.";
  }

  return Response.json({
    success: true,
    maskedEmail: maskEmail(adminEmail),
    cooldownSeconds: 30,
    expiresInMinutes: 5,
    channels: {
      email: resendResult.success,
      telegram: tgResult.success,
    },
    message: channelMsg,
  });
}
