import { createHmac, createPublicKey, createVerify, timingSafeEqual, type JsonWebKey } from "node:crypto";
import { fleetBaseUrl } from "./requestGuard.ts";

export const SESSION_COOKIE_NAME = "soar_session";
export const MFA_COOKIE_NAME = "soar_mfa";
export const MFA_CHALLENGE_COOKIE_NAME = "soar_mfa_challenge";
const SESSION_TTL_SECONDS = 8 * 60 * 60;
const MFA_CHALLENGE_TTL_SECONDS = 5 * 60;

export type UserRole = "admin" | "analyst" | "viewer";

export interface SessionUser {
  username: string;
  role: UserRole;
  email?: string;
  name?: string;
  totpEnabled?: boolean;
  tokenVersion?: number;
}

export interface SessionResolution {
  user: SessionUser | null;
  mfaPending: boolean;
  authSource: "cloudflare" | "cookie" | null;
}

export function secretMatches(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
}

export function validLoginToken(value: string): boolean {
  return (
    value.length >= 32 &&
    !["your-", "isi-dengan", "replace-", "generate-"].some((prefix) =>
      value.toLowerCase().startsWith(prefix),
    )
  );
}

function legacySignature(expires: string, secret: string): string {
  return createHmac("sha256", secret).update(`soar-session:${expires}`).digest("base64url");
}

function userSessionSignature(expires: string, payloadEncoded: string, secret: string): string {
  return createHmac("sha256", secret).update(`soar-session:${expires}:${payloadEncoded}`).digest("base64url");
}

export function createSessionToken(
  secret: string,
  user?: SessionUser,
  now = Date.now(),
): string {
  const expires = String(Math.floor(now / 1000) + SESSION_TTL_SECONDS);
  if (!user) {
    return `${expires}.${legacySignature(expires, secret)}`;
  }
  const payloadEncoded = Buffer.from(JSON.stringify(user)).toString("base64url");
  const sig = userSessionSignature(expires, payloadEncoded, secret);
  return `${expires}.${payloadEncoded}.${sig}`;
}

export function parseSession(
  value: string,
  secret: string,
  now = Date.now(),
): { valid: boolean; user?: SessionUser; expires?: number } {
  if (!value) return { valid: false };
  const parts = value.split(".");
  if (parts.length === 2) {
    const [expires, sig] = parts;
    if (!expires || !sig || !/^\d+$/.test(expires)) return { valid: false };
    if (Number(expires) <= Math.floor(now / 1000)) return { valid: false };
    const valid = secretMatches(sig, legacySignature(expires, secret));
    if (!valid) return { valid: false };
    return {
      valid: true,
      expires: Number(expires),
      user: {
        username: "master_admin",
        role: "admin",
        name: "Administrator",
      },
    };
  }
  if (parts.length === 3) {
    const [expires, payloadEncoded, sig] = parts;
    if (!expires || !payloadEncoded || !sig || !/^\d+$/.test(expires)) return { valid: false };
    if (Number(expires) <= Math.floor(now / 1000)) return { valid: false };
    const valid = secretMatches(sig, userSessionSignature(expires, payloadEncoded, secret));
    if (!valid) return { valid: false };
    try {
      const decodedJson = Buffer.from(payloadEncoded, "base64url").toString("utf-8");
      const user = JSON.parse(decodedJson) as SessionUser;
      if (!user.username || !["admin", "analyst", "viewer"].includes(user.role)) {
        return { valid: false };
      }
      return { valid: true, expires: Number(expires), user };
    } catch {
      return { valid: false };
    }
  }
  return { valid: false };
}

export function isValidSession(value: string, secret: string, now = Date.now()): boolean {
  return parseSession(value, secret, now).valid;
}

export function cookieValueFromRequest(request: Request, cookieName: string): string | null {
  const prefix = `${cookieName}=`;
  const value = (request.headers.get("cookie") ?? "")
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith(prefix));
  return value ? value.slice(prefix.length) : null;
}

export function sessionFromRequest(request: Request): string | null {
  return cookieValueFromRequest(request, SESSION_COOKIE_NAME);
}

export interface MfaChallengePayload {
  username: string;
  role: UserRole;
  email?: string;
  name?: string;
  tokenVersion?: number;
}

function mfaChallengeSignature(expires: string, payloadEncoded: string, secret: string): string {
  return createHmac("sha256", secret).update(`soar-mfa-challenge:${expires}:${payloadEncoded}`).digest("base64url");
}

export function createMfaChallengeToken(
  secret: string,
  user: MfaChallengePayload,
  now = Date.now(),
): string {
  const expires = String(Math.floor(now / 1000) + MFA_CHALLENGE_TTL_SECONDS);
  const payloadEncoded = Buffer.from(JSON.stringify(user)).toString("base64url");
  const sig = mfaChallengeSignature(expires, payloadEncoded, secret);
  return `${expires}.${payloadEncoded}.${sig}`;
}

export function parseMfaChallengeToken(
  token: string,
  secret: string,
  now = Date.now(),
): { valid: boolean; user?: MfaChallengePayload } {
  if (!token || !secret) return { valid: false };
  const parts = token.split(".");
  if (parts.length !== 3) return { valid: false };
  const [expires, payloadEncoded, sig] = parts;
  if (!expires || !payloadEncoded || !sig || !/^\d+$/.test(expires)) return { valid: false };
  if (Number(expires) <= Math.floor(now / 1000)) return { valid: false };
  if (!secretMatches(sig, mfaChallengeSignature(expires, payloadEncoded, secret))) return { valid: false };
  try {
    const user = JSON.parse(Buffer.from(payloadEncoded, "base64url").toString("utf-8")) as MfaChallengePayload;
    if (!user.username || !["admin", "analyst", "viewer"].includes(user.role)) return { valid: false };
    return { valid: true, user };
  } catch {
    return { valid: false };
  }
}

function mfaSessionSignature(expires: string, identityB64: string, secret: string): string {
  return createHmac("sha256", secret).update(`soar-mfa-ok:${expires}:${identityB64}`).digest("base64url");
}

export function createMfaSessionCookieValue(secret: string, identity: string, now = Date.now()): string {
  const expires = String(Math.floor(now / 1000) + SESSION_TTL_SECONDS);
  const identityB64 = Buffer.from(identity.trim().toLowerCase()).toString("base64url");
  const sig = mfaSessionSignature(expires, identityB64, secret);
  return `${expires}.${identityB64}.${sig}`;
}

export function isValidMfaSessionCookie(
  value: string,
  secret: string,
  identity: string,
  now = Date.now(),
): boolean {
  if (!value || !secret || !identity) return false;
  const parts = value.split(".");
  if (parts.length !== 3) return false;
  const [expires, identityB64, sig] = parts;
  if (!expires || !identityB64 || !sig || !/^\d+$/.test(expires)) return false;
  if (Number(expires) <= Math.floor(now / 1000)) return false;
  if (!secretMatches(sig, mfaSessionSignature(expires, identityB64, secret))) return false;
  try {
    const decoded = Buffer.from(identityB64, "base64url").toString("utf-8");
    return decoded === identity.trim().toLowerCase();
  } catch {
    return false;
  }
}

export function mfaSessionCookie(value: string, secure: boolean): string {
  const attributes = [
    `${MFA_COOKIE_NAME}=${value}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${SESSION_TTL_SECONDS}`,
  ];
  if (secure) attributes.push("Secure");
  return attributes.join("; ");
}

export function mfaChallengeCookie(value: string, secure: boolean): string {
  const attributes = [
    `${MFA_CHALLENGE_COOKIE_NAME}=${value}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${MFA_CHALLENGE_TTL_SECONDS}`,
  ];
  if (secure) attributes.push("Secure");
  return attributes.join("; ");
}

export function clearCookieHeader(cookieName: string, secure: boolean): string {
  return `${cookieName}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure ? "; Secure" : ""}`;
}

const MAX_SESSION_CACHE_ENTRIES = 2000;
const COOKIE_REVALIDATION_TTL_MS = 30_000;
const emailRoleCache = new Map<string, { user: SessionUser; expires: number }>();
const emailCacheEpochs = new Map<string, number>();
let globalEmailCacheEpoch = 0;
const cfJwtCache = new Map<string, { email: string; expires: number }>();
const lastTouchCache = new Map<string, number>();
const cookieValidationCache = new Map<string, { valid: boolean; expires: number; user?: SessionUser }>();
const cookieValidationEpochs = new Map<string, number>();
let globalCookieEpoch = 0;

function setBoundedCache<T>(cache: Map<string, T>, key: string, value: T): void {
  if (cache.size >= MAX_SESSION_CACHE_ENTRIES && !cache.has(key)) {
    const oldestKey = cache.keys().next().value;
    if (oldestKey !== undefined) cache.delete(oldestKey);
  }
  cache.set(key, value);
}

function invalidateCookieCacheForUsername(username?: string | null): void {
  const cleanUser = username?.trim().toLowerCase();
  if (!cleanUser) return;
  cookieValidationEpochs.set(cleanUser, (cookieValidationEpochs.get(cleanUser) ?? 0) + 1);
  const prefix = `${cleanUser}:`;
  for (const key of cookieValidationCache.keys()) {
    if (key.startsWith(prefix)) cookieValidationCache.delete(key);
  }
}

/** Hapus cache role email Cloudflare Access & revalidasi cookie lokal. */
export function clearCachedEmailSession(email?: string | null): void {
  const normalized = email?.trim().toLowerCase();
  if (normalized) {
    emailCacheEpochs.set(normalized, (emailCacheEpochs.get(normalized) ?? 0) + 1);
    emailRoleCache.delete(normalized);
    for (const [jwtKey, entry] of cfJwtCache.entries()) {
      if (entry.email === normalized) cfJwtCache.delete(jwtKey);
    }
    for (const [cookieKey, entry] of cookieValidationCache.entries()) {
      if ((entry.user?.email ?? "").toLowerCase() === normalized) {
        cookieValidationCache.delete(cookieKey);
      }
    }
    return;
  }
  clearAllCachedEmailSessions();
}

export function clearCachedUserSession(identity?: {
  email?: string | null;
  username?: string | null;
}): void {
  const hasEmail = Boolean(identity?.email?.trim());
  const hasUsername = Boolean(identity?.username?.trim());
  if (!hasEmail && !hasUsername) {
    clearAllCachedEmailSessions();
    return;
  }
  if (hasEmail) clearCachedEmailSession(identity?.email);
  if (hasUsername) invalidateCookieCacheForUsername(identity?.username);
}

export function clearAllCachedEmailSessions(): void {
  globalEmailCacheEpoch += 1;
  globalCookieEpoch += 1;
  emailRoleCache.clear();
  cfJwtCache.clear();
  cookieValidationCache.clear();
}

// --- Cloudflare Access JWT (RS256) JWKS Verification ---
type CfJwk = JsonWebKey & { kid?: string };
let cfJwksCache: { domain: string; keys: CfJwk[]; expires: number } | null = null;

export function clearCfJwksCache(): void {
  cfJwksCache = null;
}

async function fetchCfJwks(teamDomain: string, now: number, forceRefresh = false): Promise<CfJwk[]> {
  if (!forceRefresh && cfJwksCache && cfJwksCache.domain === teamDomain && cfJwksCache.expires > now) {
    return cfJwksCache.keys;
  }
  const cleanDomain = teamDomain.replace(/^https?:\/\//, "").replace(/\/+$/, "");
  const certsUrl = `https://${cleanDomain}/cdn-cgi/access/certs`;
  const res = await fetch(certsUrl, {
    method: "GET",
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal: AbortSignal.timeout(4000),
  });
  if (!res.ok) return [];
  const body = (await res.json()) as { keys?: CfJwk[] };
  const keys = Array.isArray(body?.keys) ? body.keys : [];
  cfJwksCache = { domain: teamDomain, keys, expires: now + 10 * 60_000 };
  return keys;
}

export async function verifyCloudflareAccessJwt(
  jwtToken: string,
  teamDomain: string,
  expectedAud: string,
  now = Date.now(),
  jwksOverride?: CfJwk[],
): Promise<{ valid: boolean; email?: string; expMs?: number }> {
  const parts = jwtToken.trim().split(".");
  if (parts.length !== 3) return { valid: false };
  const [headerB64, payloadB64, sigB64] = parts;
  try {
    const header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf-8")) as {
      alg?: string;
      kid?: string;
    };
    if (header.alg !== "RS256" || !header.kid) return { valid: false };

    const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf-8")) as {
      aud?: string | string[];
      exp?: number;
      nbf?: number;
      email?: string;
    };
    const nowSec = Math.floor(now / 1000);
    if (typeof payload.exp !== "number" || payload.exp <= nowSec) return { valid: false };
    if (typeof payload.nbf === "number" && payload.nbf > nowSec + 60) return { valid: false };

    const audList = Array.isArray(payload.aud) ? payload.aud : typeof payload.aud === "string" ? [payload.aud] : [];
    if (!expectedAud || !audList.includes(expectedAud)) return { valid: false };

    let keys = jwksOverride ?? (await fetchCfJwks(teamDomain, now));
    let jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk && !jwksOverride) {
      keys = await fetchCfJwks(teamDomain, now, true);
      jwk = keys.find((k) => k.kid === header.kid);
    }
    if (!jwk) return { valid: false };

    const pubKey = createPublicKey({ key: jwk, format: "jwk" });
    const verifier = createVerify("RSA-SHA256");
    verifier.update(`${headerB64}.${payloadB64}`);
    verifier.end();
    const sigBuf = Buffer.from(sigB64, "base64url");
    if (!verifier.verify(pubKey, sigBuf)) return { valid: false };

    const email = typeof payload.email === "string" ? payload.email.trim().toLowerCase() : "";
    return email ? { valid: true, email, expMs: payload.exp * 1000 } : { valid: false };
  } catch {
    return { valid: false };
  }
}

async function verifiedCloudflareEmail(request: Request, now: number): Promise<string | null> {
  const cfJwt = request.headers.get("cf-access-jwt-assertion")?.trim() ?? "";
  const cfEmailHeader = request.headers.get("cf-access-authenticated-user-email")?.trim().toLowerCase() ?? "";
  const teamDomain = (process.env.CF_ACCESS_TEAM_DOMAIN ?? "").trim();
  const expectedAud = (process.env.CF_ACCESS_AUD ?? "").trim();

  if (teamDomain && expectedAud) {
    if (!cfJwt) return null;
    const cachedJwt = cfJwtCache.get(cfJwt);
    if (cachedJwt && cachedJwt.expires > now) {
      if (cfEmailHeader && cfEmailHeader !== cachedJwt.email) return null;
      return cachedJwt.email;
    }
    cfJwtCache.delete(cfJwt);
    const verified = await verifyCloudflareAccessJwt(cfJwt, teamDomain, expectedAud, now);
    if (!verified.valid || !verified.email) return null;
    if (cfEmailHeader && cfEmailHeader !== verified.email) return null;
    const cacheUntil = Math.min(now + 5 * 60_000, verified.expMs ?? now + 5 * 60_000);
    if (cacheUntil > now) {
      setBoundedCache(cfJwtCache, cfJwt, { email: verified.email, expires: cacheUntil });
    }
    return verified.email;
  }

  // Tanpa CF_ACCESS_TEAM_DOMAIN + CF_ACCESS_AUD, tolak header email mentah (anti header spoofing)
  // kecuali opt-in eksplisit hanya untuk test/local dev.
  if (process.env.ALLOW_UNVERIFIED_CF_HEADERS === "true" && cfEmailHeader) {
    return cfEmailHeader;
  }
  return null;
}

/** Catat timestamp login terakhir di backend fleet-monitor (best-effort, non-blocking, throttled). */
export function touchUserLastLogin(identity: {
  username?: string;
  email?: string;
}): void {
  const key = (identity.email || identity.username || "").toLowerCase();
  const now = Date.now();
  const lastTouch = lastTouchCache.get(key) || 0;
  // Throttle agar tidak menulis ke SQLite lebih dari sekali per 5 menit
  if (now - lastTouch < 5 * 60_000) return;
  setBoundedCache(lastTouchCache, key, now);

  const commandToken = process.env.FLEET_COMMAND_TOKEN;
  if (!commandToken || (!identity.username && !identity.email)) return;
  try {
    fetch(`${fleetBaseUrl()}/api/users`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
      },
      body: JSON.stringify({
        action: "touch_login",
        username: identity.username || "",
        email: identity.email || "",
      }),
      cache: "no-store",
      signal: AbortSignal.timeout(1500),
    }).catch(() => {});
  } catch {
    // Non-fatal
  }
}

async function fetchCfUserProfile(cfEmail: string, isBootstrapAdmin: boolean): Promise<SessionUser | null> {
  const commandToken = process.env.FLEET_COMMAND_TOKEN ?? "";
  if (!commandToken) {
    return null;
  }
  if (isBootstrapAdmin) {
    try {
      const res = await fetch(
        `${fleetBaseUrl()}/api/auth/mfa/status?username=admin&email=${encodeURIComponent(cfEmail)}`,
        {
          method: "GET",
          headers: { Accept: "application/json", Authorization: `Bearer ${commandToken}` },
          cache: "no-store",
          signal: AbortSignal.timeout(3000),
        },
      );
      if (!res.ok) {
        return null;
      }
      const data = (await res.json()) as { totp_enabled?: boolean };
      return {
        username: "admin",
        role: "admin",
        email: cfEmail,
        name: "str8 Administrator",
        totpEnabled: Boolean(data?.totp_enabled),
      };
    } catch {
      return null;
    }
  }

  try {
    const lookupUrl = `${fleetBaseUrl()}/api/users/lookup?email=${encodeURIComponent(cfEmail)}`;
    const res = await fetch(lookupUrl, {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
      },
      cache: "no-store",
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) {
      return null;
    }
    const data = await res.json();
    if (data && data.user) {
      if (data.user.active === false) {
        return null;
      }
      return {
        username: data.user.username,
        role: data.user.role,
        email: data.user.email || cfEmail,
        name: data.user.name || data.user.username,
        totpEnabled: Boolean(data.user.totp_enabled),
      };
    }
    return {
      username: cfEmail.split("@")[0],
      role: "viewer",
      email: cfEmail,
      name: cfEmail,
      totpEnabled: false,
    };
  } catch {
    return null;
  }
}

export async function resolveSessionState(
  request: Request,
  secret = process.env.DASHBOARD_LOGIN_TOKEN ?? "",
  now = Date.now(),
): Promise<SessionResolution> {
  // 1. Cloudflare Access Zero Trust (JWT terverifikasi RS256 JWKS)
  const cfEmail = await verifiedCloudflareEmail(request, now);
  if (cfEmail) {
    const cached = emailRoleCache.get(cfEmail);
    let user: SessionUser;
    if (cached && cached.expires > now) {
      user = cached.user;
    } else {
      const startGlobalEpoch = globalEmailCacheEpoch;
      const startEmailEpoch = emailCacheEpochs.get(cfEmail) ?? 0;
      const adminEmail = (process.env.ADMIN_EMAIL ?? "").trim().toLowerCase();
      const fetched = await fetchCfUserProfile(cfEmail, Boolean(adminEmail && cfEmail === adminEmail));
      if (!fetched) {
        return { user: null, mfaPending: false, authSource: null };
      }
      user = fetched;
      if (
        startGlobalEpoch === globalEmailCacheEpoch &&
        startEmailEpoch === (emailCacheEpochs.get(cfEmail) ?? 0)
      ) {
        setBoundedCache(emailRoleCache, cfEmail, { user, expires: now + 5 * 60_000 });
      }
    }

    if (user.totpEnabled) {
      // Fail-closed: jika DASHBOARD_LOGIN_TOKEN tidak valid, MFA tetap tidak dianggap lolos.
      const mfaCookie = validLoginToken(secret) ? cookieValueFromRequest(request, MFA_COOKIE_NAME) : null;
      const mfaOk = Boolean(
        validLoginToken(secret) &&
          mfaCookie &&
          isValidMfaSessionCookie(mfaCookie, secret, user.email || user.username, now),
      );
      if (!mfaOk) {
        return { user, mfaPending: true, authSource: "cloudflare" };
      }
    }

    touchUserLastLogin({ username: user.username, email: cfEmail });
    return { user, mfaPending: false, authSource: "cloudflare" };
  }

  // 2. Cookie sesi resmi SOAR (HMAC-SHA256 HttpOnly SameSite=Strict)
  if (!validLoginToken(secret)) return { user: null, mfaPending: false, authSource: null };
  const cookieValue = sessionFromRequest(request);
  if (cookieValue) {
    const parsed = parseSession(cookieValue, secret, now);
    if (parsed.valid && parsed.user) {
      const revalidated = await revalidateCookieSessionUser(parsed.user, now);
      if (!revalidated) {
        return { user: null, mfaPending: false, authSource: null };
      }
      return { user: revalidated, mfaPending: false, authSource: "cookie" };
    }
  }

  // 3. Pending MFA challenge cookie (issued by cloud-handoff when local TOTP MFA is enabled)
  const challengeValue = cookieValueFromRequest(request, MFA_CHALLENGE_COOKIE_NAME);
  if (challengeValue) {
    const parsedChallenge = parseMfaChallengeToken(challengeValue, secret, now);
    if (parsedChallenge.valid && parsedChallenge.user) {
      const revalidated = await revalidateCookieSessionUser(
        {
          username: parsedChallenge.user.username,
          role: parsedChallenge.user.role,
          email: parsedChallenge.user.email || "",
          name: parsedChallenge.user.name || parsedChallenge.user.username,
          totpEnabled: true,
          tokenVersion: parsedChallenge.user.tokenVersion ?? 1,
        },
        now,
      );
      if (!revalidated) {
        return { user: null, mfaPending: false, authSource: null };
      }
      return { user: revalidated, mfaPending: true, authSource: "cookie" };
    }
  }
  return { user: null, mfaPending: false, authSource: null };
}

async function revalidateCookieSessionUser(user: SessionUser, now: number): Promise<SessionUser | null> {
  if (user.username === "master_admin") return user;
  const shouldRevalidate =
    user.tokenVersion !== undefined || process.env.NODE_ENV === "production";
  if (!shouldRevalidate) return user;

  const commandToken = process.env.FLEET_COMMAND_TOKEN ?? "";
  if (!commandToken) return null;

  const cleanUser = user.username.trim().toLowerCase();
  const cacheKey = `${cleanUser}:${user.tokenVersion ?? 0}`;
  const cached = cookieValidationCache.get(cacheKey);
  if (cached && cached.expires > now) {
    return cached.valid ? (cached.user ?? user) : null;
  }

  const startGlobalEpoch = globalCookieEpoch;
  const startUserEpoch = cookieValidationEpochs.get(cleanUser) ?? 0;

  try {
    const lookupUrl = `${fleetBaseUrl()}/api/users/lookup?username=${encodeURIComponent(cleanUser)}`;
    const res = await fetch(lookupUrl, {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
      },
      cache: "no-store",
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) return null;

    const data = (await res.json()) as {
      user?: {
        username?: string;
        role?: UserRole;
        email?: string;
        name?: string;
        active?: boolean;
        totp_enabled?: boolean;
        token_version?: number;
      } | null;
    };

    const dbUser = data?.user;
    const dbVer = Number(dbUser?.token_version ?? 1);
    const valid = Boolean(
      dbUser &&
        dbUser.active !== false &&
        dbUser.role &&
        ["admin", "analyst", "viewer"].includes(dbUser.role) &&
        (user.tokenVersion === undefined || user.tokenVersion === dbVer),
    );

    const freshUser: SessionUser | undefined =
      valid && dbUser
        ? {
            username: dbUser.username || user.username,
            role: dbUser.role as UserRole,
            email: dbUser.email || user.email || "",
            name: dbUser.name || user.name || user.username,
            totpEnabled: Boolean(dbUser.totp_enabled),
            tokenVersion: dbVer,
          }
        : undefined;

    if (
      startGlobalEpoch === globalCookieEpoch &&
      startUserEpoch === (cookieValidationEpochs.get(cleanUser) ?? 0)
    ) {
      setBoundedCache(cookieValidationCache, cacheKey, {
        valid,
        expires: now + COOKIE_REVALIDATION_TTL_MS,
        user: freshUser,
      });
    }

    return valid && freshUser ? freshUser : null;
  } catch {
    return null;
  }
}

export async function resolveAuthorizedSession(
  request: Request,
  secret = process.env.DASHBOARD_LOGIN_TOKEN ?? "",
  now = Date.now(),
): Promise<SessionUser | null> {
  const res = await resolveSessionState(request, secret, now);
  if (!res.user || res.mfaPending) return null;
  return res.user;
}

export function getAuthorizedSession(
  request: Request,
  secret = process.env.DASHBOARD_LOGIN_TOKEN ?? "",
  now = Date.now(),
): SessionUser | null {
  // Jalur sinkron hanya menerima CF header jika ALLOW_UNVERIFIED_CF_HEADERS=true (test lokal);
  // route produksi wajib memanggil resolveAuthorizedSession (async JWT verification).
  const cfEmail = request.headers.get("cf-access-authenticated-user-email")?.trim().toLowerCase();
  if (cfEmail && process.env.ALLOW_UNVERIFIED_CF_HEADERS === "true") {
    const adminEmail = (process.env.ADMIN_EMAIL ?? "").trim().toLowerCase();
    if (adminEmail && cfEmail === adminEmail) {
      return {
        username: "admin",
        role: "admin",
        email: cfEmail,
        name: "str8 Administrator",
      };
    }
    const cached = emailRoleCache.get(cfEmail);
    if (cached && cached.expires > now) {
      return cached.user;
    }
    return {
      username: cfEmail.split("@")[0],
      role: "viewer",
      email: cfEmail,
      name: cfEmail,
    };
  }

  if (!validLoginToken(secret)) return null;
  const cookieValue = sessionFromRequest(request);
  if (!cookieValue) return null;
  const parsed = parseSession(cookieValue, secret, now);
  return parsed.valid && parsed.user ? parsed.user : null;
}

export function sessionCookie(value: string, secure: boolean): string {
  const attributes = [
    `${SESSION_COOKIE_NAME}=${value}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${SESSION_TTL_SECONDS}`,
  ];
  if (secure) attributes.push("Secure");
  return attributes.join("; ");
}
