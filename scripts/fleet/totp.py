"""Pure-stdlib RFC 6238 TOTP & one-time recovery code helpers untuk MFA dashboard."""

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
from urllib.parse import quote

TOTP_PERIOD = 30
TOTP_DIGITS = 6
TOTP_WINDOW = 1
DEFAULT_ISSUER = "SOAR Security Console"

# Alfabet tanpa karakter ambigu (0/O/1/I) agar recovery code mudah dibaca manual
_RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Bangkitkan secret Base32 tanpa padding (160-bit default sesuai RFC 4226/6238)."""
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=")


def normalize_totp_secret(secret: str) -> bytes:
    """Decode secret Base32 (abaikan spasi/tanda hubung dan lengkapi padding)."""
    clean = re.sub(r"[\s-]+", "", str(secret or "")).upper()
    if not clean:
        raise ValueError("The TOTP secret is empty")
    pad_len = (-len(clean)) % 8
    return base64.b32decode(clean + ("=" * pad_len), casefold=True)


def build_otpauth_uri(secret: str, account: str, issuer: str = DEFAULT_ISSUER) -> str:
    """Bangun URI standar otpauth://totp/... untuk QR Authenticator App."""
    clean_issuer = (issuer or DEFAULT_ISSUER).strip()
    clean_account = (account or "user").strip()
    label = f"{quote(clean_issuer)}:{quote(clean_account)}"
    return (
        f"otpauth://totp/{label}"
        f"?secret={quote(secret)}"
        f"&issuer={quote(clean_issuer)}"
        f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}"
    )


def totp_code_for_step(secret: str, step: int, digits: int = TOTP_DIGITS) -> str:
    """Hitung kode HOTP/TOTP (HMAC-SHA1) untuk time-step tertentu."""
    key = normalize_totp_secret(secret)
    msg = struct.pack(">Q", int(step))
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = (
        ((digest[offset] & 0x7F) << 24)
        | ((digest[offset + 1] & 0xFF) << 16)
        | ((digest[offset + 2] & 0xFF) << 8)
        | (digest[offset + 3] & 0xFF)
    )
    return str(binary % (10**digits)).zfill(digits)


def verify_totp_code(
    secret: str,
    code: str,
    now: float | None = None,
    window: int = TOTP_WINDOW,
    last_step: int | None = None,
) -> tuple[bool, int | None]:
    """Verifikasi kode TOTP 6-digit dengan anti-replay per time-step."""
    clean_code = re.sub(r"[\s-]+", "", str(code or ""))
    if not re.fullmatch(r"\d{6}", clean_code):
        return False, None
    try:
        normalize_totp_secret(secret)
    except Exception:
        return False, None

    ts = time.time() if now is None else float(now)
    current_step = int(ts // TOTP_PERIOD)
    matched_step = None

    for offset in range(-window, window + 1):
        step = current_step + offset
        if step < 0:
            continue
        expected = totp_code_for_step(secret, step)
        if hmac.compare_digest(clean_code, expected):
            if last_step is not None and step <= int(last_step):
                return False, None
            matched_step = step

    return (matched_step is not None), matched_step


def normalize_recovery_code(code: str) -> str:
    """Normalisasi recovery code ke huruf kapital tanpa pemisah."""
    return re.sub(r"[^A-Z0-9]", "", str(code or "").upper())


def generate_recovery_codes(count: int = 8) -> list[str]:
    """Bangkitkan daftar recovery code sekali pakai berformat XXXX-XXXX."""
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(8))
        codes.append(f"{raw[:4]}-{raw[4:]}")
    return codes


def hash_recovery_code(code: str, salt: str | None = None) -> str:
    """Hash recovery code dengan salt acak per kode (sha256$<salt>$<hex>)."""
    norm = normalize_recovery_code(code)
    use_salt = salt or secrets.token_hex(16)
    digest = hashlib.sha256(f"{use_salt}:{norm}".encode("utf-8")).hexdigest()
    return f"sha256${use_salt}${digest}"


def hash_recovery_codes(codes: list[str]) -> list[str]:
    """Hash seluruh daftar recovery codes."""
    return [hash_recovery_code(c) for c in codes]


def verify_and_consume_recovery_code(
    stored_hashes: list[str], provided_code: str
) -> tuple[bool, list[str]]:
    """Cocokkan recovery code dan hapus hash yang terpakai (one-time use)."""
    norm = normalize_recovery_code(provided_code)
    if len(norm) < 8 or not stored_hashes:
        return False, list(stored_hashes or [])

    matched_idx = None
    for idx, entry in enumerate(stored_hashes):
        parts = str(entry).split("$")
        if len(parts) != 3 or parts[0] != "sha256":
            continue
        candidate = hash_recovery_code(norm, salt=parts[1])
        if hmac.compare_digest(candidate, entry):
            matched_idx = idx

    if matched_idx is None:
        return False, list(stored_hashes)

    remaining = [h for i, h in enumerate(stored_hashes) if i != matched_idx]
    return True, remaining
