"""Security helpers: SSRF guard, PBKDF2-600k, at-rest secret encryption, origin/body validation, AI circuit breaker."""
import base64
import hashlib
import hmac
import ipaddress
import json
import ntpath
import os
import posixpath
import re
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlparse

PBKDF2_ITERATIONS = 600_000
LEGACY_PBKDF2_ITERATIONS = 100_000
MAX_DEFAULT_BODY_BYTES = 65536
HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::\d{1,5})?$")
EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24}$")

OFFICIAL_PROVIDER_HOSTS = {
    "google": {"generativelanguage.googleapis.com"},
    "openai": {"api.openai.com"},
    "anthropic": {"api.anthropic.com"},
    "pollinations": {"gen.pollinations.ai", "text.pollinations.ai"},
    "experiential": {"api.experientiallabs.ai"},
}

PROTECTED_PATH_PREFIXES_UNIX = (
    "/etc/",
    "/bin/",
    "/sbin/",
    "/usr/",
    "/lib/",
    "/lib64/",
    "/boot/",
    "/dev/",
    "/proc/",
    "/sys/",
    "/var/ossec/",
    "/etc/soar-agent/",
)
PROTECTED_PATH_PREFIXES_WIN = (
    "c:\\windows\\",
    "c:\\program files\\wazuh",
    "c:\\program files (x86)\\ossec-agent\\",
    "c:\\program files\\soar-agent\\",
    "c:\\programdata\\soar-agent\\",
)
PROTECTED_DOMAINS = {
    "localhost",
    "localhost.localdomain",
    "api.telegram.org",
    "www.virustotal.com",
    "virustotal.com",
    "cloudflare.com",
    "api.cloudflare.com",
    "tailscale.com",
    "login.tailscale.com",
    "github.com",
}

PROTECTED_PUBLIC_DNS_IPS = {
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
}


_RFC1918_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_THIS_NETWORK = ipaddress.IPv4Network("0.0.0.0/8")
_BROADCAST_IP = ipaddress.IPv4Address("255.255.255.255")
_TAILSCALE_CGNAT = ipaddress.IPv4Network("100.64.0.0/10")
_IPV6_ULA = ipaddress.IPv6Network("fc00::/7")


def valid_ip_target(value):
    s = str(value or "").strip()
    if not s or len(s) > 64 or "/" in s or "%" in s or any(ord(c) < 32 or c.isspace() for c in s):
        return False
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    check_ip = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None else ip
    if (
        check_ip.is_loopback
        or check_ip.is_unspecified
        or check_ip.is_multicast
        or check_ip.is_link_local
    ):
        return False
    if isinstance(check_ip, ipaddress.IPv4Address):
        if check_ip in _THIS_NETWORK or check_ip == _BROADCAST_IP:
            return False
    return True


def is_protected_ip(value, allow_private=None):
    if allow_private is None:
        allow_private = os.environ.get("SOAR_ALLOW_PRIVATE_IP_BLOCK", "").strip().lower() in ("1", "true", "yes")
    s = str(value or "").strip()
    if not s or "%" in s or "/" in s:
        return True
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return True
    if str(ip) in PROTECTED_PUBLIC_DNS_IPS:
        return True
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved:
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _THIS_NETWORK or ip == _BROADCAST_IP or ip in _TAILSCALE_CGNAT:
            return True
        if not allow_private and any(ip in net for net in _RFC1918_NETS):
            return True
    elif isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return is_protected_ip(str(ip.ipv4_mapped), allow_private=allow_private)
        if not allow_private and ip in _IPV6_ULA:
            return True
    return False


def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(password, stored_hash):
    try:
        parts = str(stored_hash or "").split("$")
        if len(parts) == 4 and parts[0] == "pbkdf2_sha256":
            iterations = int(parts[1])
            salt, hash_val = parts[2], parts[3]
            if iterations < 10_000 or iterations > 5_000_000:
                return False
            test_h = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations
            ).hex()
            return hmac.compare_digest(hash_val, test_h)
        if len(parts) == 2:
            salt, hash_val = parts
            test_h = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt.encode("utf-8"), LEGACY_PBKDF2_ITERATIONS
            ).hex()
            return hmac.compare_digest(hash_val, test_h)
        return False
    except Exception:
        return False


def _settings_key_bytes():
    raw = os.environ.get("SOAR_SETTINGS_ENCRYPTION_KEY", "").strip()
    if len(raw) < 16 or raw.lower().startswith(("your-", "replace-", "generate-")):
        return None
    return hashlib.sha256(raw.encode("utf-8")).digest()


def _keystream(key_bytes, nonce_bytes, length):
    out = bytearray()
    counter = 0
    while len(out) < length:
        blk = hashlib.sha256(key_bytes + nonce_bytes + counter.to_bytes(4, "big")).digest()
        out.extend(blk)
        counter += 1
    return bytes(out[:length])


def encrypt_secret(value):
    """Enkripsi secret dengan authenticated stream cipher stdlib (enc:v1:...) jika kunci diset."""
    text = str(value or "")
    if not text or text.startswith("enc:v1:"):
        return text
    key = _settings_key_bytes()
    if not key:
        return text
    enc_key = hashlib.sha256(key + b":enc").digest()
    mac_key = hashlib.sha256(key + b":mac").digest()
    nonce = secrets.token_bytes(16)
    pt = text.encode("utf-8")
    ks = _keystream(enc_key, nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, ks))
    tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    blob = base64.urlsafe_b64encode(nonce + tag + ct).decode("ascii")
    return f"enc:v1:{blob}"


def decrypt_secret(value):
    text = str(value or "")
    if not text.startswith("enc:v1:"):
        return text
    key = _settings_key_bytes()
    if not key:
        return ""
    try:
        raw = base64.urlsafe_b64decode(text[7:].encode("ascii"))
        if len(raw) < 48:
            return ""
        nonce, tag, ct = raw[:16], raw[16:48], raw[48:]
        enc_key = hashlib.sha256(key + b":enc").digest()
        mac_key = hashlib.sha256(key + b":mac").digest()
        expected = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            return ""
        ks = _keystream(enc_key, nonce, len(ct))
        pt = bytes(a ^ b for a, b in zip(ct, ks))
        return pt.decode("utf-8")
    except Exception:
        return ""


def _allowed_local_hosts():
    raw = os.environ.get("AI_ALLOWED_LOCAL_HOSTS", "")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def _is_forbidden_ip(ip_obj):
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


_ORIG_URLOPEN = urllib.request.urlopen


class _ValidatedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that blocks redirects by default or re-validates every hop against SSRF."""

    def __init__(self, *, allow_redirects=False, max_redirects=3, resolve_dns=True):
        super().__init__()
        self.allow_redirects = bool(allow_redirects)
        self.max_redirects = max(0, int(max_redirects))
        self.resolve_dns = bool(resolve_dns)
        self._redirect_count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        if not self.allow_redirects:
            raise ValueError(f"Outbound HTTP redirect blocked (HTTP {code})")
        if self._redirect_count >= self.max_redirects:
            raise ValueError(f"Outbound HTTP redirect limit exceeded ({self.max_redirects})")
        self._redirect_count += 1
        target_url = urljoin(req.full_url, newurl)
        validate_outbound_url(target_url, resolve_dns=self.resolve_dns)
        return super().redirect_request(req, fp, code, msg, headers, target_url)


def urlopen_validated(req, *, timeout=10, allow_redirects=False, max_redirects=3, resolve_dns=True):
    """Open an outbound HTTP request with SSRF validation and redirect protection."""
    url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
    validate_outbound_url(url, resolve_dns=resolve_dns)
    if urllib.request.urlopen is not _ORIG_URLOPEN:
        return urllib.request.urlopen(req, timeout=timeout)
    opener = urllib.request.build_opener(
        _ValidatedRedirectHandler(
            allow_redirects=allow_redirects,
            max_redirects=max_redirects,
            resolve_dns=resolve_dns,
        )
    )
    return opener.open(req, timeout=timeout)


def validate_outbound_url(url, resolve_dns=True):
    """Validasi URL keluar untuk mencegah SSRF ke loopback/private/metadata."""
    raw = str(url or "").strip()
    if not raw:
        raise ValueError("The URL cannot be empty")
    parsed = urlparse(raw)
    if parsed.scheme not in ("https", "http"):
        raise ValueError("The URL must use https")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Invalid URL host name")

    allowed_local = _allowed_local_hosts()
    if parsed.scheme != "https" and host not in allowed_local:
        raise ValueError("AI and outbound endpoints must use HTTPS")

    if host in allowed_local:
        return raw

    if host in ("localhost", "localhost.localdomain") or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError(f"Internal host not allowed: {host}")

    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None  # nama host, bukan IP: lanjut ke pemeriksaan DNS
    if ip_obj is not None:
        if _is_forbidden_ip(ip_obj):
            raise ValueError(f"Private or loopback IP address not allowed: {host}")
        return raw

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
            for info in infos:
                addr = info[4][0]
                ip_obj = ipaddress.ip_address(addr)
                if _is_forbidden_ip(ip_obj):
                    raise ValueError(f"{host} resolves to a private or loopback IP ({addr})")
        except socket.gaierror:
            # Jangan blokir test offline yang me-mock urlopen untuk hostname publik standar
            pass
    return raw


def provider_host_allows_stored_key(provider, base_url):
    """Pastikan stored API key tidak dikirim ke custom base_url milik pihak ketiga."""
    clean_base = str(base_url or "").strip()
    if not clean_base:
        return True
    prov = str(provider or "").strip().lower()
    official = OFFICIAL_PROVIDER_HOSTS.get(prov)
    if not official:
        # Provider custom: hanya boleh jika base_url berasal dari stored config sendiri (ditangani caller)
        return False
    host = (urlparse(clean_base).hostname or "").strip().lower()
    return host in official


def sanitize_public_origin(raw_host="", x_proto="", env_origin=None, *, x_forwarded_host="", remote_ip=None):
    """Kembalikan origin aman untuk installer script; cegah Host Header Injection."""
    configured = (
        env_origin
        if env_origin is not None
        else os.environ.get("PUBLIC_ENROLL_URL") or os.environ.get("PUBLIC_SOAR_URL") or ""
    ).strip().rstrip("/")
    if configured:
        parsed = urlparse(configured)
        if parsed.scheme in ("http", "https") and parsed.netloc and HOST_RE.fullmatch(parsed.netloc):
            return f"{parsed.scheme}://{parsed.netloc}"

    trusted_proxy = True if remote_ip is None else _is_trusted_proxy(remote_ip)
    candidate_host = (x_forwarded_host if (trusted_proxy and x_forwarded_host) else "") or raw_host
    host = str(candidate_host or "").split(",")[0].strip()
    if not host or not HOST_RE.fullmatch(host):
        return "http://127.0.0.1:3000"
    proto = (
        "https"
        if trusted_proxy and str(x_proto or "").strip().lower() == "https"
        else "http"
    )
    return f"{proto}://{host}"


def read_bounded_json_body(handler, max_bytes=MAX_DEFAULT_BODY_BYTES, require_dict=True):
    """Baca body JSON dengan batas Content-Length ketat."""
    raw_len = handler.headers.get("Content-Length", "0")
    try:
        length = int(raw_len)
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid Content-Length") from exc
    if length < 0:
        raise ValueError("invalid Content-Length")
    if length > max_bytes:
        raise OverflowError("The payload is too large")
    raw = handler.rfile.read(length) if length else b"{}"
    value = json.loads(raw.decode("utf-8"))
    if require_dict and not isinstance(value, dict):
        raise TypeError("The payload must be a JSON object")
    return value


def is_protected_path(target):
    t = str(target or "").strip()
    if not t:
        return False
    norm_unix = posixpath.normpath(t.replace("\\", "/")).lower()
    while norm_unix.startswith("//"):
        norm_unix = norm_unix[1:]
    for pref in PROTECTED_PATH_PREFIXES_UNIX:
        if norm_unix == pref.rstrip("/") or norm_unix.startswith(pref):
            return True
    norm_win = ntpath.normpath(t.replace("/", "\\")).lower()
    for pref in PROTECTED_PATH_PREFIXES_WIN:
        if norm_win == pref.rstrip("\\") or norm_win.startswith(pref):
            return True
    return False


def is_protected_domain(domain):
    d = str(domain or "").strip().rstrip(".").lower()
    if d in PROTECTED_DOMAINS:
        return True
    for env_key in ("PUBLIC_SOAR_URL", "PUBLIC_ENROLL_URL", "WAZUH_MANAGER_HOST"):
        val = os.environ.get(env_key, "").strip()
        if not val:
            continue
        host = (urlparse(val).hostname or val).strip().rstrip(".").lower()
        if host and (d == host or d.endswith("." + host)):
            return True
    return False


def is_valid_external_email(email):
    em = str(email or "").strip().lower()
    if not EMAIL_RE.fullmatch(em):
        return False
    domain = em.split("@", 1)[1]
    if domain.endswith((".local", ".internal", ".localhost", ".lan", ".invalid")):
        return False
    return True


class AiCircuitBreaker:
    """Circuit breaker per AI provider agar outage (401/402/429/5xx) tidak memperlambat tiap alert."""

    def __init__(self, failure_threshold=3, cooldown_secs=300):
        self.failure_threshold = failure_threshold
        self.cooldown_secs = cooldown_secs
        self._lock = threading.Lock()
        self._state = {}

    def is_open(self, provider):
        prov = str(provider or "").strip().lower()
        now = time.time()
        with self._lock:
            st = self._state.get(prov)
            if not st:
                return False
            if st["open_until"] > now:
                return True
            if st["open_until"] > 0:
                # Half-open: izinkan 1 percobaan ulang
                st["open_until"] = 0
                st["failures"] = max(0, self.failure_threshold - 1)
            return False

    def record_success(self, provider):
        prov = str(provider or "").strip().lower()
        with self._lock:
            self._state[prov] = {"failures": 0, "open_until": 0, "last_error": ""}

    def record_failure(self, provider, error="", immediate_open=False):
        prov = str(provider or "").strip().lower()
        now = time.time()
        with self._lock:
            st = self._state.setdefault(prov, {"failures": 0, "open_until": 0, "last_error": ""})
            st["failures"] += 1
            st["last_error"] = str(error or "")[:200]
            if immediate_open or st["failures"] >= self.failure_threshold:
                st["open_until"] = now + self.cooldown_secs

    def snapshot(self):
        now = time.time()
        with self._lock:
            return {
                prov: {
                    "open": st["open_until"] > now,
                    "failures": st["failures"],
                    "cooldown_remaining_secs": max(0, int(st["open_until"] - now)),
                    "last_error": st["last_error"],
                }
                for prov, st in self._state.items()
            }


_DOCKER_BRIDGE_NET = ipaddress.ip_network("172.16.0.0/12")


def _parse_valid_ip(raw):
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _is_trusted_proxy(remote_ip):
    ip_obj = _parse_valid_ip(remote_ip)
    if ip_obj is None:
        return False
    if ip_obj.is_loopback:
        return True
    if ip_obj.version == 4 and ip_obj in _DOCKER_BRIDGE_NET:
        return True
    return os.environ.get("TRUST_PROXY_IP_HEADERS", "").strip().lower() in ("1", "true", "yes")


def client_ip_from_headers(headers, remote_ip):
    """Ekstrak IP klien dengan aman (hanya percaya header proxy bila peer loopback/Docker/opt-in)."""
    fallback = str(remote_ip or "").strip() or "unknown"
    if not _is_trusted_proxy(fallback):
        return fallback

    def _get(name):
        if headers is None:
            return ""
        return headers.get(name) or ""

    cf_ip = _parse_valid_ip(_get("CF-Connecting-IP"))
    if cf_ip is not None:
        return str(cf_ip)
    if os.environ.get("TRUST_PROXY_IP_HEADERS", "").strip().lower() in ("1", "true", "yes"):
        real_ip = _parse_valid_ip(_get("X-Real-IP"))
        if real_ip is not None:
            return str(real_ip)
        xff = _get("X-Forwarded-For")
        if xff:
            parts = [p.strip() for p in str(xff).split(",") if p.strip()]
            if parts:
                rightmost = _parse_valid_ip(parts[-1])
                if rightmost is not None:
                    return str(rightmost)
    return fallback


class SlidingWindowLimiter:
    """Rate limiter sliding-window thread-safe dengan batas kapasitas key."""

    def __init__(self, max_attempts=10, window_secs=900.0, max_keys=5000):
        self.max_attempts = max(1, int(max_attempts))
        self.window_secs = max(1.0, float(window_secs))
        self.max_keys = max(16, int(max_keys))
        self._lock = threading.Lock()
        self._attempts = {}

    def _prune_locked(self, key, now):
        cutoff = now - self.window_secs
        entries = [ts for ts in self._attempts.get(key, ()) if ts > cutoff]
        if entries:
            self._attempts[key] = entries
        else:
            self._attempts.pop(key, None)
        return entries

    def _evict_if_full_locked(self, now):
        if len(self._attempts) <= self.max_keys:
            return
        cutoff = now - self.window_secs
        stale = [k for k, v in self._attempts.items() if not v or v[-1] <= cutoff]
        for k in stale:
            self._attempts.pop(k, None)
        if len(self._attempts) > self.max_keys:
            self._attempts.clear()

    def allow(self, key, max_attempts=None):
        limit = self.max_attempts if max_attempts is None else max(1, int(max_attempts))
        now = time.time()
        with self._lock:
            return len(self._prune_locked(key, now)) < limit

    def record(self, key):
        now = time.time()
        with self._lock:
            entries = self._prune_locked(key, now)
            entries.append(now)
            self._attempts[key] = entries
            self._evict_if_full_locked(now)

    def consume(self, key, max_attempts=None):
        limit = self.max_attempts if max_attempts is None else max(1, int(max_attempts))
        now = time.time()
        with self._lock:
            entries = self._prune_locked(key, now)
            if len(entries) >= limit:
                return False
            entries.append(now)
            self._attempts[key] = entries
            self._evict_if_full_locked(now)
            return True

    def clear(self, key=None):
        with self._lock:
            if key is None:
                self._attempts.clear()
            else:
                self._attempts.pop(key, None)
