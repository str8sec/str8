# str8 Threat Model & Security Boundaries

This document defines the security model, trust boundaries, adversary assumptions, and explicit technical limitations of **str8** (`soar-agent`, `soar-indexer-rs`, `fleet-monitor`, `dashboard`, and `str8-flow`).

---

## 1. System Trust Boundaries

```text
+-------------------------------------------------------------------------+
| Endpoint Host (Workstation / Server)                                    |
|                                                                         |
|  [Untrusted Files / Downloads / USB / Phishing URLs / Sysmon Events]    |
|                 |                                                       |
|                 v                                                       |
|  [soar-agent (user-space binary)]                                       |
|    - Reads poll token from 0600/ACL-restricted file                     |
|    - Listens ONLY on 127.0.0.1:8787 (Bearer-authenticated)              |
|    - Outbound-only HTTPS/TLS to Control Plane (/api/heartbeat,          |
|      /api/commands, /api/agent/webhook/*)                               |
+-------------------------------------------------------------------------+
                  |
                  | HTTPS (TLS 1.3 / optional Cloudflare Access / Caddy)
                  v
+-------------------------------------------------------------------------+
| Control Plane & Orchestrator (str8-net Docker Bridge)                   |
|                                                                         |
|  [Caddy / Reverse Proxy] ---> [Next.js Dashboard (:3000)]               |
|                                 - HMAC-SHA256 session cookies           |
|                                 - CF Access RS256 JWKS verification     |
|                                 - PBKDF2-SHA256 (600k) + TOTP MFA       |
|                                 - Origin CSRF guard + RBAC enforcement  |
|                                        |                                |
|                                        | FLEET_COMMAND_TOKEN (Bearer)   |
|                                        v                                |
|                               [fleet-monitor (:8080)]                   |
|                                 - SQLite state (/state/events.db)       |
|                                 - Fernet/AES-encrypted API keys         |
|                                 - SHA-256 hash-chained audit trail      |
|                                        |                                |
|              +-------------------------+-------------------------+      |
|              v                         v                         v      |
|   [soar-indexer (:9200)]     [str8-flow (:7700)]      [alert-log/misp]  |
+-------------------------------------------------------------------------+
```

---

## 2. User-Space Endpoint Agent Boundaries (`soar-agent`)

`soar-agent` is intentionally designed as a lightweight, cross-platform user-space sensor and containment agent (~5-12 MB binary, ~7-10 MB RSS) without requiring custom kernel modules or eBPF probes. That design trades deep kernel enforcement for portability and low overhead. The following boundaries apply:

### 2.1 DNS Sinkhole Evasion (`0.0.0.0` via `/etc/hosts`)
- **Mechanism**: Domain blocking (`sinkhole`) appends `0.0.0.0 <domain> # soar-sinkhole` (and `www.<domain>`) to the OS hosts file (`/etc/hosts` or `C:\Windows\System32\drivers\etc\hosts`).
- **Limitations**:
  - **DNS-over-HTTPS (DoH) / DNS-over-TLS (DoT)**: Browsers or malware using DoH (e.g., `cloudflare-dns.com`, `dns.google`) or custom UDP/TCP DNS resolvers bypass OS hosts resolution.
  - **Hardcoded IP Addresses**: Payloads connecting directly to C2 IP literals (`http://198.51.100.10/...`) do not perform DNS resolution and are unaffected by hosts sinkholing.
  - **DNS Cache Lag**: Connections already established or cached by OS/browser resolvers remain valid until TTL expiration or socket reset.
- **Mitigations**:
  - Pair `str8` with network-edge firewalling (`firewall-soar.sh`, router DNS interception, or corporate egress proxy blocking DoH providers).
  - Protected domain allowlists prevent accidental sinkholing of critical infrastructure (`localhost`, `tailscale.com`, `cloudflare.com`, `virustotal.com`, `abuse.ch`, `telegram.org`, OS update domains).

### 2.2 Tamper Protection Without Kernel Driver / eBPF
- **Mechanism**: On Linux/macOS, `soar-agent` runs as a system service (`systemd` / `launchd`) with token files mode `0600` and quarantine directories mode `0700` (`chmod 0000` on quarantined files). On Windows, it runs as `SYSTEM` Scheduled Task with NTFS ACL restrictions (`icacls`).
- **Limitations**:
  - **Local Root / SYSTEM Adversary**: An attacker who already holds `root` (Linux/macOS) or `SYSTEM` / local Administrator (Windows) can stop the service, modify the binary, clear `event-spool.jsonl`, or reverse quarantine permissions.
  - **Memory-Only / Fileless Execution**: `soar-agent` monitors filesystem events (`notify`), canary decoy files (`.soar-canary.docx`), USB mounts, Windows Sysmon Event ID 1 (`process_chain.rs`), and Linux `/proc` process deltas (`110051..110055`). Purely in-memory shellcode injection (`CreateRemoteThread` / `ptrace`) without process creation or disk staging is outside user-space FIM visibility.
  - **Linux Process-Chain Coverage**: Native Linux `/proc` delta scanning in `process_chain.rs` detects reverse shells, pipe-to-shell chains, cron staging, and `/dev/shm` execution (`110051..110055`) without kernel modules. Very short-lived processes that spawn and exit between polling intervals can be missed; pair with `auditd` or Sysmon for Linux when sub-second process auditing is required.
- **Mitigations**:
  - Canary decoy files provide rapid early warning (`rule 100004`, CRITICAL) on mass file encryption or deletion (`EventKind::Remove`).
  - Failed webhook transmissions are spooled locally (`event-spool.jsonl`, bounded to 200 items) and replayed automatically once connectivity returns.
  - Quarantine and restore targets are strictly validated: symlinks are rejected, path traversal (`..`) is blocked, `quarantine` is restricted to configured watch roots, and `restore` is permitted only for items recorded in `manifest.json`.

---

## 3. Control Plane & Web Dashboard Security Model

### 3.1 Authentication & First-Run Onboarding
- **Two Auth Modes**:
  1. **Local Account + TOTP MFA**: PBKDF2-SHA256 (`600,000` iterations) password hashing, RFC 6238 TOTP MFA with encrypted secrets and one-time recovery codes, HMAC-SHA256 session cookies bound to `token_version` and `active=1` revalidation.
  2. **Cloudflare Access SSO**: Verifies RS256 JWT signatures against the team JWKS endpoint and audience (`CF_ACCESS_AUD`), rejecting spoofed `cf-access-authenticated-user-email` headers when unverified.
  3. **Optional Cloud SSO Handoff (`/api/auth/cloud-handoff`)**: Fail-closed (returns HTTP `404` when `STR8_CLOUD_HANDOFF_SECRET` is unset). When enabled for managed tenants (`str8-cloud`), validates short-lived HMAC-SHA256 handoff tokens (`<= 120 s` TTL), host binding, clock skew, and single-use `jti` replay protection before issuing a standard session cookie.
- **First-Run Web Setup (`/api/auth/setup`)**:
  - Enabled only when `FLEET_WEB_FIRST_RUN_SETUP=true` AND `SELECT count(*) FROM users == 0`.
  - Uses SQLite `BEGIN IMMEDIATE` to prevent race conditions during initial admin creation; permanently returns `409 Conflict` as soon as the first admin exists.
  - Next.js proxy enforces CSRF `Origin` checks and server-side `FLEET_COMMAND_TOKEN` authentication so unauthenticated external callers to port `8080` cannot trigger setup.

### 3.2 Authorization & Secret Handling
- **RBAC**: `admin` (full access, users, API keys, settings), `analyst` (investigations, triage, containment commands, agent approvals), `viewer` (read-only telemetry; mitigation endpoints return HTTP `403`).
- **M2M API Keys**: Prefixed `soar_live_`, stored solely as SHA-256 hashes, scoped (`read:fleet`, `read:intel`, `write:actions`, `write:investigations`), rotatable, and revocable.
- **Agent Enrollment**: Uses two-factor request/claim secret (`claim_secret`), rate limiting, bounded pending queue capacity, admin approval before issuing `poll_token`, one-time token claim retrieval, and per-agent token rotation/revocation.
- **Settings Encryption at Rest**: AI and Threat Intel provider keys in SQLite `system_settings` are encrypted using `SOAR_SETTINGS_ENCRYPTION_KEY` and masked in all API responses (`••••`).

### 3.3 Orchestrator & Egress Isolation (`str8-flow`)
- `str8-flow` enforces `Z8_EGRESS_POLICY=strict` with explicit internal allowlists (`fleet-monitor`, `misp-index`, `alert-log`, `soar-indexer`) for internal control-plane hops while keeping workflow secrets (`SOAR_WEBHOOK_SECRET`, `FLEET_COMMAND_TOKEN`, `ALERT_LOG_TOKEN`) isolated in container environment variables.
- Telegram HITL (`tg-callback-poller.py`) operates outbound-only (`getUpdates` long-polling), enforces `TELEGRAM_ALLOWED_CHAT_IDS` / `TELEGRAM_ALLOWED_USER_IDS` fail-closed allowlists, and redacts bot tokens from logs.

---

## 4. Residual Risks & Operational Recommendations

| Area | Residual Risk | Recommended Mitigation |
|------|---------------|------------------------|
| **DoH / Direct-IP C2** | Bypasses `/etc/hosts` sinkhole | Block outbound DNS (`53/853`) and known DoH endpoints at gateway firewall |
| **Compromised Root/SYSTEM** | Can disable user-space agent | Monitor missing heartbeats via `health-monitor` + forward audit logs off-host |
| **Exposed Control Plane** | Direct port `8080`/`9200` access | Run `deploy/selfhost` (internal Docker bridge) or apply `scripts/firewall-soar.sh` |
| **LLM Prompt Injection** | Malicious filenames/URLs in prompts | Keep untrusted fields delimited; enforce the deterministic Confidence-to-Autonomy policy before any containment runs |
| **Plaintext HTTP Self-Host** | Session cookie interception on LAN | Use `--domain <fqdn>` with Caddy HTTPS or terminate TLS behind a trusted proxy |
