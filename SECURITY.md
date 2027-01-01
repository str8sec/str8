# Security Policy

Security is core to **str8** (Security Threat Response). We appreciate responsible disclosure from researchers, operators, and contributors.

## Supported Versions

Security patches are actively released for the latest minor series:

| Version | Supported |
| ------- | --------- |
| `2.1.x` | Yes (current) |
| `2.0.x` | Security fixes only |
| `1.6.x` | Security fixes only |
| `< 1.6` | No (please upgrade) |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub Issues or Discussions.**

Instead, report vulnerabilities privately using one of the following channels:

1. **GitHub Private Vulnerability Reporting** (preferred): Open a private security advisory under the **Security -> Advisories** tab on [`str8sec/str8`](https://github.com/str8sec/str8/security/advisories/new).
2. **Email**: Send details to `info@str8sec.id` with subject `[SECURITY] str8: <short summary>`.

Please include:
- Affected component (`soar-agent`, `control-plane-rs`, `fleet-monitor`, `soar-indexer-rs`, `dashboard`, `soar-flow`, or `deploy/`).
- Version or commit SHA (`git rev-parse HEAD`).
- Reproduction steps or proof of concept (using synthetic/non-production tokens and RFC 5737 test IPs).
- Potential security impact and suggested mitigation, if known.

## Response Timeline

- **Initial acknowledgment**: within 48 hours.
- **Triage & severity assessment**: within 7 days.
- **Remediation & coordinated disclosure**: target fix within 14-30 days depending on severity, credited in the release notes and advisory (unless you prefer to remain anonymous).

## Scope & Known Trust Boundaries

Before submitting a report, please review our published threat model in [`docs/en/THREAT-MODEL.md`](docs/en/THREAT-MODEL.md) (also live at [docs.str8sec.id/security/threat-model](https://docs.str8sec.id/security/threat-model/)).

Key documented boundaries:
- **In scope**: authentication/RBAC bypass, Cloudflare Access JWT verification bypass, command injection or path traversal in Active Response (`quarantine`, `restore`, `sinkhole`, `block_ip`), SSRF in notification/webhook dispatchers, audit chain tampering, secret leakage, and privilege escalation in `soar-agent` or `control-plane-rs`.
- **Known architectural limits (documented in Threat Model)**: DNS-over-HTTPS (DoH) bypassing host `/etc/hosts` sinkholing, an attacker who already holds local `root`/`SYSTEM` privileges disabling a user-space agent, and legacy archived scripts under `legacy/`.
