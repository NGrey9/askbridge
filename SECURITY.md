# Security Policy

## Supported Versions

Security updates are maintained for the active `1.x` release line:

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities publicly in GitHub Issues, Discussions, or Pull Requests before coordinated triage is complete.

Report vulnerabilities privately through either channel:

1. **GitHub Private Vulnerability Reporting (Preferred):**
   [https://github.com/NGrey9/askbridge/security/advisories/new](https://github.com/NGrey9/askbridge/security/advisories/new)
2. **Direct Maintainer Security Email:**
   `nguyennhanqng123@gmail.com` (subject prefix: `[AskBridge Security]`)

Please include:
- Affected file or endpoint (`src/slack/`, `src/linear/`, `src/billing/`, `src/core/`, `src/server/`, or `docs/`) and version/commit SHA.
- Minimal reproduction steps, payload sample, and observed vs. expected behavior.
- Potential security impact (e.g., HMAC/replay bypass, cross-workspace isolation breach, SSRF bypass, privilege escalation, XSS/CSP bypass, CSV formula injection, or echo-loop DoS).

## Response & Remediation SLA

- **Initial Acknowledgement:** Within **48 hours** of receipt.
- **Triage & Severity Assessment:** Within **5 business days**, with reproducibility confirmation and target fix milestone.
- **Critical / Actively Exploited Issues:** Emergency mitigation and patch coordination within **24–72 hours**.
- **Coordinated Disclosure Window:** **90 calendar days** from initial report, or earlier upon mutual agreement after a verified patch and regression test are published.

## Security Architecture & Tested Invariants

AskBridge enforces the following automated security invariants verified in `tests/`:

- **Cryptographic Webhook Verification:** Constant-time (`timingSafeEqual`) verification for Slack Request Signing v0 (`X-Slack-Signature`, 5-minute replay window), Linear Webhooks (`Linear-Signature`, timestamp replay check), and Polar.sh Standard Webhooks (`whsec_<base64>`, 5-minute replay window).
- **Fail-Closed Secrets & Tenant Isolation:** Secrets default to empty strings (never hardcoded fallback credentials). API credentials are stored hashed in SQLite (`node:sqlite` WAL mode), and every query is strictly scoped by `workspace_id`.
- **Billing Privilege Separation:** `PUT /api/workspace` enforces a strict field whitelist and returns HTTP `403 Forbidden` on attempts to mutate privileged billing/entitlement attributes (`plan`, `billingStatus`, etc.).
- **SSRF & Redirect Protection (`src/core/ssrf.ts`):** Outbound calls restrict target hosts to `slack.com` and `api.linear.app`, block private/loopback/metadata IPv4, IPv6, IPv4-mapped IPv6 (`::ffff:127.0.0.1`), NAT64, and decimal/hex/octal encoded IPs, and reject all HTTP `3xx` redirects.
- **XSS, CSP & CSV Formula Neutralization:** Strict `Content-Security-Policy` without `unsafe-inline`, zero `innerHTML` / inline `on*` handlers, HTML entity escaping, honeypot + per-IP/workspace rate limiting on `/form/:slug`, CWE-1236 spreadsheet formula prefix neutralization, and RFC 6266 `Content-Disposition` sanitization.
- **Internal Note Privacy:** Linear comments tagged `[internal]`, `[private]`, `🔒`, `/internal`, or `isInternal: true` are blocked from syncing to customer-facing Slack threads.
