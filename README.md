# AskBridge

**Flat-Rate, Loop-Free 2-Way Slack (Public, Private & Slack Connect) + Embeddable Web Form to Linear Triage Bridge.**

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](./LICENSE)
[![Node.js >= 24](https://img.shields.io/badge/Node.js-%3E%3D24-6366f1.svg)](./package.json)
[![Fastify 5 + node:sqlite](https://img.shields.io/badge/Runtime-Fastify%205%20%2B%20SQLite%20WAL-38bdf8.svg)](./src/core/db.ts)
[![Slack Marketplace Ready](https://img.shields.io/badge/Slack%20Manifest-v2.1%20Least--Privilege-14b8a6.svg)](./slack-app-manifest.yaml)

**[Documentation & Legal Site](https://ngrey9.github.io/askbridge/)** · **[Privacy Policy](https://ngrey9.github.io/askbridge/privacy.html)** · **[Terms of Service](https://ngrey9.github.io/askbridge/terms.html)** · **[Security Policy](./SECURITY.md)** · **[VeriStack Studio](https://ngrey9.github.io/veristack-studio/)**

> **Independent Integration Notice:** AskBridge is an independent open-source integration maintained by VeriStack Studio (`NGrey9`) and is not affiliated with, endorsed by, or sponsored by Slack Technologies, LLC or Linear Orbit, Inc.

---

## Why AskBridge?

Engineering and support teams often run into steep per-seat walls just to let Sales, Operations, or external customers open and track Linear Triage issues from Slack or a lightweight intake form. **AskBridge** eliminates per-seat friction with a self-hostable MIT core and a simple flat per-workspace managed option:

- **3 Zero-Friction Intake Sources (`src/core/router.ts`):**
  1. **Slack `/ask` Slash Command:** Supports inline routing hints (`[urgent|high|bug|billing] <summary>`) to set Linear team, priority, and labels automatically.
  2. **Slack Emoji Reactions (`:ticket:`, `:sos:`, or custom emojis):** Works across **Public channels (`C...`)**, **Private channels (`G...`)**, and **Slack Connect** threads with idempotent deduplication.
  3. **Embeddable Zero-Auth Web Intake Form (`/form/:workspaceSlug`):** Lets non-Slack stakeholders submit issues directly into Linear Triage with honeypot anti-spam protection, per-IP and per-workspace rate limiting (`429 + Retry-After`), a 32 KB payload cap, and strict HTML escaping.
- **5-Layer Loop-Free 2-Way Sync (`src/core/sync-engine.ts`):**
  - Persists `(workspace_id, slack_channel_id, slack_thread_ts) <-> (linear_issue_id, linear_identifier)` in built-in `node:sqlite` WAL mode using atomic `BEGIN IMMEDIATE` transactions.
  - Prevents Slack ↔ Linear echo loops across five layers: `webhook_deliveries` idempotency, bot-user filtering, `mirrored_external_id` cross-referencing, pre-dispatch `content_hash` locking, and `sync_origin` isolation.
  - **Internal Note Filtering:** Blocks Linear comments marked `[internal]`, `[private]`, `🔒`, `/internal`, or `isInternal: true` from ever leaving Linear for Slack threads.
- **SLA Tracking & Safe CSV Export (`src/core/sla.ts`):**
  - Computes First-Response Time and Resolution Time (Average & P95), sends idempotent Slack triage alerts on SLA breaches, and exports OWASP CWE-1236 formula-safe CSV reports.

---

## Repository Structure

```text
askbridge/
├── src/
│   ├── config.ts                  # Fail-closed environment configuration loader
│   ├── index.ts                   # Fastify 5 server entrypoint & graceful shutdown
│   ├── billing/polar.ts           # Polar.sh Standard Webhooks (whsec_<base64>) + plan definitions
│   ├── core/
│   │   ├── db.ts                  # Multi-tenant node:sqlite WAL persistence + hashed API keys
│   │   ├── rate-limit.ts          # Sliding-window IP + workspace rate limiter
│   │   ├── router.ts              # /ask, emoji reaction, and web-form intake router
│   │   ├── sla.ts                 # First-response/resolution SLA metrics, breach alerts & safe CSV
│   │   ├── ssrf.ts                # Host allowlist + IPv4/IPv6/NAT64/3xx redirect SSRF guard
│   │   └── sync-engine.ts         # 5-layer anti-echo 2-way Slack <-> Linear sync engine
│   ├── linear/                    # Linear GraphQL client & HMAC-SHA256 webhook verification
│   ├── slack/                     # Slack Web API client & v0 signing verification
│   ├── server/
│   │   ├── app.ts                 # Routes, strict CSP headers, billing whitelist guard & webhooks
│   │   └── ui/                    # Admin dashboard, web intake form, CSP-safe assets & HTML escape
│   └── types/domain.ts            # Shared TypeScript domain contracts
├── tests/
│   ├── multitenant-billing-webform.test.ts
│   ├── security-hmac-ssrf.test.ts
│   ├── sla-csv-smoke.test.ts
│   ├── sync-loop-e2e.test.ts
│   └── verify-repo.test.mjs       # Zero-dependency governance & static docs verification
├── docs/                          # GitHub Pages site (https://ngrey9.github.io/askbridge/)
│   ├── index.html                 # Overview, comparison & honest MIT/managed pricing
│   ├── privacy.html               # Slack Marketplace-ready GDPR/CCPA Privacy Policy
│   ├── terms.html                 # Slack Marketplace-ready Terms of Service
│   ├── refund.html                # 14-Day Refund Policy
│   ├── styles.css                 # Zero-CDN responsive stylesheet
│   └── app.js                     # Progressive enhancement (zero innerHTML / inline handlers)
├── slack-app-manifest.yaml        # Least-privilege Slack App Manifest v2.1 template
├── .env.example                   # Environment variable template (zero hardcoded secrets)
├── .github/workflows/ci.yml       # Cross-platform Node 24 CI (Ubuntu + Windows)
├── SECURITY.md                    # Vulnerability disclosure policy & security invariants
├── CONTRIBUTING.md                # Contributor guide & verification workflow
├── CHANGELOG.md                   # Release history (v1.0.0)
└── LICENSE                        # MIT License
```

---

## Quick Start (100% Local)

Requires **Node.js `>= 24.0.0`** (uses built-in `node:sqlite` WAL mode; only 1 runtime npm dependency: `fastify`).

```bash
git clone https://github.com/NGrey9/askbridge.git
cd askbridge
npm ci
cp .env.example .env
```

### Typecheck, Build & Test

```bash
npm run typecheck
npm run build
npm test
npm run verify:repo
```

### Run Locally

To bootstrap a local development workspace, set `SEED_DEFAULT_WORKSPACE=true` and provide a strong generated `DEFAULT_WORKSPACE_API_KEY` (e.g., `openssl rand -hex 24`) in `.env`, then start the server:

```bash
npm start
# Or watch mode during development:
npm run dev
```

Default local endpoints (`http://127.0.0.1:3080`):
- **Admin Dashboard:** `http://127.0.0.1:3080/`
- **Public Web Intake Form:** `http://127.0.0.1:3080/form/acme-eng`
- **Health Check:** `http://127.0.0.1:3080/health`

---

## Slack Marketplace & Linear Integration Setup

### 1. Deploy Your HTTPS Backend
1. Deploy AskBridge to any Node.js 24 host (Fly.io, Render, Railway, or a Linux VPS) with TLS/HTTPS enabled and persistent disk storage for `DATABASE_PATH`.
2. Keep `SEED_DEFAULT_WORKSPACE=false` in production and configure real `SLACK_SIGNING_SECRET`, `SLACK_BOT_TOKEN`, `LINEAR_WEBHOOK_SECRET`, and `LINEAR_API_KEY` secrets via your host's secret manager.

### 2. Import the Slack App Manifest (`$0` Listing Fee)
1. Open [Slack API Apps](https://api.slack.com/apps) → **Create New App** → **From a manifest**.
2. Paste [`slack-app-manifest.yaml`](./slack-app-manifest.yaml) and replace `askbridge.example` with your deployed HTTPS hostname.
   - Least-privilege bot scopes included: `commands`, `reactions:read`, `channels:history`, `groups:history`, `chat:write`, `users:read`.
3. Configure your Slack Signing Secret and Bot User OAuth Token. AskBridge automatically verifies incoming Slack signatures and responds to Slack's `url_verification` challenge at `POST /webhooks/slack/events`.
4. For Slack Marketplace distribution, link your hosted documentation and legal pages:
   - **Privacy Policy:** `https://ngrey9.github.io/askbridge/privacy.html`
   - **Terms of Service:** `https://ngrey9.github.io/askbridge/terms.html`

### 3. Connect Linear Webhooks & GraphQL API
1. In Linear → **Settings → API → Webhooks → New Webhook**:
   - **URL:** `https://<your-domain>/webhooks/linear`
   - **Resource types:** `Issues` and `Comments`
2. Store the Linear webhook signing secret in `LINEAR_WEBHOOK_SECRET` and your API key or OAuth token in `LINEAR_API_KEY`.

---

## Security Architecture

AskBridge enforces defense-in-depth guarantees covered by automated regression suites (`tests/security-hmac-ssrf.test.ts`, `tests/multitenant-billing-webform.test.ts`, `tests/sla-csv-smoke.test.ts`, `tests/sync-loop-e2e.test.ts`):

- **Constant-Time Webhook Verification:** Slack v0 (`X-Slack-Signature`), Linear (`Linear-Signature`), and Polar.sh Standard Webhooks (`whsec_<base64>`) verified via `crypto.timingSafeEqual` with strict 5-minute replay windows.
- **Billing Privilege Separation:** `PUT /api/workspace` enforces a strict mutable field whitelist and rejects privileged billing fields (`plan`, `billingStatus`, etc.) with HTTP `403 Forbidden`.
- **SSRF Hardening (`src/core/ssrf.ts`):** Restricts outbound API requests to `slack.com` and `api.linear.app`, rejects private/loopback/metadata IPv4/IPv6/IPv4-mapped/NAT64/obfuscated IPs, and blocks HTTP `3xx` redirects.
- **Strict CSP & Zero `innerHTML`:** Serves external `/assets/*` bundles with strict `Content-Security-Policy` (no `unsafe-inline`), zero `innerHTML`, zero inline `on*` handlers, and complete HTML entity escaping.
- **CSV Formula Injection Defense (CWE-1236):** Neutralizes leading `=`, `+`, `-`, `@`, `\t`, `\r`, `\n` cells and sanitizes `Content-Disposition` filenames.

---

## Transparency: AI-Assisted Development & Verification

In line with OpenSSF transparency practices:

- **Human Accountability:** AskBridge is architected, reviewed, maintained, and published by **Nguyen Thanh Nhan (`NGrey9`, VeriStack Studio)**.
- **AI-Assisted Engineering:** AI coding assistants were used to accelerate TypeScript scaffolding, test-case expansion, and documentation drafting.
- **Deterministic Automated Verification:** Every sync, multi-tenant isolation, webhook cryptography, SSRF, CSP/XSS, and CWE-1236 CSV invariant is verified by deterministic offline tests (`npm run typecheck`, `npm run build`, `npm test`, `npm run verify:repo`) running in CI across Linux and Windows.

---

## MIT Open Core vs. Managed Hosting & Flat-Rate Workspace Plans

The complete AskBridge server, Slack App Manifest, and legal documentation in this repository are open source under the **MIT License**.

| Capability | Self-Hosted MIT Core (`$0`) | Managed Pro Workspace (`$29/workspace/mo` planned) | Managed Scale Multi-Team (`$59/workspace/mo` planned) |
| :--- | :--- | :--- | :--- |
| Slack `/ask`, Emoji Reactions & Web Intake Form | Included (self-hosted) | Managed (up to 5,000 tickets/mo, unlimited seats) | Managed (unlimited tickets & seats) |
| Public + Private Channels & Internal Note Filter | Included (self-hosted) | Included (unlimited channels) | Included + Multi-Workspace Slack Connect |
| Multi-Team Linear Routing & SLA Alerts + CSV | Included (self-hosted) | Up to 3 Linear teams + SLA alerts | Unlimited Linear teams + Custom Domain Form |
| Infrastructure & Support | Self-managed / GitHub Issues | Managed HTTPS hosting + email support | Priority support + onboarding assistance |

Interested in managed flat-rate hosting, Slack Marketplace onboarding, or custom Linear triage workflows? Reach out directly to VeriStack Studio:

- **Contact & Inquiry Form:** [https://ngrey9.github.io/veristack-studio/#contact](https://ngrey9.github.io/veristack-studio/#contact)
- **Direct Email:** [nguyennhanqng123@gmail.com](mailto:nguyennhanqng123@gmail.com)

---

## Maintainer & Links

- **Maintainer:** Nguyen Thanh Nhan (`NGrey9`) — [VeriStack Studio](https://ngrey9.github.io/veristack-studio/)
- **Documentation & Legal Pages:** [https://ngrey9.github.io/askbridge/](https://ngrey9.github.io/askbridge/)
- **Source Repository:** [https://github.com/NGrey9/askbridge](https://github.com/NGrey9/askbridge)
- **Security Policy:** [SECURITY.md](./SECURITY.md)
- **Contributing Guide:** [CONTRIBUTING.md](./CONTRIBUTING.md)
- **Changelog:** [CHANGELOG.md](./CHANGELOG.md)
- **License:** [MIT](./LICENSE) — Copyright © 2026 Nguyen Thanh Nhan / VeriStack Studio
