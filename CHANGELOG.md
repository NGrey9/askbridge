# Changelog

All notable changes to **AskBridge** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-26

### Added
- **3 Zero-Friction Intake Sources (`src/core/router.ts`, `src/server/ui/web-form.ts`):**
  - Slack `/ask` slash command supporting `[urgent|high|bug|billing]` routing hints.
  - Slack emoji reaction intake (`:ticket:`, `:sos:`, or customizable per-workspace emojis) across Public channels (`C...`), Private channels (`G...`), and Slack Connect threads with idempotent deduplication.
  - Embeddable Zero-Auth Web Intake Form (`/form/:workspaceSlug`) with honeypot spam trap, IP + workspace sliding-window rate limiting (`429 + Retry-After`), 32 KB payload cap, and strict HTML escaping.
- **5-Layer Loop-Free 2-Way Sync Engine (`src/core/sync-engine.ts`, `src/core/db.ts`):**
  - Persistent `node:sqlite` WAL storage with atomic `BEGIN IMMEDIATE` transactions mapping `(workspace_id, slack_channel_id, slack_thread_ts)` to `(linear_issue_id, linear_identifier)`.
  - Anti-echo protection via `webhook_deliveries` deduplication, bot-user filtering, `mirrored_external_id` matching, pre-dispatch `content_hash` locking, and `sync_origin` separation.
  - Internal/private Linear note filtering (`[internal]`, `[private]`, `🔒`, `/internal`, `isInternal: true`) preventing private engineering discussions from leaking into Slack.
- **Defense-in-Depth Security (`src/slack/`, `src/linear/`, `src/billing/`, `src/core/ssrf.ts`):**
  - Constant-time HMAC-SHA256 verification and 5-minute replay windows for Slack v0, Linear Webhooks, and Polar.sh Standard Webhooks.
  - Strict `PUT /api/workspace` whitelist (`403 Forbidden` on privileged billing field mutation), cross-tenant isolation, SSRF host/IP/NAT64/3xx redirect blocking, strict CSP dashboard with zero `innerHTML`/inline `on*`, and CWE-1236 formula-safe CSV export.
- **SLA & Triage Metrics (`src/core/sla.ts`):**
  - First-response and resolution SLA tracking (Average & P95), idempotent Slack triage breach alerts, and RFC 6266 sanitized CSV export.
- **Marketplace, Governance & Static Docs (`slack-app-manifest.yaml`, `docs/`, `.github/workflows/ci.yml`):**
  - Least-privilege Slack App Manifest (`commands`, `reactions:read`, `channels:history`, `groups:history`, `chat:write`, `users:read`).
  - MIT license, `SECURITY.md`, `CONTRIBUTING.md`, Linux/Windows CI workflow, zero-CDN GitHub Pages site (`https://ngrey9.github.io/askbridge/`) with Privacy Policy, Terms of Service, and 14-Day Refund Policy.
