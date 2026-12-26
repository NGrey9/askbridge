# Contributing to AskBridge

Thank you for helping improve AskBridge — the open-source, flat-rate Slack & Web Form to Linear Triage bridge.

## Prerequisites

- **Node.js `>= 24.0.0`** (uses built-in `node:sqlite` and `node:test`)
- **npm** (bundled with Node.js)
- **Git**

## Engineering Standards

1. **Minimal Runtime Footprint:** Keep runtime dependencies lean (currently `fastify` + Node.js 24 built-ins). New dependencies require explicit security and maintenance justification.
2. **Security Regressions Required:** Any change affecting Slack/Linear/Polar webhook verification, SSRF guards, multi-tenant SQLite queries, web form rate limiting, anti-echo sync logic, CSP/HTML escaping, or CSV export must include automated tests in `tests/`.
3. **Zero Slop & Zero Local Paths:** Never commit `.env` files, SQLite database files, real tokens/secrets, hardcoded local paths, unowned placeholder domains, or external CDN references inside `docs/`.
4. **AI-Assisted Contributions:** AI-assisted code is welcome provided the contributor has personally reviewed every line, verified all security boundaries and tests locally, and disclosed material AI assistance in the pull request description.

## Local Verification Workflow

Run the full verification suite before opening a pull request:

```bash
npm ci
npm run typecheck
npm run build
npm test
npm run verify:repo
```

## Pull Request Process

1. Fork `https://github.com/NGrey9/askbridge` and branch from `main`.
2. Keep pull requests focused on a single feature or fix with clear commit messages.
3. Ensure GitHub Actions CI passes on both `ubuntu-latest` and `windows-latest`.
4. Update `README.md`, `docs/`, or `CHANGELOG.md` whenever user-facing routes, manifest scopes, or environment variables change.

## Licensing

By contributing to AskBridge, you agree that your contributions will be licensed under the [MIT License](./LICENSE).

## Security Vulnerabilities

Please follow [SECURITY.md](./SECURITY.md) for private security disclosures instead of opening public issues.
