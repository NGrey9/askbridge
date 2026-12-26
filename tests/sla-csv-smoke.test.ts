import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';
import { AskBridgeDb } from '../src/core/db.js';
import { sanitizeCsvCell, sanitizeDownloadFilename } from '../src/core/sla.js';
import { BidirectionalSyncEngine } from '../src/core/sync-engine.js';
import type { LinearApiClient } from '../src/linear/linear-client.js';
import { createServer, type ServerBundle } from '../src/server/app.js';
import type { SlackApiClient } from '../src/slack/slack-client.js';

describe('SLA Alerts, CSV Formula Injection Protection & Live HTTP Smoke Test', () => {
  let bundle: ServerBundle;
  let baseUrl: string;
  const slackAlertsPosted: Array<{ channel: string; text: string }> = [];
  const apiKey = 'askb_smoke_test_key';
  const baseNow = new Date('2026-12-26T10:00:00.000Z');

  beforeAll(async () => {
    const slackClient: SlackApiClient = {
      async postMessage(input) {
        slackAlertsPosted.push({ channel: input.channel, text: input.text });
        return { ok: true, channel: input.channel, ts: `1766710000.${slackAlertsPosted.length}` };
      },
      async getThreadMessage() {
        return null;
      },
      async getUserDisplayName() {
        return 'Admin';
      },
    };
    const linearClient: LinearApiClient = {
      async createIssue(input) {
        return {
          id: 'lin_smoke_1',
          identifier: 'ENG-901',
          url: 'https://linear.app/smoke/issue/ENG-901',
          title: input.title,
          stateName: 'Triage',
          stateType: 'triage',
        };
      },
      async createComment(input) {
        return { id: 'cmt_smoke_1', body: input.body };
      },
    };

    const config = {
      ...loadConfig({ DATABASE_PATH: ':memory:', SEED_DEFAULT_WORKSPACE: 'false' }),
      port: 0,
      host: '127.0.0.1',
    };

    bundle = createServer({
      config,
      slackClient,
      linearClient,
      nowProvider: () => baseNow,
    });

    const ws = bundle.db.createWorkspace({
      slug: 'smoke-org',
      name: 'Smoke Test Org',
      apiKey,
      plan: 'scale',
      slackTeamId: 'T_SMOKE',
      slackBotToken: 'xoxb-smoke',
      slackSigningSecret: 'smoke_slack_secret',
      triageChannelId: 'C01TRIAGE',
      linearApiKey: 'lin_smoke',
      linearWebhookSecret: 'smoke_linear_secret',
      linearDefaultTeamId: 'team_smoke',
      slaFirstResponseMinutes: 30,
      slaResolutionMinutes: 120,
    });

    // Ticket 1: Created 3 hours ago with NO response -> breaches BOTH First-Response & Resolution SLA,
    // AND carries nasty CSV Formula Injection payloads in title/requesterName!
    bundle.db.createTicketMapping({
      workspaceId: ws.id,
      source: 'web_form',
      channelType: 'web',
      slackTeamId: null,
      slackChannelId: null,
      slackThreadTs: null,
      linearIssueId: 'lin_breach_1',
      linearIdentifier: 'ENG-501',
      linearTeamId: 'team_smoke',
      linearUrl: 'https://linear.app/smoke/issue/ENG-501',
      title: `=CMD|' /C calc'!A0\r\n=HYPERLINK("http://evil.test")`,
      description: 'Formula injection probe',
      status: 'Triage',
      statusType: 'triage',
      priority: 1,
      labels: ['+1+1', '@SUM(1+1)'],
      requesterName: '  -2+3',
      requesterEmail: 'attacker@example.com',
      requesterSlackUserId: null,
      slaFirstResponseMinutes: 30,
      slaResolutionMinutes: 120,
      nowIso: new Date(baseNow.getTime() - 180 * 60_000).toISOString(),
    });

    // Ticket 2: Created 60 mins ago, responded in 10 mins, resolved in 40 mins (healthy SLA)
    const t2 = bundle.db.createTicketMapping({
      workspaceId: ws.id,
      source: 'slack_reaction',
      channelType: 'private',
      slackTeamId: 'T_SMOKE',
      slackChannelId: 'G01PRIV',
      slackThreadTs: '1766700001.1',
      linearIssueId: 'lin_ok_2',
      linearIdentifier: 'ENG-502',
      linearTeamId: 'team_smoke',
      linearUrl: 'https://linear.app/smoke/issue/ENG-502',
      title: '\t=1+1 sneaky tab formula',
      description: 'Resolved fast',
      status: 'Triage',
      statusType: 'triage',
      priority: 2,
      labels: ['private-slack'],
      requesterName: 'Lan Dev',
      requesterEmail: null,
      requesterSlackUserId: 'U_LAN',
      slaFirstResponseMinutes: 30,
      slaResolutionMinutes: 120,
      nowIso: new Date(baseNow.getTime() - 60 * 60_000).toISOString(),
    });
    bundle.db.updateTicketStatus(ws.id, t2.id, {
      status: 'Done',
      statusType: 'completed',
      firstResponseAt: new Date(baseNow.getTime() - 50 * 60_000).toISOString(),
      resolvedAt: new Date(baseNow.getTime() - 20 * 60_000).toISOString(),
      updatedAt: baseNow.toISOString(),
    });

    baseUrl = await bundle.app.listen({ port: 0, host: '127.0.0.1' });
  });

  afterAll(async () => {
    await bundle.app.close();
    bundle.db.close();
  });

  it('neutralizes all CWE-1236 CSV Formula Injection payloads and sanitizes download filenames', () => {
    const payloads = [
      "=CMD|' /C calc'!A0",
      '+1+1',
      '-2+3',
      '@SUM(1+1)',
      '\t=1+1',
      '\r\n=1+1',
      '   =HYPERLINK("https://evil.test")',
    ];
    for (const p of payloads) {
      const safe = sanitizeCsvCell(p);
      expect(safe.startsWith(`"'`), `Expected ${p} -> ${safe} to be neutralized`).toBe(true);
      expect(safe).not.toContain('\r');
      expect(safe).not.toContain('\n');
    }

    const cleanName = sanitizeDownloadFilename('../../etc/passwd"; evil="1\r\nX-Injected: yes.csv');
    expect(cleanName).not.toContain('..');
    expect(cleanName).not.toContain('/');
    expect(cleanName).not.toContain('"');
    expect(cleanName).not.toContain('\r');
    expect(cleanName).not.toContain('\n');
    expect(cleanName).not.toContain(';');
  });

  it('detects SLA breaches, notifies triage channel once (idempotent), and computes accurate metrics', async () => {
    const firstCheck = await fetch(`${baseUrl}/api/sla/check`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    expect(firstCheck.status).toBe(200);
    const firstJson = (await firstCheck.json()) as { alertsSent: unknown[] };
    expect(firstJson.alertsSent).toHaveLength(2); // first_response + resolution breach on ENG-501
    expect(slackAlertsPosted).toHaveLength(2);
    expect(slackAlertsPosted[0]?.channel).toBe('C01TRIAGE');
    expect(slackAlertsPosted[0]?.text).toContain('ENG-501');

    // Second run must be idempotent (0 duplicate alerts)
    const secondCheck = await fetch(`${baseUrl}/api/sla/check`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    expect(secondCheck.status).toBe(200);
    expect(((await secondCheck.json()) as { alertsSent: unknown[] }).alertsSent).toHaveLength(0);
    expect(slackAlertsPosted).toHaveLength(2);

    const metricsRes = await fetch(`${baseUrl}/api/sla/metrics`, {
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    expect(metricsRes.status).toBe(200);
    const metricsJson = (await metricsRes.json()) as {
      metrics: {
        totalTickets: number;
        openTickets: number;
        resolvedTickets: number;
        firstResponseBreaches: number;
        resolutionBreaches: number;
        avgFirstResponseMinutes: number;
        avgResolutionMinutes: number;
      };
    };
    expect(metricsJson.metrics).toMatchObject({
      totalTickets: 2,
      openTickets: 1,
      resolvedTickets: 1,
      firstResponseBreaches: 1,
      resolutionBreaches: 1,
      avgFirstResponseMinutes: 10,
      avgResolutionMinutes: 40,
    });
  });

  it('passes live HTTP smoke test across health, dashboard, web form, static assets, and safe CSV export', async () => {
    // 1. /health
    const healthRes = await fetch(`${baseUrl}/health`);
    expect(healthRes.status).toBe(200);
    expect(await healthRes.json()).toMatchObject({ ok: true, service: 'askbridge-app' });

    // 2. / Admin Dashboard & static assets — audit for ZERO innerHTML, ZERO inline onclick, strict CSP
    const dashRes = await fetch(`${baseUrl}/`);
    expect(dashRes.status).toBe(200);
    const dashHtml = await dashRes.text();
    const dashCsp = dashRes.headers.get('content-security-policy') ?? '';
    expect(dashCsp).toContain("script-src 'self'");
    expect(dashCsp).not.toContain('unsafe-inline');
    expect(dashRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(dashRes.headers.get('x-frame-options')).toBe('DENY');

    const formRes = await fetch(`${baseUrl}/form/smoke-org`);
    expect(formRes.status).toBe(200);
    const formHtml = await formRes.text();

    const dashJs = await (await fetch(`${baseUrl}/assets/dashboard.js`)).text();
    const formJs = await (await fetch(`${baseUrl}/assets/form.js`)).text();
    const appCss = await (await fetch(`${baseUrl}/assets/app.css`)).text();
    expect(appCss).toContain('.ab-card');

    for (const content of [dashHtml, formHtml, dashJs, formJs]) {
      expect(content).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/i);
      expect(content).not.toMatch(/\sonclick\s*=|\sonerror\s*=|\sonload\s*=/i);
    }

    // Verify dashboard auth failure does NOT overwrite invalid-key error with success banner
    expect(dashJs).toContain('const authenticated = await loadAll();');
    expect(dashJs).toContain('if (authenticated) {');
    expect(dashJs).toContain('window.sessionStorage.removeItem(STORAGE_KEY);');

    // 3. CSV export with malicious filename injection attempt
    const csvRes = await fetch(
      `${baseUrl}/api/sla/export.csv?filename=${encodeURIComponent('evil"; injected="1\r\nX-Bad: 1')}`,
      { headers: { Authorization: `Bearer ${apiKey}` } },
    );
    expect(csvRes.status).toBe(200);
    const disposition = csvRes.headers.get('content-disposition') ?? '';
    expect(disposition).toMatch(/^attachment; filename="[A-Za-z0-9._-]+\.csv"$/);

    const csvBody = await csvRes.text();
    const lines = csvBody.trim().split('\r\n');
    expect(lines).toHaveLength(3); // header + 2 rows (newlines inside title MUST NOT split rows!)
    expect(csvBody).toContain(`"'=CMD|' /C calc'!A0 =HYPERLINK(""http://evil.test"")"`);
    expect(csvBody).toContain(`"'  -2+3"`);
    expect(csvBody).toContain(`"'\t=1+1 sneaky tab formula"`);
  });

  it('includes valid Slack App Manifest and GitHub Pages legal docs', () => {
    const rootDir = resolve(import.meta.dirname, '..');
    const manifestPath = resolve(rootDir, 'slack-app-manifest.yaml');
    expect(existsSync(manifestPath)).toBe(true);
    const manifest = readFileSync(manifestPath, 'utf8');
    for (const scope of [
      'commands',
      'reactions:read',
      'channels:history',
      'groups:history',
      'chat:write',
      'users:read',
    ]) {
      expect(manifest).toContain(scope);
    }
    expect(manifest).toContain('command: /ask');

    for (const page of ['.nojekyll', 'index.html', 'privacy.html', 'terms.html', 'refund.html', 'styles.css', 'app.js']) {
      const p = resolve(rootDir, 'docs', page);
      expect(existsSync(p), `Missing docs/${page}`).toBe(true);
    }
    const docsIndex = readFileSync(resolve(rootDir, 'docs', 'index.html'), 'utf8');
    expect(docsIndex).toContain('$29');
    expect(docsIndex).toContain('$59');
    expect(docsIndex).toContain('14-day');
  });

  it('persists SQLite WAL mode and anti-echo hashes across DB restart', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'askbridge-wal-'));
    const dbFile = join(dir, 'askbridge.sqlite');
    let linearCommentCalls = 0;

    const slackStub: SlackApiClient = {
      async postMessage(input) {
        return { ok: true, channel: input.channel, ts: '1766799999.000100' };
      },
      async getThreadMessage() {
        return null;
      },
      async getUserDisplayName() {
        return 'User';
      },
    };
    const linearStub: LinearApiClient = {
      async createIssue(input) {
        return {
          id: 'lin_wal_1',
          identifier: 'WAL-1',
          url: 'https://linear.app/wal/issue/WAL-1',
          title: input.title,
          stateName: 'Triage',
          stateType: 'triage',
        };
      },
      async createComment(input) {
        linearCommentCalls += 1;
        return { id: `cmt_wal_${linearCommentCalls}`, body: input.body };
      },
    };

    try {
      // Session 1: Create DB, verify WAL mode, sync a Linear comment to Slack
      const db1 = new AskBridgeDb(dbFile);
      expect(db1.journalMode.toLowerCase()).toBe('wal');

      const ws = db1.createWorkspace({
        slug: 'wal-org',
        name: 'WAL Org',
        apiKey: 'askb_wal_key',
        plan: 'pro',
        slackTeamId: 'T_WAL',
        slackBotToken: 'xoxb-wal',
        slackSigningSecret: 'sec_wal',
        linearApiKey: 'lin_wal',
        linearWebhookSecret: 'lsec_wal',
        linearDefaultTeamId: 'team_wal',
      });

      db1.createTicketMapping({
        workspaceId: ws.id,
        source: 'slack_reaction',
        channelType: 'public',
        slackTeamId: 'T_WAL',
        slackChannelId: 'C_WAL',
        slackThreadTs: '1766700001.000100',
        linearIssueId: 'lin_wal_1',
        linearIdentifier: 'WAL-1',
        linearTeamId: 'team_wal',
        linearUrl: 'https://linear.app/wal/issue/WAL-1',
        title: 'Persistence check',
        description: 'WAL durability test',
        status: 'Triage',
        statusType: 'triage',
        priority: 3,
        labels: [],
        requesterName: 'Alice',
        requesterEmail: null,
        requesterSlackUserId: 'U1',
        slaFirstResponseMinutes: 60,
        slaResolutionMinutes: 1440,
      });

      const engine1 = new BidirectionalSyncEngine(db1, slackStub, linearStub);
      const out1 = await engine1.handleLinearCommentWebhook(ws, {
        deliveryId: 'd_wal_1',
        commentId: 'c_wal_1',
        issueId: 'lin_wal_1',
        body: 'Persisted Linear reply before restart',
        authorName: 'Eng',
      });
      expect(out1.action).toBe('synced_linear_comment_to_slack');
      db1.close();

      // Session 2: Reopen same SQLite WAL file and verify Slack echo after restart STILL causes 0 Linear calls!
      const db2 = new AskBridgeDb(dbFile);
      const wsReopened = db2.getWorkspaceBySlug('wal-org')!;
      expect(wsReopened).not.toBeNull();
      const engine2 = new BidirectionalSyncEngine(db2, slackStub, linearStub);
      const echoAfterRestart = await engine2.handleSlackThreadReply(wsReopened, {
        eventId: 'ev_after_restart',
        channel: 'C_WAL',
        threadTs: '1766700001.000100',
        messageTs: '1766799999.000100',
        userId: 'U_ANY',
        text: '[Linear · Eng] Persisted Linear reply before restart',
      });
      expect(echoAfterRestart.action).toBe('ignored_echo');
      expect(linearCommentCalls).toBe(0);
      db2.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
