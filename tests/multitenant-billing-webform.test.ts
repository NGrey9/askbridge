import { afterEach, describe, expect, it } from 'vitest';
import { signPolarWebhook } from '../src/billing/polar.js';
import { loadConfig } from '../src/config.js';
import type { LinearApiClient } from '../src/linear/linear-client.js';
import { createServer, type ServerBundle } from '../src/server/app.js';
import type { SlackApiClient } from '../src/slack/slack-client.js';

function createStubClients() {
  let issueNum = 0;
  const createdIssues: Array<{ title: string; description: string; teamId: string }> = [];
  const slackClient: SlackApiClient = {
    async postMessage(input) {
      return { ok: true, channel: input.channel, ts: `1766700000.${++issueNum}` };
    },
    async getThreadMessage() {
      return null;
    },
    async getUserDisplayName() {
      return 'User';
    },
  };
  const linearClient: LinearApiClient = {
    async createIssue(input) {
      issueNum += 1;
      createdIssues.push({ title: input.title, description: input.description, teamId: input.teamId });
      return {
        id: `lin_${issueNum}`,
        identifier: `ENG-${issueNum}`,
        url: `https://linear.app/test/issue/ENG-${issueNum}`,
        title: input.title,
        stateName: 'Triage',
        stateType: 'triage',
      };
    },
    async createComment(input) {
      return { id: `cmt_${++issueNum}`, body: input.body };
    },
  };
  return { slackClient, linearClient, createdIssues };
}

describe('Multi-Tenant Isolation, Plan Bypass Guard (403), Polar Billing & Web Intake Form', () => {
  const bundlesToClose: ServerBundle[] = [];

  afterEach(async () => {
    while (bundlesToClose.length > 0) {
      const b = bundlesToClose.pop()!;
      await b.app.close();
      b.db.close();
    }
  });

  function setupTwoWorkspaces(rateLimitMax = 3) {
    const fixedNow = new Date('2026-12-26T07:00:00.000Z');
    const stubs = createStubClients();
    const config = {
      ...loadConfig({ DATABASE_PATH: ':memory:', SEED_DEFAULT_WORKSPACE: 'false' }),
      polarWebhookSecret: `whsec_${Buffer.from('test-polar-billing-key-32-bytes!', 'utf8').toString('base64')}`,
      polarProProductId: 'prod_pro_29',
      polarScaleProductId: 'prod_scale_59',
      webFormRateLimitMax: rateLimitMax,
      webFormRateLimitWindowMs: 60_000,
    };

    const bundle = createServer({
      config,
      slackClient: stubs.slackClient,
      linearClient: stubs.linearClient,
      nowProvider: () => fixedNow,
    });
    bundlesToClose.push(bundle);

    const wsA = bundle.db.createWorkspace({
      slug: 'tenant-alpha',
      name: 'Alpha <script>alert(1)</script> Corp',
      apiKey: 'askb_key_alpha_secret',
      plan: 'free',
      slackTeamId: 'T_ALPHA',
      slackBotToken: 'xoxb-alpha-secret-token',
      slackSigningSecret: 'secret_alpha',
      linearApiKey: 'lin_api_alpha_secret',
      linearWebhookSecret: 'lin_wh_alpha',
      linearDefaultTeamId: 'team_alpha',
      webFormTitle: 'Alpha Support <img src=x onerror=alert(1)>',
    });

    const wsB = bundle.db.createWorkspace({
      slug: 'tenant-beta',
      name: 'Beta Corp',
      apiKey: 'askb_key_beta_secret',
      plan: 'pro',
      slackTeamId: 'T_BETA',
      slackBotToken: 'xoxb-beta-secret-token',
      slackSigningSecret: 'secret_beta',
      linearApiKey: 'lin_api_beta_secret',
      linearWebhookSecret: 'lin_wh_beta',
      linearDefaultTeamId: 'team_beta',
    });

    return { bundle, wsA, wsB, stubs, fixedNow, config };
  }

  it('enforces strict multi-tenant isolation between Workspace A and Workspace B', async () => {
    const { bundle, wsA } = setupTwoWorkspaces();

    // Unauthenticated API request -> 401
    const unauth = await bundle.app.inject({ method: 'GET', url: '/api/tickets' });
    expect(unauth.statusCode).toBe(401);

    // Create a ticket in Workspace A via Web Form
    const submitRes = await bundle.app.inject({
      method: 'POST',
      url: '/form/tenant-alpha/submit',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({
        requesterName: 'Alice',
        requesterEmail: 'alice@alpha.io',
        title: 'Alpha confidential billing bug',
        description: 'Only Alpha workspace should ever see this ticket.',
      }),
    });
    expect(submitRes.statusCode).toBe(201);
    const ticketAId = (submitRes.json() as { ticketId: string }).ticketId;

    // Workspace A sees its ticket
    const alphaList = await bundle.app.inject({
      method: 'GET',
      url: '/api/tickets',
      headers: { authorization: 'Bearer askb_key_alpha_secret' },
    });
    expect(alphaList.statusCode).toBe(200);
    expect((alphaList.json() as { tickets: unknown[] }).tickets).toHaveLength(1);

    // Workspace B sees ZERO tickets from Workspace A
    const betaList = await bundle.app.inject({
      method: 'GET',
      url: '/api/tickets',
      headers: { authorization: 'Bearer askb_key_beta_secret' },
    });
    expect(betaList.statusCode).toBe(200);
    expect((betaList.json() as { tickets: unknown[] }).tickets).toHaveLength(0);

    // Workspace B trying to fetch Workspace A's ticket by ID -> 404 (no existence leak!)
    const betaGetA = await bundle.app.inject({
      method: 'GET',
      url: `/api/tickets/${ticketAId}`,
      headers: { authorization: 'Bearer askb_key_beta_secret' },
    });
    expect(betaGetA.statusCode).toBe(404);

    // Workspace B trying to DELETE Workspace A's ticket -> 404, and ticket still exists for A!
    const betaDelA = await bundle.app.inject({
      method: 'DELETE',
      url: `/api/tickets/${ticketAId}`,
      headers: { authorization: 'Bearer askb_key_beta_secret' },
    });
    expect(betaDelA.statusCode).toBe(404);

    const alphaStillHas = await bundle.app.inject({
      method: 'GET',
      url: `/api/tickets/${ticketAId}`,
      headers: { authorization: 'Bearer askb_key_alpha_secret' },
    });
    expect(alphaStillHas.statusCode).toBe(200);

    // Workspace B attempting cross-tenant query parameter override -> 403
    const crossQuery = await bundle.app.inject({
      method: 'GET',
      url: `/api/tickets?workspaceId=${wsA.id}`,
      headers: { authorization: 'Bearer askb_key_beta_secret' },
    });
    expect(crossQuery.statusCode).toBe(403);

    // Workspace profile MUST NEVER leak raw secrets
    const wsProfile = await bundle.app.inject({
      method: 'GET',
      url: '/api/workspace',
      headers: { authorization: 'Bearer askb_key_alpha_secret' },
    });
    const rawProfileText = wsProfile.body;
    expect(rawProfileText).not.toContain('xoxb-alpha-secret-token');
    expect(rawProfileText).not.toContain('lin_api_alpha_secret');
    expect(rawProfileText).not.toContain('secret_alpha');
    expect(rawProfileText).not.toContain('apiKeyHash');
  });

  it('blocks PUT /api/workspace plan & billing bypass with HTTP 403 and upgrades only via verified Polar webhook', async () => {
    const { bundle, wsA, fixedNow, config } = setupTwoWorkspaces();

    const forbiddenPayloads = [
      { plan: 'scale' },
      { Plan: 'scale' },
      { PLAN: 'pro' },
      { plan: 'pro', name: 'Renamed' },
      { billingStatus: 'active' },
      { polarSubscriptionId: 'sub_fake_free_upgrade' },
      { apiKeyHash: '0'.repeat(64) },
      { slackBotToken: 'xoxb-hijack' },
      { workspace_id: 'ws_other' },
    ];

    for (const body of forbiddenPayloads) {
      const res = await bundle.app.inject({
        method: 'PUT',
        url: '/api/workspace',
        headers: {
          authorization: 'Bearer askb_key_alpha_secret',
          'content-type': 'application/json',
        },
        payload: JSON.stringify(body),
      });
      expect(res.statusCode).toBe(403);
      expect(res.json()).toMatchObject({ error: 'privileged_field_forbidden' });
    }

    // Confirm plan is STILL 'free' in SQLite
    expect(bundle.db.getWorkspaceById(wsA.id)?.plan).toBe('free');

    // Scale-only customDomain rejected while on free plan
    const freeCustomDomain = await bundle.app.inject({
      method: 'PUT',
      url: '/api/workspace',
      headers: {
        authorization: 'Bearer askb_key_alpha_secret',
        'content-type': 'application/json',
      },
      payload: JSON.stringify({ customDomain: 'support.alpha.io' }),
    });
    expect(freeCustomDomain.statusCode).toBe(403);

    // Polar webhook with unknown product_id trying to spoof plan via metadata.plan MUST NOT upgrade!
    const nowSec = Math.floor(fixedNow.getTime() / 1000);
    const spoofBody = JSON.stringify({
      type: 'subscription.active',
      data: {
        id: 'sub_spoof_01',
        status: 'active',
        customer_id: 'cus_attacker',
        product_id: 'prod_cheap_addon',
        metadata: { workspace_id: wsA.id, plan: 'scale' },
      },
    });
    const spoofRes = await bundle.app.inject({
      method: 'POST',
      url: '/webhooks/polar',
      headers: {
        'content-type': 'application/json',
        'webhook-id': 'wh_polar_spoof_1',
        'webhook-timestamp': String(nowSec),
        'webhook-signature': signPolarWebhook(config.polarWebhookSecret, 'wh_polar_spoof_1', nowSec, spoofBody),
      },
      payload: spoofBody,
    });
    expect(spoofRes.statusCode).toBe(200);
    expect(spoofRes.json()).toMatchObject({ ok: true, ignored: true });
    expect(bundle.db.getWorkspaceById(wsA.id)?.plan).toBe('free');

    // Incomplete / abandoned Polar checkout MUST NOT upgrade Free workspace to paid plan!
    const incompleteBody = JSON.stringify({
      type: 'subscription.created',
      data: {
        id: 'sub_incomplete_1',
        status: 'incomplete',
        customer_id: 'cus_abandoned',
        product_id: config.polarScaleProductId,
        metadata: { workspace_id: wsA.id },
      },
    });
    const incompleteRes = await bundle.app.inject({
      method: 'POST',
      url: '/webhooks/polar',
      headers: {
        'content-type': 'application/json',
        'webhook-id': 'wh_polar_incomplete_1',
        'webhook-timestamp': String(nowSec),
        'webhook-signature': signPolarWebhook(
          config.polarWebhookSecret,
          'wh_polar_incomplete_1',
          nowSec,
          incompleteBody,
        ),
      },
      payload: incompleteBody,
    });
    expect(incompleteRes.statusCode).toBe(200);
    expect(incompleteRes.json()).toMatchObject({ ok: true, ignored: true });
    expect(bundle.db.getWorkspaceById(wsA.id)?.plan).toBe('free');

    // Legitimate Polar.sh verified webhook upgrades Alpha to 'scale'
    const polarBody = JSON.stringify({
      type: 'subscription.active',
      data: {
        id: 'sub_polar_live_99',
        status: 'active',
        customer_id: 'cus_vn_01',
        product_id: config.polarScaleProductId,
        metadata: { workspace_id: wsA.id },
      },
    });
    const polarSig = signPolarWebhook(config.polarWebhookSecret, 'wh_polar_evt_1', nowSec, polarBody);

    const upgradeRes = await bundle.app.inject({
      method: 'POST',
      url: '/webhooks/polar',
      headers: {
        'content-type': 'application/json',
        'webhook-id': 'wh_polar_evt_1',
        'webhook-timestamp': String(nowSec),
        'webhook-signature': polarSig,
      },
      payload: polarBody,
    });
    expect(upgradeRes.statusCode).toBe(200);
    expect(upgradeRes.json()).toMatchObject({ ok: true, applied: true, plan: 'scale' });
    expect(bundle.db.getWorkspaceById(wsA.id)?.plan).toBe('scale');

    // Now whitelisted customDomain succeeds, while SSRF-like localhost domain is rejected (400)
    const badDomain = await bundle.app.inject({
      method: 'PUT',
      url: '/api/workspace',
      headers: {
        authorization: 'Bearer askb_key_alpha_secret',
        'content-type': 'application/json',
      },
      payload: JSON.stringify({ customDomain: '127.0.0.1' }),
    });
    expect(badDomain.statusCode).toBe(400);

    const goodUpdate = await bundle.app.inject({
      method: 'PUT',
      url: '/api/workspace',
      headers: {
        authorization: 'Bearer askb_key_alpha_secret',
        'content-type': 'application/json',
      },
      payload: JSON.stringify({
        customDomain: 'support.alpha.io',
        triggerEmojis: ['ticket', 'bug', 'sos'],
        slaFirstResponseMinutes: 30,
      }),
    });
    expect(goodUpdate.statusCode).toBe(200);
    expect(goodUpdate.json()).toMatchObject({
      workspace: {
        plan: 'scale',
        customDomain: 'support.alpha.io',
        slaFirstResponseMinutes: 30,
      },
    });

    // Unpaid / incomplete_expired subscription updates MUST downgrade back to Free!
    const unpaidBody = JSON.stringify({
      type: 'subscription.updated',
      data: {
        id: 'sub_polar_live_99',
        status: 'unpaid',
        customer_id: 'cus_vn_01',
        product_id: config.polarScaleProductId,
        metadata: { workspace_id: wsA.id },
      },
    });
    const unpaidRes = await bundle.app.inject({
      method: 'POST',
      url: '/webhooks/polar',
      headers: {
        'content-type': 'application/json',
        'webhook-id': 'wh_polar_unpaid_1',
        'webhook-timestamp': String(nowSec),
        'webhook-signature': signPolarWebhook(
          config.polarWebhookSecret,
          'wh_polar_unpaid_1',
          nowSec,
          unpaidBody,
        ),
      },
      payload: unpaidBody,
    });
    expect(unpaidRes.statusCode).toBe(200);
    expect(unpaidRes.json()).toMatchObject({ ok: true, plan: 'free', billingStatus: 'past_due' });
    expect(bundle.db.getWorkspaceById(wsA.id)?.plan).toBe('free');
  });

  it('escapes XSS on Web Intake Form, traps honeypot bots, enforces payload limits & rate limits', async () => {
    const { bundle, stubs } = setupTwoWorkspaces(2);

    // 1. HTML Escape + strict CSP check on GET /form/tenant-alpha
    const formHtmlRes = await bundle.app.inject({ method: 'GET', url: '/form/tenant-alpha' });
    expect(formHtmlRes.statusCode).toBe(200);
    expect(formHtmlRes.body).not.toContain('<script>alert(1)</script>');
    expect(formHtmlRes.body).not.toContain('<img src=x onerror=alert(1)>');
    expect(formHtmlRes.body).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(formHtmlRes.headers['content-security-policy']).toContain("script-src 'self'");
    expect(formHtmlRes.headers['content-security-policy']).not.toContain('unsafe-inline');

    // 2. Honeypot bot submission -> 400 and ZERO issues created in Linear!
    const botRes = await bundle.app.inject({
      method: 'POST',
      url: '/form/tenant-alpha/submit',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({
        requesterName: 'Spam Bot',
        requesterEmail: 'bot@spam.example',
        title: 'Buy cheap links',
        description: 'Automated spam message',
        honeypot: 'https://spam.example',
      }),
    });
    expect(botRes.statusCode).toBe(400);
    expect(botRes.json()).toMatchObject({ error: 'HONEYPOT_TRIGGERED' });
    expect(stubs.createdIssues).toHaveLength(0);

    // 3. Oversized payload (> 32 KB cap) -> 413 Payload Too Large
    const hugeRes = await bundle.app.inject({
      method: 'POST',
      url: '/form/tenant-alpha/submit',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({
        requesterName: 'User',
        requesterEmail: 'u@example.com',
        title: 'Oversized test',
        description: 'A'.repeat(40_000),
      }),
    });
    expect(hugeRes.statusCode).toBe(413);

    // 4. Rate limiter triggers 429 + Retry-After after 2 requests from same IP
    const ok2 = await bundle.app.inject({
      method: 'POST',
      url: '/form/tenant-alpha/submit',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({
        requesterName: 'Real User',
        requesterEmail: 'real@example.com',
        title: 'Legit ticket #2',
        description: 'Cannot export PDF report from billing settings.',
      }),
    });
    expect(ok2.statusCode).toBe(201);

    const blocked3 = await bundle.app.inject({
      method: 'POST',
      url: '/form/tenant-alpha/submit',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({
        requesterName: 'Real User',
        requesterEmail: 'real@example.com',
        title: 'Burst ticket #3',
        description: 'Should hit rate limit.',
      }),
    });
    expect(blocked3.statusCode).toBe(429);
    expect(blocked3.headers['retry-after']).toBeDefined();
  });

  it('enforces Free plan 50 tickets/month quota atomically', async () => {
    const { bundle, wsA } = setupTwoWorkspaces(100);

    // Seed 50 existing tickets in current month
    for (let i = 1; i <= 50; i += 1) {
      bundle.db.createTicketMapping({
        workspaceId: wsA.id,
        source: 'web_form',
        channelType: 'web',
        slackTeamId: null,
        slackChannelId: null,
        slackThreadTs: null,
        linearIssueId: `seed_lin_${i}`,
        linearIdentifier: `ENG-${i}`,
        linearTeamId: 'team_alpha',
        linearUrl: null,
        title: `Seeded ticket ${i}`,
        description: 'Seeded',
        status: 'Triage',
        statusType: 'triage',
        priority: 3,
        labels: [],
        requesterName: 'Tester',
        requesterEmail: 't@example.com',
        requesterSlackUserId: null,
        slaFirstResponseMinutes: 60,
        slaResolutionMinutes: 1440,
      });
    }

    // 51st ticket must fail with HTTP 402 MONTHLY_QUOTA_EXCEEDED
    const overQuota = await bundle.app.inject({
      method: 'POST',
      url: '/form/tenant-alpha/submit',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({
        requesterName: 'Overflow User',
        requesterEmail: 'over@example.com',
        title: 'Ticket 51 over free quota',
        description: 'Should be blocked by Free 50/mo limit.',
      }),
    });
    expect(overQuota.statusCode).toBe(402);
    expect(overQuota.json()).toMatchObject({ error: 'MONTHLY_QUOTA_EXCEEDED' });
  });
});
