import { createHmac } from 'node:crypto';
import { createServer as createHttpServer, type Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';
import {
  SsrfViolationError,
  assertSafeOutboundUrlSync,
  isPrivateOrReservedIp,
  safeFetch,
} from '../src/core/ssrf.js';
import {
  resolvePolarSubscriptionUpdate,
  signPolarWebhook,
  verifyPolarWebhookSignature,
} from '../src/billing/polar.js';
import { HttpLinearClient, signLinearWebhook, verifyLinearWebhookSignature } from '../src/linear/index.js';
import { createServer } from '../src/server/app.js';
import { HttpSlackClient, signSlackRequest, verifySlackSignature } from '../src/slack/index.js';

describe('Dual Webhook HMAC Security & Replay Protection', () => {
  const slackSecret = 'slack_signing_secret_prod_test';
  const linearSecret = 'linear_webhook_secret_prod_test';
  const polarRawKeyBytes = Buffer.from('polar-standard-webhooks-32byte-k', 'utf8');
  const polarSecret = `whsec_${polarRawKeyBytes.toString('base64')}`;

  it('verifies Slack v0 HMAC signature, rejects tampered signatures and >5m replays', () => {
    const nowSec = 1_766_700_000;
    const rawBody = JSON.stringify({ type: 'url_verification', challenge: 'abc123' });
    const validSig = signSlackRequest(slackSecret, nowSec, rawBody);

    expect(
      verifySlackSignature({
        signingSecret: slackSecret,
        timestampHeader: String(nowSec),
        signatureHeader: validSig,
        rawBody,
        nowEpochSeconds: nowSec,
      }),
    ).toEqual({ valid: true, timestamp: nowSec });

    // Tampered body / bad signature
    expect(
      verifySlackSignature({
        signingSecret: slackSecret,
        timestampHeader: String(nowSec),
        signatureHeader: validSig,
        rawBody: rawBody + ' ',
        nowEpochSeconds: nowSec,
      }).valid,
    ).toBe(false);

    // Replay attack: 301 seconds in the past
    const staleTs = nowSec - 301;
    const staleSig = signSlackRequest(slackSecret, staleTs, rawBody);
    const staleCheck = verifySlackSignature({
      signingSecret: slackSecret,
      timestampHeader: String(staleTs),
      signatureHeader: staleSig,
      rawBody,
      nowEpochSeconds: nowSec,
    });
    expect(staleCheck.valid).toBe(false);
    expect(staleCheck.reason).toBe('timestamp_expired');

    // Replay attack: 301 seconds in the future
    const futureTs = nowSec + 301;
    const futureCheck = verifySlackSignature({
      signingSecret: slackSecret,
      timestampHeader: String(futureTs),
      signatureHeader: signSlackRequest(slackSecret, futureTs, rawBody),
      rawBody,
      nowEpochSeconds: nowSec,
    });
    expect(futureCheck.valid).toBe(false);
    expect(futureCheck.reason).toBe('timestamp_expired');

    // Malformed timestamp suffix injection
    const malformed = verifySlackSignature({
      signingSecret: slackSecret,
      timestampHeader: `${nowSec}evil`,
      signatureHeader: validSig,
      rawBody,
      nowEpochSeconds: nowSec,
    });
    expect(malformed.valid).toBe(false);
    expect(malformed.reason).toBe('invalid_timestamp');
  });

  it('verifies Linear HMAC signature and webhookTimestamp replay protection', () => {
    const nowMs = 1_766_700_000_000;
    const payload = { action: 'create', type: 'Comment', webhookTimestamp: nowMs, data: { id: 'c1' } };
    const raw = JSON.stringify(payload);
    const sig = signLinearWebhook(linearSecret, raw);

    expect(
      verifyLinearWebhookSignature({
        webhookSecret: linearSecret,
        signatureHeader: sig,
        rawBody: raw,
        webhookTimestamp: nowMs,
        nowMs,
      }).valid,
    ).toBe(true);

    // Wrong signature
    expect(
      verifyLinearWebhookSignature({
        webhookSecret: linearSecret,
        signatureHeader: '0'.repeat(64),
        rawBody: raw,
        webhookTimestamp: nowMs,
        nowMs,
      }),
    ).toMatchObject({ valid: false, reason: 'signature_mismatch' });

    // Missing timestamp
    expect(
      verifyLinearWebhookSignature({
        webhookSecret: linearSecret,
        signatureHeader: sig,
        rawBody: raw,
        webhookTimestamp: undefined,
        nowMs,
      }),
    ).toMatchObject({ valid: false, reason: 'missing_timestamp' });

    // Expired timestamp (>5 min)
    expect(
      verifyLinearWebhookSignature({
        webhookSecret: linearSecret,
        signatureHeader: sig,
        rawBody: raw,
        webhookTimestamp: nowMs - 301_000,
        nowMs,
      }),
    ).toMatchObject({ valid: false, reason: 'timestamp_expired' });
  });

  it('verifies Polar.sh Standard Webhooks signature (base64 whsec_ decoding) and rejects replays', () => {
    const nowSec = 1_766_700_000;
    const raw = JSON.stringify({ type: 'subscription.active', data: { id: 'sub_1' } });
    // Compute directly per Standard Webhooks spec: HMAC-SHA256(base64_decode(secret_after_whsec_), `${id}.${ts}.${raw}`)
    const specSig =
      'v1,' +
      createHmac('sha256', polarRawKeyBytes)
        .update(`msg_001.${nowSec}.${raw}`, 'utf8')
        .digest('base64');

    expect(signPolarWebhook(polarSecret, 'msg_001', nowSec, raw)).toBe(specSig);

    expect(
      verifyPolarWebhookSignature(
        polarSecret,
        { webhookId: 'msg_001', webhookTimestamp: String(nowSec), webhookSignature: specSig },
        raw,
        nowSec,
      ).valid,
    ).toBe(true);

    // Signing with raw UTF-8 of the base64 string (old bug) MUST fail!
    const wrongUtf8Sig =
      'v1,' +
      createHmac('sha256', Buffer.from(polarSecret.slice(6), 'utf8'))
        .update(`msg_001.${nowSec}.${raw}`, 'utf8')
        .digest('base64');
    expect(
      verifyPolarWebhookSignature(
        polarSecret,
        { webhookId: 'msg_001', webhookTimestamp: String(nowSec), webhookSignature: wrongUtf8Sig },
        raw,
        nowSec,
      ),
    ).toMatchObject({ valid: false, reason: 'signature_mismatch' });

    expect(
      verifyPolarWebhookSignature(
        polarSecret,
        { webhookId: 'msg_001', webhookTimestamp: String(nowSec - 400), webhookSignature: specSig },
        raw,
        nowSec,
      ),
    ).toMatchObject({ valid: false, reason: 'timestamp_expired' });

    expect(
      verifyPolarWebhookSignature(
        polarSecret,
        { webhookId: 'msg_001', webhookTimestamp: String(nowSec), webhookSignature: 'v1,invalidbase64==' },
        raw,
        nowSec,
      ),
    ).toMatchObject({ valid: false, reason: 'signature_mismatch' });
  });

  it('enforces fail-closed Polar.sh subscription status transitions (never upgrades incomplete/unpaid/paused)', () => {
    const products = { proProductId: 'prod_pro_29', scaleProductId: 'prod_scale_59' };
    const meta = { workspace_id: 'ws_1' };

    // Incomplete / unknown statuses MUST return null (never upgrade Free workspace)
    expect(
      resolvePolarSubscriptionUpdate(
        { type: 'subscription.created', data: { id: 's1', status: 'incomplete', product_id: 'prod_scale_59', metadata: meta } },
        products,
      ),
    ).toBeNull();
    expect(
      resolvePolarSubscriptionUpdate(
        { type: 'subscription.active', data: { id: 's1', status: 'incomplete', product_id: 'prod_scale_59', metadata: meta } },
        products,
      ),
    ).toBeNull();
    expect(
      resolvePolarSubscriptionUpdate(
        { type: 'subscription.updated', data: { id: 's1', status: 'paused', product_id: 'prod_scale_59', metadata: meta } },
        products,
      ),
    ).toBeNull();

    // Unpaid / past_due / incomplete_expired / canceled / revoked MUST downgrade to free
    expect(
      resolvePolarSubscriptionUpdate(
        { type: 'subscription.updated', data: { id: 's1', status: 'unpaid', product_id: 'prod_scale_59', metadata: meta } },
        products,
      ),
    ).toMatchObject({ plan: 'free', billingStatus: 'past_due' });
    expect(
      resolvePolarSubscriptionUpdate(
        { type: 'subscription.updated', data: { id: 's1', status: 'past_due', product_id: 'prod_scale_59', metadata: meta } },
        products,
      ),
    ).toMatchObject({ plan: 'free', billingStatus: 'past_due' });
    expect(
      resolvePolarSubscriptionUpdate(
        { type: 'subscription.updated', data: { id: 's1', status: 'incomplete_expired', product_id: 'prod_scale_59', metadata: meta } },
        products,
      ),
    ).toMatchObject({ plan: 'free', billingStatus: 'canceled' });
    expect(
      resolvePolarSubscriptionUpdate(
        { type: 'subscription.revoked', data: { id: 's1', status: 'revoked', product_id: 'prod_scale_59', metadata: meta } },
        products,
      ),
    ).toMatchObject({ plan: 'free', billingStatus: 'canceled' });

    // Valid active & trialing unlock paid tiers strictly via verified product_id
    expect(
      resolvePolarSubscriptionUpdate(
        { type: 'subscription.created', data: { id: 's1', status: 'trialing', product_id: 'prod_pro_29', metadata: meta } },
        products,
      ),
    ).toMatchObject({ plan: 'pro', billingStatus: 'trialing' });
    expect(
      resolvePolarSubscriptionUpdate(
        { type: 'subscription.active', data: { id: 's1', status: 'active', product_id: 'prod_scale_59', metadata: meta } },
        products,
      ),
    ).toMatchObject({ plan: 'scale', billingStatus: 'active' });
  });

  it('enforces HTTP 401 on Slack, Linear, and Polar webhook endpoints for invalid/replayed requests', async () => {
    const fixedNow = new Date('2026-12-26T05:00:00.000Z');
    const nowSec = Math.floor(fixedNow.getTime() / 1000);
    const config = {
      ...loadConfig({ DATABASE_PATH: ':memory:', SEED_DEFAULT_WORKSPACE: 'false' }),
      slackSigningSecret: slackSecret,
      linearWebhookSecret: linearSecret,
      polarWebhookSecret: polarSecret,
    };

    const bundle = createServer({ config, nowProvider: () => fixedNow });
    try {
      // Slack Events: bad signature -> 401
      const badSlack = await bundle.app.inject({
        method: 'POST',
        url: '/webhooks/slack/events',
        headers: {
          'content-type': 'application/json',
          'x-slack-request-timestamp': String(nowSec),
          'x-slack-signature': `v0=${'a'.repeat(64)}`,
        },
        payload: JSON.stringify({ type: 'url_verification', challenge: 'xyz' }),
      });
      expect(badSlack.statusCode).toBe(401);

      // Slack Events: expired timestamp (>5m) -> 401
      const expiredBody = JSON.stringify({ type: 'url_verification', challenge: 'xyz' });
      const oldTs = nowSec - 360;
      const expiredSlack = await bundle.app.inject({
        method: 'POST',
        url: '/webhooks/slack/events',
        headers: {
          'content-type': 'application/json',
          'x-slack-request-timestamp': String(oldTs),
          'x-slack-signature': signSlackRequest(slackSecret, oldTs, expiredBody),
        },
        payload: expiredBody,
      });
      expect(expiredSlack.statusCode).toBe(401);

      // Slack Slash Command: bad signature -> 401
      const badCmd = await bundle.app.inject({
        method: 'POST',
        url: '/webhooks/slack/commands',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          'x-slack-request-timestamp': String(nowSec),
          'x-slack-signature': `v0=${'b'.repeat(64)}`,
        },
        payload: 'team_id=T1&channel_id=C1&user_id=U1&user_name=alice&text=help',
      });
      expect(badCmd.statusCode).toBe(401);

      // Linear Webhook: missing signature -> 401
      const noLinearSig = await bundle.app.inject({
        method: 'POST',
        url: '/webhooks/linear',
        headers: { 'content-type': 'application/json' },
        payload: JSON.stringify({ type: 'Comment', action: 'create', webhookTimestamp: fixedNow.getTime(), data: {} }),
      });
      expect(noLinearSig.statusCode).toBe(401);

      // Linear Webhook: valid signature but stale webhookTimestamp -> 401
      const staleLinearPayload = JSON.stringify({
        type: 'Comment',
        action: 'create',
        webhookTimestamp: fixedNow.getTime() - 400_000,
        data: {},
      });
      const staleLinear = await bundle.app.inject({
        method: 'POST',
        url: '/webhooks/linear',
        headers: {
          'content-type': 'application/json',
          'linear-signature': signLinearWebhook(linearSecret, staleLinearPayload),
        },
        payload: staleLinearPayload,
      });
      expect(staleLinear.statusCode).toBe(401);

      // Polar Webhook: bad signature -> 401
      const badPolar = await bundle.app.inject({
        method: 'POST',
        url: '/webhooks/polar',
        headers: {
          'content-type': 'application/json',
          'webhook-id': 'wh_1',
          'webhook-timestamp': String(nowSec),
          'webhook-signature': 'v1,fake==',
        },
        payload: JSON.stringify({ type: 'subscription.active', data: {} }),
      });
      expect(badPolar.statusCode).toBe(401);
    } finally {
      await bundle.app.close();
      bundle.db.close();
    }
  });
});

describe('SSRF Protection (IPv4, IPv6, IPv4-Mapped, Host Lock & Redirect Blocking)', () => {
  let redirectServer: Server;
  let redirectPort: number;

  beforeAll(async () => {
    redirectServer = createHttpServer((_req, res) => {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
    });
    await new Promise<void>((resolve) => {
      redirectServer.listen(0, '127.0.0.1', () => {
        const addr = redirectServer.address();
        redirectPort = typeof addr === 'object' && addr ? addr.port : 0;
        resolve();
      });
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => redirectServer.close(() => resolve()));
  });

  it('blocks private/reserved IPv4, IPv6, IPv4-mapped IPv6, NAT64, 6to4, and encoded IPs', () => {
    const blockedIps = [
      '127.0.0.1',
      '10.0.0.1',
      '172.16.0.1',
      '192.168.1.50',
      '169.254.169.254',
      '100.64.0.1',
      '0.0.0.0',
      '224.0.0.1',
      '2130706433', // 127.0.0.1 decimal
      '0x7f000001', // 127.0.0.1 hex
      '0177.0.0.1', // 127.0.0.1 octal
      '::1',
      '::',
      'fc00::1',
      'fd12:3456:789a::1',
      'fe80::1',
      'fe80::1%eth0',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '::ffff:a9fe:a9fe', // 169.254.169.254 mapped
      '64:ff9b::169.254.169.254',
      '2002:7f00:0001::1',
      'ff02::1',
    ];

    for (const ip of blockedIps) {
      expect(isPrivateOrReservedIp(ip), `Expected ${ip} to be blocked`).toBe(true);
    }

    // Legitimate public IPs allowed
    expect(isPrivateOrReservedIp('8.8.8.8')).toBe(false);
    expect(isPrivateOrReservedIp('1.1.1.1')).toBe(false);
    expect(isPrivateOrReservedIp('2606:4700:4700::1111')).toBe(false);
  });

  it('hard-locks Slack and Linear clients to official hosts and rejects SSRF URLs', () => {
    expect(() => new HttpSlackClient({ apiBaseUrl: 'http://127.0.0.1:8080/api' })).toThrow(
      SsrfViolationError,
    );
    expect(() => new HttpSlackClient({ apiBaseUrl: 'https://169.254.169.254/latest' })).toThrow(
      SsrfViolationError,
    );
    expect(() => new HttpSlackClient({ apiBaseUrl: 'https://[::ffff:127.0.0.1]/api' })).toThrow(
      SsrfViolationError,
    );
    expect(() => new HttpSlackClient({ apiBaseUrl: 'https://slack.com@evil.example/api' })).toThrow(
      SsrfViolationError,
    );
    expect(() => new HttpLinearClient({ endpoint: 'https://evil.linear.app/graphql' })).toThrow(
      SsrfViolationError,
    );
    expect(() =>
      assertSafeOutboundUrlSync('https://api.linear.app:8443/graphql', {
        allowedHosts: ['api.linear.app'],
      }),
    ).toThrow(SsrfViolationError);

    // Valid official URLs succeed
    expect(() => new HttpSlackClient()).not.toThrow();
    expect(() => new HttpLinearClient()).not.toThrow();
  });

  it('blocks HTTP 302 redirect SSRF bypasses on live local mock server', async () => {
    const redirectUrl = `http://127.0.0.1:${redirectPort}/graphql`;
    await expect(
      safeFetch(redirectUrl, { method: 'POST', body: '{}' }, { allowInsecureLocalTest: true }),
    ).rejects.toMatchObject({ name: 'SsrfViolationError', code: 'REDIRECT_BLOCKED' });

    const linearClient = new HttpLinearClient({
      endpoint: redirectUrl,
      allowInsecureLocalTest: true,
    });
    await expect(
      linearClient.createIssue({
        apiKey: 'lin_test',
        teamId: 'team_1',
        title: 'Test',
        description: 'Redirect probe',
      }),
    ).rejects.toMatchObject({ name: 'SsrfViolationError', code: 'REDIRECT_BLOCKED' });
  });
});
