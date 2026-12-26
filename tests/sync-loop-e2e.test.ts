import { createServer as createHttpServer, type Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';
import { signLinearWebhook } from '../src/linear/linear-hmac.js';
import { createServer, type ServerBundle } from '../src/server/app.js';
import { signSlackRequest } from '../src/slack/slack-hmac.js';

interface RecordedSlackPost {
  channel: string;
  thread_ts?: string;
  text: string;
  returnedTs: string;
}

interface RecordedLinearIssue {
  id: string;
  identifier: string;
  teamId: string;
  title: string;
  description: string;
  priority: number;
  labelNames?: string[];
}

interface RecordedLinearComment {
  id: string;
  issueId: string;
  body: string;
}

function readBody(req: import('node:http').IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

describe('End-to-End Bidirectional Slack <-> Linear Sync & Anti-Echo Loop Guarantee', () => {
  let slackMockServer: Server;
  let linearMockServer: Server;
  let slackBaseUrl: string;
  let linearEndpoint: string;

  const slackPosts: RecordedSlackPost[] = [];
  const linearIssues: RecordedLinearIssue[] = [];
  const linearComments: RecordedLinearComment[] = [];

  const slackSeedMessages = new Map<
    string,
    { ts: string; thread_ts: string; text: string; user: string; team?: string }
  >();

  let issueSeq = 100;
  let commentSeq = 500;
  let slackTsSeq = 1000;

  let bundle: ServerBundle;
  const fixedNow = new Date('2026-12-26T06:00:00.000Z');
  const nowSec = Math.floor(fixedNow.getTime() / 1000);
  const slackSecret = 'e2e_slack_signing_secret';
  const linearSecret = 'e2e_linear_webhook_secret';
  const wsApiKey = 'askb_e2e_workspace_key';

  beforeAll(async () => {
    slackSeedMessages.set('C01PUBLIC:1766700001.000100', {
      ts: '1766700001.000100',
      thread_ts: '1766700001.000100',
      text: 'Production checkout API returns 502 intermittently for EU users',
      user: 'U_ALICE',
      team: 'T_MAIN',
    });
    slackSeedMessages.set('G01PRIVATE:1766700002.000100', {
      ts: '1766700002.000100',
      thread_ts: '1766700002.000100',
      text: 'Internal security audit: rotate webhook signing key on staging',
      user: 'U_BOB',
      team: 'T_MAIN',
    });
    slackSeedMessages.set('C01CONNECT:1766700003.000100', {
      ts: '1766700003.000100',
      thread_ts: '1766700003.000100',
      text: 'Enterprise customer Acme Corp SSO login loop on Okta',
      user: 'U_CUST_1',
      team: 'T_PARTNER_CUST',
    });

    slackMockServer = createHttpServer(async (req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (url.pathname === '/api/chat.postMessage' && req.method === 'POST') {
        const body = JSON.parse(await readBody(req)) as {
          channel: string;
          thread_ts?: string;
          text: string;
        };
        slackTsSeq += 1;
        const returnedTs = `1766709999.${String(slackTsSeq).padStart(6, '0')}`;
        slackPosts.push({
          channel: body.channel,
          thread_ts: body.thread_ts,
          text: body.text,
          returnedTs,
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, channel: body.channel, ts: returnedTs }));
        return;
      }

      if (url.pathname === '/api/conversations.replies' && req.method === 'GET') {
        const channel = url.searchParams.get('channel') ?? '';
        const ts = url.searchParams.get('ts') ?? '';
        const found = slackSeedMessages.get(`${channel}:${ts}`);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(found ? { ok: true, messages: [found] } : { ok: false, error: 'message_not_found' }));
        return;
      }

      if (url.pathname === '/api/users.info' && req.method === 'GET') {
        const userId = url.searchParams.get('user') ?? 'unknown';
        const names: Record<string, string> = {
          U_ALICE: 'Alice Nguyen',
          U_BOB: 'Bob Tran',
          U_CUST_1: 'Claire Customer',
        };
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            user: { id: userId, real_name: names[userId] ?? userId },
          }),
        );
        return;
      }

      res.writeHead(404).end();
    });

    linearMockServer = createHttpServer(async (req, res) => {
      const body = JSON.parse(await readBody(req)) as {
        query: string;
        variables: { input: Record<string, unknown> };
      };

      if (body.query.includes('issueCreate')) {
        issueSeq += 1;
        const inp = body.variables.input;
        const issue: RecordedLinearIssue = {
          id: `lin_issue_${issueSeq}`,
          identifier: `ENG-${issueSeq}`,
          teamId: String(inp['teamId']),
          title: String(inp['title']),
          description: String(inp['description']),
          priority: Number(inp['priority'] ?? 0),
          labelNames: Array.isArray(inp['labelNames']) ? (inp['labelNames'] as string[]) : undefined,
        };
        linearIssues.push(issue);

        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            data: {
              issueCreate: {
                success: true,
                issue: {
                  id: issue.id,
                  identifier: issue.identifier,
                  url: `https://linear.app/acme/issue/${issue.identifier}`,
                  title: issue.title,
                  state: { name: 'Triage', type: 'triage' },
                },
              },
            },
          }),
        );
        return;
      }

      if (body.query.includes('commentCreate')) {
        commentSeq += 1;
        const inp = body.variables.input;
        const comment: RecordedLinearComment = {
          id: `lin_comment_${commentSeq}`,
          issueId: String(inp['issueId']),
          body: String(inp['body']),
        };
        linearComments.push(comment);

        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            data: {
              commentCreate: {
                success: true,
                comment: { id: comment.id, body: comment.body },
              },
            },
          }),
        );
        return;
      }

      res.writeHead(400).end();
    });

    await new Promise<void>((resolve) => {
      slackMockServer.listen(0, '127.0.0.1', () => {
        const addr = slackMockServer.address();
        const port = typeof addr === 'object' && addr ? addr.port : 0;
        slackBaseUrl = `http://127.0.0.1:${port}/api`;
        resolve();
      });
    });

    await new Promise<void>((resolve) => {
      linearMockServer.listen(0, '127.0.0.1', () => {
        const addr = linearMockServer.address();
        const port = typeof addr === 'object' && addr ? addr.port : 0;
        linearEndpoint = `http://127.0.0.1:${port}/graphql`;
        resolve();
      });
    });

    const config = {
      ...loadConfig({ DATABASE_PATH: ':memory:', SEED_DEFAULT_WORKSPACE: 'false' }),
      slackApiBaseUrl: slackBaseUrl,
      linearGraphqlEndpoint: linearEndpoint,
      allowInsecureTestEndpoints: true,
      slackSigningSecret: slackSecret,
      linearWebhookSecret: linearSecret,
    };

    bundle = createServer({ config, nowProvider: () => fixedNow });
    bundle.db.createWorkspace({
      slug: 'acme-sync',
      name: 'Acme Sync Org',
      apiKey: wsApiKey,
      plan: 'scale',
      slackTeamId: 'T_MAIN',
      allowedSlackTeamIds: ['T_PARTNER_CUST'],
      slackBotToken: 'xoxb-mock-token',
      slackSigningSecret: slackSecret,
      slackBotUserId: 'U_ASKBRIDGE_BOT',
      triageChannelId: 'C01TRIAGE',
      linearApiKey: 'lin_api_mock',
      linearWebhookSecret: linearSecret,
      linearDefaultTeamId: 'team_eng',
      triggerEmojis: ['ticket', 'sos'],
      channelRoutes: [
        {
          channelId: 'C01CONNECT',
          channelType: 'slack_connect',
          linearTeamId: 'team_enterprise',
          defaultLabels: ['vip-customer'],
          defaultPriority: 2,
        },
      ],
    });
  });

  afterAll(async () => {
    await bundle.app.close();
    bundle.db.close();
    await new Promise<void>((resolve) => slackMockServer.close(() => resolve()));
    await new Promise<void>((resolve) => linearMockServer.close(() => resolve()));
  });

  async function postSlackEvent(payloadObj: Record<string, unknown>) {
    const raw = JSON.stringify(payloadObj);
    return bundle.app.inject({
      method: 'POST',
      url: '/webhooks/slack/events',
      headers: {
        'content-type': 'application/json',
        'x-slack-request-timestamp': String(nowSec),
        'x-slack-signature': signSlackRequest(slackSecret, nowSec, raw),
      },
      payload: raw,
    });
  }

  async function postLinearWebhook(payloadObj: Record<string, unknown>, deliveryId?: string) {
    const raw = JSON.stringify({ ...payloadObj, webhookTimestamp: fixedNow.getTime() });
    return bundle.app.inject({
      method: 'POST',
      url: '/webhooks/linear',
      headers: {
        'content-type': 'application/json',
        'linear-signature': signLinearWebhook(linearSecret, raw),
        ...(deliveryId ? { 'linear-delivery': deliveryId } : {}),
      },
      payload: raw,
    });
  }

  it('handles Slack url_verification challenge with valid HMAC signature', async () => {
    const res = await postSlackEvent({ type: 'url_verification', challenge: 'verify_me_123' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ challenge: 'verify_me_123' });
  });

  it('creates Linear issues from :ticket: & :sos: across Public, Private & Slack Connect threads without duplicates', async () => {
    // 1. Public channel :ticket:
    const pubRes = await postSlackEvent({
      type: 'event_callback',
      event_id: 'Ev_pub_1',
      team_id: 'T_MAIN',
      event: {
        type: 'reaction_added',
        reaction: 'ticket',
        user: 'U_ALICE',
        item: { type: 'message', channel: 'C01PUBLIC', ts: '1766700001.000100' },
      },
    });
    expect(pubRes.statusCode).toBe(200);
    const pubJson = pubRes.json() as { created: boolean; ticket: { linearIdentifier: string; channelType: string; linearIssueId: string } };
    expect(pubJson.created).toBe(true);
    expect(pubJson.ticket.linearIdentifier).toBe('ENG-101');
    expect(pubJson.ticket.channelType).toBe('public');

    // Duplicate :ticket: reaction on the same thread MUST NOT create a second Linear issue!
    const dupRes = await postSlackEvent({
      type: 'event_callback',
      event_id: 'Ev_pub_dup',
      team_id: 'T_MAIN',
      event: {
        type: 'reaction_added',
        reaction: 'ticket',
        user: 'U_BOB',
        item: { type: 'message', channel: 'C01PUBLIC', ts: '1766700001.000100' },
      },
    });
    expect(dupRes.statusCode).toBe(200);
    expect(dupRes.json()).toMatchObject({ created: false, reason: 'already_mapped' });
    expect(linearIssues).toHaveLength(1);

    // 2. Private channel (G...) :sos: -> Urgent priority 1
    const privRes = await postSlackEvent({
      type: 'event_callback',
      event_id: 'Ev_priv_1',
      team_id: 'T_MAIN',
      event: {
        type: 'reaction_added',
        reaction: 'sos',
        user: 'U_BOB',
        item: { type: 'message', channel: 'G01PRIVATE', ts: '1766700002.000100' },
      },
    });
    expect(privRes.statusCode).toBe(200);
    expect(privRes.json()).toMatchObject({
      created: true,
      ticket: { channelType: 'private', priority: 1, linearIdentifier: 'ENG-102' },
    });

    // 3. Slack Connect channel routed to team_enterprise with vip-customer label
    const connRes = await postSlackEvent({
      type: 'event_callback',
      event_id: 'Ev_conn_1',
      team_id: 'T_MAIN',
      event: {
        type: 'reaction_added',
        reaction: 'ticket',
        user: 'U_CUST_1',
        user_team: 'T_PARTNER_CUST',
        item: { type: 'message', channel: 'C01CONNECT', ts: '1766700003.000100' },
      },
    });
    expect(connRes.statusCode).toBe(200);
    expect(connRes.json()).toMatchObject({
      created: true,
      ticket: {
        channelType: 'slack_connect',
        linearTeamId: 'team_enterprise',
        linearIdentifier: 'ENG-103',
      },
    });
    expect(linearIssues[2]?.labelNames).toContain('vip-customer');
    expect(linearIssues[2]?.labelNames).toContain('slack-connect');
  });

  it('creates Linear issue via /ask Slack Slash Command (form-urlencoded)', async () => {
    const formRaw = new URLSearchParams({
      team_id: 'T_MAIN',
      channel_id: 'C01PUBLIC',
      channel_name: 'support',
      user_id: 'U_ALICE',
      user_name: 'alice',
      command: '/ask',
      text: '[urgent] [billing] Stripe webhook retry failed for invoice #88',
    }).toString();

    const res = await bundle.app.inject({
      method: 'POST',
      url: '/webhooks/slack/commands',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'x-slack-request-timestamp': String(nowSec),
        'x-slack-signature': signSlackRequest(slackSecret, nowSec, formRaw),
      },
      payload: formRaw,
    });

    expect(res.statusCode).toBe(200);
    const body = res.json() as { linearIdentifier: string; text: string };
    expect(body.linearIdentifier).toBe('ENG-104');
    const createdIssue = linearIssues.find((i) => i.identifier === 'ENG-104');
    expect(createdIssue?.priority).toBe(1);
    expect(createdIssue?.labelNames).toContain('billing');
  });

  it('performs loop-free 2-way comment + status sync, filters internal notes, and proves ZERO echo loops', async () => {
    // Target ENG-101 mapped to C01PUBLIC / 1766700001.000100
    const issueId = 'lin_issue_101';
    const initialLinearComments = linearComments.length;

    // Step 1: Human replies in Slack thread -> synced to Linear CommentCreate
    const slackReplyRes = await postSlackEvent({
      type: 'event_callback',
      event_id: 'Ev_reply_1',
      team_id: 'T_MAIN',
      event: {
        type: 'message',
        channel: 'C01PUBLIC',
        thread_ts: '1766700001.000100',
        ts: '1766700010.000200',
        user: 'U_ALICE',
        text: 'Customer attached trace ID req_9921 for debugging',
      },
    });
    expect(slackReplyRes.statusCode).toBe(200);
    expect(slackReplyRes.json()).toMatchObject({
      outcome: { action: 'synced_slack_to_linear', linearIdentifier: 'ENG-101' },
    });
    expect(linearComments.length).toBe(initialLinearComments + 1);
    const createdComment = linearComments[linearComments.length - 1]!;
    expect(createdComment.body).toContain('Customer attached trace ID req_9921');

    // Step 2: ECHO PROBE A — Linear fires webhook for the exact comment AskBridge just created!
    const slackPostsBeforeEcho = slackPosts.length;
    const linearEchoExact = await postLinearWebhook(
      {
        type: 'Comment',
        action: 'create',
        data: {
          id: createdComment.id,
          issueId,
          body: createdComment.body,
          user: { name: 'AskBridge Bot' },
        },
      },
      'deliv_echo_exact',
    );
    expect(linearEchoExact.statusCode).toBe(200);
    expect(linearEchoExact.json()).toMatchObject({
      outcome: { action: 'ignored_echo', reason: 'mirrored_linear_comment_id' },
    });
    expect(slackPosts.length).toBe(slackPostsBeforeEcho);

    // Step 3: ECHO PROBE B — Linear fires webhook with a DIFFERENT comment ID (e.g. race condition) but same normalized body!
    const linearEchoRace = await postLinearWebhook(
      {
        type: 'Comment',
        action: 'create',
        data: {
          id: 'lin_comment_different_race_id',
          issueId,
          body: '[Slack · Alice Nguyen] Customer attached trace ID req_9921 for debugging',
          user: { name: 'Integration' },
        },
      },
      'deliv_echo_race',
    );
    expect(linearEchoRace.statusCode).toBe(200);
    expect(linearEchoRace.json()).toMatchObject({
      outcome: { action: 'ignored_echo', reason: 'content_hash_echo_from_slack_or_system' },
    });
    expect(slackPosts.length).toBe(slackPostsBeforeEcho);

    // Step 4: INTERNAL NOTE FILTERING — Private/internal Linear comments MUST NOT post to Slack!
    const internal1 = await postLinearWebhook(
      {
        type: 'Comment',
        action: 'create',
        data: {
          id: 'lin_comment_internal_1',
          issueId,
          body: '[internal] Root cause is bad DB connection pool setting, do not share stacktrace',
          user: { name: 'Dev Lead' },
        },
      },
      'deliv_internal_1',
    );
    expect(internal1.json()).toMatchObject({ outcome: { action: 'ignored_internal_note' } });

    const internal2 = await postLinearWebhook(
      {
        type: 'Comment',
        action: 'create',
        data: {
          id: 'lin_comment_internal_2',
          issueId,
          body: 'Sensitive revenue note',
          isInternal: true,
          user: { name: 'Dev Lead' },
        },
      },
      'deliv_internal_2',
    );
    expect(internal2.json()).toMatchObject({ outcome: { action: 'ignored_internal_note' } });
    expect(slackPosts.length).toBe(slackPostsBeforeEcho);

    // Step 5: PUBLIC Linear Comment -> synced back to exact Slack thread!
    const publicRes = await postLinearWebhook(
      {
        type: 'Comment',
        action: 'create',
        data: {
          id: 'lin_comment_public_1',
          issueId,
          body: 'We deployed the fix to EU edge nodes. Please retry checkout now!',
          user: { name: 'Minh Engineer' },
        },
      },
      'deliv_public_1',
    );
    expect(publicRes.statusCode).toBe(200);
    expect(publicRes.json()).toMatchObject({
      outcome: { action: 'synced_linear_comment_to_slack', linearIdentifier: 'ENG-101' },
    });
    expect(slackPosts.length).toBe(slackPostsBeforeEcho + 1);
    const postedToSlack = slackPosts[slackPosts.length - 1]!;
    expect(postedToSlack.channel).toBe('C01PUBLIC');
    expect(postedToSlack.thread_ts).toBe('1766700001.000100');
    expect(postedToSlack.text).toContain('We deployed the fix to EU edge nodes');

    // Step 6: ECHO PROBE C — Slack echoes back the message AskBridge posted (1: with bot_id, 2: without bot_id same ts, 3: without bot_id different ts same text)
    const linearCommentsBeforeSlackEcho = linearComments.length;

    const slackEchoBot = await postSlackEvent({
      type: 'event_callback',
      event_id: 'Ev_echo_bot',
      team_id: 'T_MAIN',
      event: {
        type: 'message',
        channel: 'C01PUBLIC',
        thread_ts: '1766700001.000100',
        ts: postedToSlack.returnedTs,
        bot_id: 'B_ASKBRIDGE',
        text: postedToSlack.text,
      },
    });
    expect(slackEchoBot.json()).toMatchObject({ outcome: { action: 'ignored_bot' } });

    const slackEchoNoBotSameTs = await postSlackEvent({
      type: 'event_callback',
      event_id: 'Ev_echo_same_ts',
      team_id: 'T_MAIN',
      event: {
        type: 'message',
        channel: 'C01PUBLIC',
        thread_ts: '1766700001.000100',
        ts: postedToSlack.returnedTs,
        user: 'U_SPOOFED_USER',
        text: postedToSlack.text,
      },
    });
    expect(slackEchoNoBotSameTs.json()).toMatchObject({
      outcome: { action: 'ignored_echo', reason: 'external_id_already_recorded' },
    });

    const slackEchoNoBotDiffTs = await postSlackEvent({
      type: 'event_callback',
      event_id: 'Ev_echo_diff_ts',
      team_id: 'T_MAIN',
      event: {
        type: 'message',
        channel: 'C01PUBLIC',
        thread_ts: '1766700001.000100',
        ts: '1766709999.999999',
        user: 'U_SPOOFED_USER',
        text: postedToSlack.text,
      },
    });
    expect(slackEchoNoBotDiffTs.json()).toMatchObject({
      outcome: { action: 'ignored_echo', reason: 'content_hash_echo_from_linear_or_system' },
    });

    expect(linearComments.length).toBe(linearCommentsBeforeSlackEcho);

    // Step 7: Linear Status Transitions: Triage -> In Progress -> Done -> Slack thread notified + ZERO echo back!
    const postsBeforeStatus = slackPosts.length;
    const inProgRes = await postLinearWebhook(
      {
        type: 'Issue',
        action: 'update',
        data: {
          id: issueId,
          state: { name: 'In Progress', type: 'started' },
          assignee: { name: 'Minh Engineer' },
        },
      },
      'deliv_status_1',
    );
    expect(inProgRes.json()).toMatchObject({
      outcome: { action: 'synced_linear_status_to_slack', linearIdentifier: 'ENG-101' },
    });

    const doneRes = await postLinearWebhook(
      {
        type: 'Issue',
        action: 'update',
        data: {
          id: issueId,
          state: { name: 'Done', type: 'completed' },
          assignee: { name: 'Minh Engineer' },
        },
      },
      'deliv_status_2',
    );
    expect(doneRes.json()).toMatchObject({
      outcome: { action: 'synced_linear_status_to_slack', linearIdentifier: 'ENG-101' },
    });
    expect(slackPosts.length).toBe(postsBeforeStatus + 2);
    const doneSlackPost = slackPosts[slackPosts.length - 1]!;
    expect(doneSlackPost.text).toContain('In Progress → Done');

    // Echo of status notice back from Slack -> 0 Linear comments!
    const echoStatus = await postSlackEvent({
      type: 'event_callback',
      event_id: 'Ev_echo_status',
      team_id: 'T_MAIN',
      event: {
        type: 'message',
        channel: 'C01PUBLIC',
        thread_ts: '1766700001.000100',
        ts: doneSlackPost.returnedTs,
        user: 'U_OTHER',
        text: doneSlackPost.text,
      },
    });
    expect(echoStatus.json()).toMatchObject({ outcome: { action: 'ignored_echo' } });
    expect(linearComments.length).toBe(linearCommentsBeforeSlackEcho);

    // Verify DB ticket status & resolvedAt updated cleanly
    const apiRes = await bundle.app.inject({
      method: 'GET',
      url: '/api/tickets',
      headers: { authorization: `Bearer ${wsApiKey}` },
    });
    const tickets = (apiRes.json() as { tickets: Array<{ linearIdentifier: string; status: string; firstResponseAt: string | null; resolvedAt: string | null }> }).tickets;
    const eng101 = tickets.find((t) => t.linearIdentifier === 'ENG-101');
    expect(eng101?.status).toBe('Done');
    expect(eng101?.firstResponseAt).not.toBeNull();
    expect(eng101?.resolvedAt).not.toBeNull();
  });

  it('does NOT swallow legitimate human Slack replies that match earlier Linear text, while still blocking attributed & in-flight echoes', async () => {
    const issueId = 'lin_issue_101';
    const commentsBefore = linearComments.length;

    // 1. Linear engineer writes "Thanks!" -> synced to Slack as "[Linear · Minh Engineer] Thanks!"
    const linThanks = await postLinearWebhook(
      {
        type: 'Comment',
        action: 'create',
        data: {
          id: 'lin_comment_thanks_1',
          issueId,
          body: 'Thanks!',
          user: { name: 'Minh Engineer' },
        },
      },
      'deliv_lin_thanks_1',
    );
    expect(linThanks.statusCode).toBe(200);
    expect(linThanks.json()).toMatchObject({
      outcome: { action: 'synced_linear_comment_to_slack' },
    });

    // 2. Real human U_BOB replies plain "Thanks!" on Slack (different ts, not bot, no [Linear · ...] prefix)
    // MUST sync to Linear instead of being falsely swallowed as an echo!
    const humanThanks = await postSlackEvent({
      type: 'event_callback',
      event_id: 'Ev_human_thanks_1',
      team_id: 'T_MAIN',
      event: {
        type: 'message',
        channel: 'C01PUBLIC',
        thread_ts: '1766700001.000100',
        ts: '1766700050.000500',
        user: 'U_BOB',
        text: 'Thanks!',
      },
    });
    expect(humanThanks.statusCode).toBe(200);
    expect(humanThanks.json()).toMatchObject({
      outcome: { action: 'synced_slack_to_linear', linearIdentifier: 'ENG-101' },
    });
    expect(linearComments.length).toBe(commentsBefore + 1);
    expect(linearComments[linearComments.length - 1]?.body).toBe('[Slack · Bob Tran] Thanks!');

    // 3. Attributed echo "[Linear · Minh Engineer] Thanks!" with a synthetic ts MUST STILL be blocked!
    const attributedEcho = await postSlackEvent({
      type: 'event_callback',
      event_id: 'Ev_attr_echo_thanks',
      team_id: 'T_MAIN',
      event: {
        type: 'message',
        channel: 'C01PUBLIC',
        thread_ts: '1766700001.000100',
        ts: '1766700051.000600',
        user: 'U_SPOOF',
        text: '[Linear · Minh Engineer] Thanks!',
      },
    });
    expect(attributedEcho.statusCode).toBe(200);
    expect(attributedEcho.json()).toMatchObject({
      outcome: { action: 'ignored_echo', reason: 'content_hash_echo_from_linear_or_system' },
    });
    expect(linearComments.length).toBe(commentsBefore + 1);

    // 4. Simulated in-flight race (mirrored_external_id IS NULL within 60s) still blocks even unattributed echo,
    // while stale (>60s) unmirrored row does NOT block a later human message!
    const ws = bundle.db.getWorkspaceBySlug('acme-sync')!;
    const ticket = bundle.db.getTicketByLinearIssueId(ws.id, issueId)!;
    const { computeSyncContentHash } = await import('../src/core/sync-engine.js');

    bundle.db.recordSyncedMessage({
      workspaceId: ws.id,
      ticketId: ticket.id,
      syncOrigin: 'linear',
      direction: 'linear_to_slack',
      externalMessageId: 'lin_inflight_recent',
      mirroredExternalId: null,
      contentHash: computeSyncContentHash(ticket.id, 'In-flight race message'),
      authorName: 'Eng',
      bodyPreview: 'In-flight race message',
      createdAt: new Date(fixedNow.getTime() - 10_000).toISOString(),
    });

    const raceBlocked = await postSlackEvent({
      type: 'event_callback',
      event_id: 'Ev_race_blocked',
      team_id: 'T_MAIN',
      event: {
        type: 'message',
        channel: 'C01PUBLIC',
        thread_ts: '1766700001.000100',
        ts: '1766700060.000100',
        user: 'U_BOB',
        text: 'In-flight race message',
      },
    });
    expect(raceBlocked.json()).toMatchObject({ outcome: { action: 'ignored_echo' } });
    expect(linearComments.length).toBe(commentsBefore + 1);

    bundle.db.recordSyncedMessage({
      workspaceId: ws.id,
      ticketId: ticket.id,
      syncOrigin: 'linear',
      direction: 'linear_to_slack',
      externalMessageId: 'lin_inflight_expired',
      mirroredExternalId: null,
      contentHash: computeSyncContentHash(ticket.id, 'Expired window phrase'),
      authorName: 'Eng',
      bodyPreview: 'Expired window phrase',
      createdAt: new Date(fixedNow.getTime() - 120_000).toISOString(),
    });

    const afterWindowHuman = await postSlackEvent({
      type: 'event_callback',
      event_id: 'Ev_after_window_human',
      team_id: 'T_MAIN',
      event: {
        type: 'message',
        channel: 'C01PUBLIC',
        thread_ts: '1766700001.000100',
        ts: '1766700061.000200',
        user: 'U_BOB',
        text: 'Expired window phrase',
      },
    });
    expect(afterWindowHuman.json()).toMatchObject({ outcome: { action: 'synced_slack_to_linear' } });
    expect(linearComments.length).toBe(commentsBefore + 2);
  });
});
