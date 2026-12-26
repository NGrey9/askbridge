import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import type { AppConfig } from '../config.js';
import {
  getPlanDefinition,
  resolvePolarSubscriptionUpdate,
  verifyPolarWebhookSignature,
  type PolarSubscriptionEvent,
} from '../billing/polar.js';
import {
  AskBridgeDb,
  BidirectionalSyncEngine,
  IntakeRouter,
  IntakeValidationError,
  QuotaExceededError,
  SlaMonitor,
  SlidingWindowRateLimiter,
  computeWorkspaceSlaMetrics,
  generateSlaMetricsCsv,
  sanitizeDownloadFilename,
  type SafeWorkspaceUpdatePatch,
} from '../core/index.js';
import {
  HttpLinearClient,
  verifyLinearWebhookSignature,
  type LinearApiClient,
} from '../linear/index.js';
import {
  HttpSlackClient,
  verifySlackSignature,
  type SlackApiClient,
} from '../slack/index.js';
import type { ChannelRouteRule, TicketSource, WorkspaceRecord } from '../types/domain.js';
import { APP_CSS, DASHBOARD_JS, WEB_FORM_JS } from './ui/assets.js';
import { renderAdminDashboardHtml } from './ui/dashboard.js';
import { sanitizeHexColor } from './ui/html-escape.js';
import { renderWebIntakeFormHtml } from './ui/web-form.js';

declare module 'fastify' {
  interface FastifyRequest {
    rawBody?: Buffer;
    workspace?: WorkspaceRecord;
  }
}

export interface CreateServerOptions {
  config: AppConfig;
  db?: AskBridgeDb;
  slackClient?: SlackApiClient;
  linearClient?: LinearApiClient;
  webFormRateLimiter?: SlidingWindowRateLimiter;
  nowProvider?: () => Date;
}

export interface ServerBundle {
  app: FastifyInstance;
  db: AskBridgeDb;
  router: IntakeRouter;
  syncEngine: BidirectionalSyncEngine;
  slaMonitor: SlaMonitor;
  rateLimiter: SlidingWindowRateLimiter;
}

/**
 * Privileged fields that MUST NEVER be modified through `PUT /api/workspace`.
 * Any attempt to supply one returns HTTP 403 Forbidden (Polar.sh/Paddle billing guard).
 */
const PRIVILEGED_WORKSPACE_FIELDS_LOWER = new Set([
  'plan',
  'billingstatus',
  'billing_status',
  'polarsubscriptionid',
  'polar_subscription_id',
  'polarcustomerid',
  'polar_customer_id',
  'apikey',
  'api_key',
  'apikeyhash',
  'api_key_hash',
  'id',
  'workspaceid',
  'workspace_id',
  'slug',
  'slackteamid',
  'slack_team_id',
  'slackbottoken',
  'slack_bot_token',
  'slacksigningsecret',
  'slack_signing_secret',
  'linearapikey',
  'linear_api_key',
  'linearwebhooksecret',
  'linear_webhook_secret',
  'monthlyticketlimit',
  'monthly_ticket_limit',
  'createdat',
  'created_at',
  'updatedat',
  'updated_at',
  '__proto__',
  'constructor',
  'prototype',
]);

const ALLOWED_WORKSPACE_MUTABLE_FIELDS = new Set([
  'name',
  'triageChannelId',
  'linearDefaultTeamId',
  'linearDefaultPriority',
  'triggerEmojis',
  'channelRoutes',
  'allowedSlackTeamIds',
  'filterInternalNotes',
  'internalNoteMarkers',
  'slaFirstResponseMinutes',
  'slaResolutionMinutes',
  'webFormEnabled',
  'webFormTitle',
  'webFormBrandColor',
  'customDomain',
]);

const VALID_CUSTOM_DOMAIN_RE =
  /^(?=.{4,253}$)(?!-)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

function isValidCustomDomain(raw: string): boolean {
  const lower = raw.trim().toLowerCase();
  if (!VALID_CUSTOM_DOMAIN_RE.test(lower)) return false;
  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.home.arpa')
  ) {
    return false;
  }
  // Reject IPv4 & numeric-TLD forms (e.g. 127.0.0.1, 0177.0.0.1, 127.1)
  if (!/\.[a-z]{2,63}$/.test(lower)) return false;
  return true;
}

function extractApiKey(req: FastifyRequest): string | null {
  const auth = req.headers['authorization'];
  if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer ')) {
    const token = auth.slice(7).trim();
    if (token.length > 0) return token;
  }
  const alt = req.headers['x-askbridge-api-key'];
  if (typeof alt === 'string' && alt.trim().length > 0) {
    return alt.trim();
  }
  return null;
}

function getHeaderSingle(req: FastifyRequest, name: string): string | undefined {
  const val = req.headers[name.toLowerCase()];
  if (Array.isArray(val)) return val[0];
  return typeof val === 'string' ? val : undefined;
}

function sanitizeChannelRoutes(raw: unknown): ChannelRouteRule[] | null {
  if (!Array.isArray(raw)) return null;
  const out: ChannelRouteRule[] = [];
  for (const item of raw.slice(0, 100)) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const channelId = typeof obj['channelId'] === 'string' ? obj['channelId'].trim() : '';
    const linearTeamId = typeof obj['linearTeamId'] === 'string' ? obj['linearTeamId'].trim() : '';
    const channelType = obj['channelType'];
    if (
      !/^[CGD][A-Z0-9]{4,24}$/i.test(channelId) ||
      !linearTeamId ||
      (channelType !== 'public' && channelType !== 'private' && channelType !== 'slack_connect')
    ) {
      continue;
    }
    const defaultLabels = Array.isArray(obj['defaultLabels'])
      ? obj['defaultLabels']
          .map((l) => String(l).trim().slice(0, 32))
          .filter((l) => /^[a-z0-9_-]+$/i.test(l))
          .slice(0, 10)
      : [];
    const defaultPriority =
      typeof obj['defaultPriority'] === 'number' &&
      Number.isInteger(obj['defaultPriority']) &&
      obj['defaultPriority'] >= 0 &&
      obj['defaultPriority'] <= 4
        ? (obj['defaultPriority'] as 0 | 1 | 2 | 3 | 4)
        : undefined;

    out.push({
      channelId,
      channelType,
      linearTeamId: linearTeamId.slice(0, 64),
      defaultLabels,
      ...(defaultPriority !== undefined ? { defaultPriority } : {}),
    });
  }
  return out;
}

function validateAndBuildWorkspacePatch(
  workspace: WorkspaceRecord,
  body: Record<string, unknown>,
): { ok: true; patch: SafeWorkspaceUpdatePatch } | { ok: false; statusCode: number; error: string; fields?: string[] } {
  const keys = Object.keys(body);
  const privilegedAttempted = keys.filter((k) =>
    PRIVILEGED_WORKSPACE_FIELDS_LOWER.has(k.toLowerCase()),
  );
  if (privilegedAttempted.length > 0) {
    return {
      ok: false,
      statusCode: 403,
      error: 'privileged_field_forbidden',
      fields: privilegedAttempted,
    };
  }

  const unknownFields = keys.filter((k) => !ALLOWED_WORKSPACE_MUTABLE_FIELDS.has(k));
  if (unknownFields.length > 0) {
    return {
      ok: false,
      statusCode: 400,
      error: 'unknown_fields_not_allowed',
      fields: unknownFields,
    };
  }

  const planDef = getPlanDefinition(workspace.plan);
  const patch: SafeWorkspaceUpdatePatch = {};

  if ('name' in body) {
    if (typeof body['name'] !== 'string' || body['name'].trim().length < 2 || body['name'].trim().length > 100) {
      return { ok: false, statusCode: 400, error: 'invalid_name' };
    }
    patch.name = body['name'].trim();
  }

  if ('triageChannelId' in body) {
    if (body['triageChannelId'] === null || body['triageChannelId'] === '') {
      patch.triageChannelId = null;
    } else if (
      typeof body['triageChannelId'] === 'string' &&
      /^[CG][A-Z0-9]{4,24}$/i.test(body['triageChannelId'].trim())
    ) {
      patch.triageChannelId = body['triageChannelId'].trim();
    } else {
      return { ok: false, statusCode: 400, error: 'invalid_triage_channel_id' };
    }
  }

  if ('linearDefaultTeamId' in body) {
    if (
      typeof body['linearDefaultTeamId'] !== 'string' ||
      body['linearDefaultTeamId'].trim().length < 2 ||
      body['linearDefaultTeamId'].trim().length > 64
    ) {
      return { ok: false, statusCode: 400, error: 'invalid_linear_default_team_id' };
    }
    patch.linearDefaultTeamId = body['linearDefaultTeamId'].trim();
  }

  if ('linearDefaultPriority' in body) {
    const p = body['linearDefaultPriority'];
    if (typeof p !== 'number' || !Number.isInteger(p) || p < 0 || p > 4) {
      return { ok: false, statusCode: 400, error: 'invalid_linear_default_priority' };
    }
    patch.linearDefaultPriority = p as 0 | 1 | 2 | 3 | 4;
  }

  if ('triggerEmojis' in body) {
    if (!Array.isArray(body['triggerEmojis'])) {
      return { ok: false, statusCode: 400, error: 'invalid_trigger_emojis' };
    }
    const clean = body['triggerEmojis']
      .map((e) => String(e).trim().replace(/^:+|:+$/g, '').toLowerCase())
      .filter((e) => /^[a-z0-9_+-]{1,32}$/.test(e))
      .slice(0, 20);
    if (clean.length === 0) {
      return { ok: false, statusCode: 400, error: 'trigger_emojis_cannot_be_empty' };
    }
    patch.triggerEmojis = Array.from(new Set(clean));
  }

  if ('channelRoutes' in body) {
    const parsedRoutes = sanitizeChannelRoutes(body['channelRoutes']);
    if (!parsedRoutes) {
      return { ok: false, statusCode: 400, error: 'invalid_channel_routes' };
    }
    if (planDef.maxChannels > 0 && parsedRoutes.length > planDef.maxChannels) {
      return { ok: false, statusCode: 403, error: 'plan_channel_limit_exceeded' };
    }
    if (
      !planDef.allowSlackConnect &&
      parsedRoutes.some((r) => r.channelType === 'slack_connect')
    ) {
      return { ok: false, statusCode: 403, error: 'slack_connect_requires_scale_plan' };
    }
    patch.channelRoutes = parsedRoutes;
  }

  if ('allowedSlackTeamIds' in body) {
    if (!Array.isArray(body['allowedSlackTeamIds'])) {
      return { ok: false, statusCode: 400, error: 'invalid_allowed_slack_team_ids' };
    }
    const cleanedTeams = body['allowedSlackTeamIds']
      .map((t) => String(t).trim())
      .filter((t) => /^T[A-Z0-9]{4,24}$/i.test(t))
      .slice(0, 50);
    if (cleanedTeams.length > 0 && !planDef.allowSlackConnect) {
      return { ok: false, statusCode: 403, error: 'slack_connect_requires_scale_plan' };
    }
    patch.allowedSlackTeamIds = Array.from(new Set(cleanedTeams));
  }

  if ('filterInternalNotes' in body) {
    if (typeof body['filterInternalNotes'] !== 'boolean') {
      return { ok: false, statusCode: 400, error: 'invalid_filter_internal_notes' };
    }
    patch.filterInternalNotes = body['filterInternalNotes'];
  }

  if ('internalNoteMarkers' in body) {
    if (!Array.isArray(body['internalNoteMarkers'])) {
      return { ok: false, statusCode: 400, error: 'invalid_internal_note_markers' };
    }
    patch.internalNoteMarkers = body['internalNoteMarkers']
      .map((m) => String(m).trim().slice(0, 32))
      .filter(Boolean)
      .slice(0, 20);
  }

  if ('slaFirstResponseMinutes' in body) {
    const v = body['slaFirstResponseMinutes'];
    if (typeof v !== 'number' || !Number.isInteger(v) || v < 1 || v > 43_200) {
      return { ok: false, statusCode: 400, error: 'invalid_sla_first_response_minutes' };
    }
    patch.slaFirstResponseMinutes = v;
  }

  if ('slaResolutionMinutes' in body) {
    const v = body['slaResolutionMinutes'];
    if (typeof v !== 'number' || !Number.isInteger(v) || v < 5 || v > 129_600) {
      return { ok: false, statusCode: 400, error: 'invalid_sla_resolution_minutes' };
    }
    patch.slaResolutionMinutes = v;
  }

  if ('webFormEnabled' in body) {
    if (typeof body['webFormEnabled'] !== 'boolean') {
      return { ok: false, statusCode: 400, error: 'invalid_web_form_enabled' };
    }
    patch.webFormEnabled = body['webFormEnabled'];
  }

  if ('webFormTitle' in body) {
    if (
      typeof body['webFormTitle'] !== 'string' ||
      body['webFormTitle'].trim().length < 2 ||
      body['webFormTitle'].trim().length > 120
    ) {
      return { ok: false, statusCode: 400, error: 'invalid_web_form_title' };
    }
    patch.webFormTitle = body['webFormTitle'].trim();
  }

  if ('webFormBrandColor' in body) {
    patch.webFormBrandColor = sanitizeHexColor(body['webFormBrandColor'], workspace.webFormBrandColor);
  }

  if ('customDomain' in body) {
    if (body['customDomain'] === null || body['customDomain'] === '') {
      patch.customDomain = null;
    } else if (typeof body['customDomain'] === 'string') {
      if (!planDef.allowCustomDomain) {
        return { ok: false, statusCode: 403, error: 'custom_domain_requires_scale_plan' };
      }
      if (!isValidCustomDomain(body['customDomain'])) {
        return { ok: false, statusCode: 400, error: 'invalid_custom_domain' };
      }
      patch.customDomain = body['customDomain'].trim().toLowerCase();
    } else {
      return { ok: false, statusCode: 400, error: 'invalid_custom_domain' };
    }
  }

  return { ok: true, patch };
}

export function createServer(options: CreateServerOptions): ServerBundle {
  const { config } = options;
  const nowProvider = options.nowProvider ?? (() => new Date());
  const db = options.db ?? new AskBridgeDb(config.databasePath);

  const slackClient: SlackApiClient =
    options.slackClient ??
    new HttpSlackClient({
      apiBaseUrl: config.slackApiBaseUrl,
      allowInsecureLocalTest: config.allowInsecureTestEndpoints,
    });

  const linearClient: LinearApiClient =
    options.linearClient ??
    new HttpLinearClient({
      endpoint: config.linearGraphqlEndpoint,
      allowInsecureLocalTest: config.allowInsecureTestEndpoints,
    });

  const router = new IntakeRouter(db, slackClient, linearClient);
  const syncEngine = new BidirectionalSyncEngine(db, slackClient, linearClient, nowProvider);
  const slaMonitor = new SlaMonitor(db, slackClient);
  const rateLimiter =
    options.webFormRateLimiter ??
    new SlidingWindowRateLimiter({
      maxRequests: config.webFormRateLimitMax,
      windowMs: config.webFormRateLimitWindowMs,
    });

  const app = Fastify({
    logger: false,
    bodyLimit: 256 * 1024, // 256 KB global cap
    trustProxy: false,
  });

  // Preserve exact raw body Buffer for Slack, Linear & Polar HMAC verification
  app.removeContentTypeParser('application/json');
  app.addContentTypeParser(
    'application/json',
    { parseAs: 'buffer' },
    (req, body, done) => {
      const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
      req.rawBody = buf;
      if (buf.length === 0) {
        done(null, {});
        return;
      }
      try {
        done(null, JSON.parse(buf.toString('utf8')));
      } catch (err) {
        const parseError = new Error('Invalid JSON payload') as Error & { statusCode?: number };
        parseError.statusCode = 400;
        done(parseError, undefined);
      }
    },
  );

  // Preserve exact raw body Buffer for Slack Slash Commands & HTML Form fallback
  app.addContentTypeParser(
    'application/x-www-form-urlencoded',
    { parseAs: 'buffer' },
    (req, body, done) => {
      const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
      req.rawBody = buf;
      const params = new URLSearchParams(buf.toString('utf8'));
      const out: Record<string, string> = {};
      for (const [k, v] of params.entries()) {
        out[k] = v;
      }
      done(null, out);
    },
  );

  // Strict security headers on every response
  app.addHook('onSend', async (req, reply, payload) => {
    const isEmbedForm =
      req.url.startsWith('/form/') &&
      req.method === 'GET' &&
      (req.query as Record<string, unknown> | undefined)?.['embed'] === '1';

    const frameAncestors = isEmbedForm ? 'frame-ancestors *' : "frame-ancestors 'none'";
    reply.header(
      'Content-Security-Policy',
      `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; ${frameAncestors}`,
    );
    reply.header('X-Content-Type-Options', 'nosniff');
    if (!isEmbedForm) {
      reply.header('X-Frame-Options', 'DENY');
    }
    reply.header('Referrer-Policy', 'no-referrer');
    reply.header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');

    if (req.url.startsWith('/api/') || req.url === '/') {
      reply.header('Cache-Control', 'no-store');
    }
    return payload;
  });

  // ==================== HEALTH & STATIC ASSETS ====================

  app.get('/health', async () => {
    return {
      ok: true,
      service: 'askbridge-app',
      version: '1.0.0',
      sqliteJournalMode: db.journalMode,
      timestamp: nowProvider().toISOString(),
    };
  });

  app.get('/assets/app.css', async (_req, reply) => {
    reply.header('Content-Type', 'text/css; charset=utf-8');
    return reply.send(APP_CSS);
  });

  app.get('/assets/dashboard.js', async (_req, reply) => {
    reply.header('Content-Type', 'application/javascript; charset=utf-8');
    return reply.send(DASHBOARD_JS);
  });

  app.get('/assets/form.js', async (_req, reply) => {
    reply.header('Content-Type', 'application/javascript; charset=utf-8');
    return reply.send(WEB_FORM_JS);
  });

  // ==================== ADMIN DASHBOARD & WEB INTAKE FORM ====================

  app.get('/', async (_req, reply) => {
    const html = renderAdminDashboardHtml({
      appVersion: '1.0.0',
      defaultWorkspaceSlug: config.defaultWorkspaceSlug,
    });
    reply.header('Content-Type', 'text/html; charset=utf-8');
    return reply.send(html);
  });

  app.get<{ Params: { workspaceSlug: string } }>('/form/:workspaceSlug', async (req, reply) => {
    const slug = req.params.workspaceSlug.trim().toLowerCase();
    const workspace = db.getWorkspaceBySlug(slug);
    if (!workspace || !workspace.webFormEnabled) {
      return reply.code(404).send({ error: 'form_not_found' });
    }
    const html = renderWebIntakeFormHtml(workspace);
    reply.header('Content-Type', 'text/html; charset=utf-8');
    return reply.send(html);
  });

  app.post<{ Params: { workspaceSlug: string } }>(
    '/form/:workspaceSlug/submit',
    { bodyLimit: 32 * 1024 }, // Strict 32 KB cap for public zero-auth form
    async (req, reply) => {
      const slug = req.params.workspaceSlug.trim().toLowerCase();
      const workspace = db.getWorkspaceBySlug(slug);
      if (!workspace || !workspace.webFormEnabled) {
        return reply.code(404).send({ error: 'form_not_found' });
      }

      const clientIp = req.ip || 'unknown';
      const rl = rateLimiter.check(`${workspace.id}:${clientIp}`, nowProvider().getTime());
      reply.header('X-RateLimit-Limit', String(rl.limit));
      reply.header('X-RateLimit-Remaining', String(rl.remaining));
      if (!rl.allowed) {
        reply.header('Retry-After', String(rl.retryAfterSeconds));
        return reply.code(429).send({
          error: 'rate_limit_exceeded',
          message: 'Too many requests. Please wait before submitting another ticket.',
          retryAfterSeconds: rl.retryAfterSeconds,
        });
      }

      const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<
        string,
        unknown
      >;

      const rawPriority = body['priority'];
      const priority =
        typeof rawPriority === 'number'
          ? rawPriority
          : typeof rawPriority === 'string' && /^\d+$/.test(rawPriority)
            ? Number.parseInt(rawPriority, 10)
            : undefined;

      try {
        const ticket = await router.handleWebFormSubmission(workspace, {
          title: typeof body['title'] === 'string' ? body['title'] : '',
          description: typeof body['description'] === 'string' ? body['description'] : '',
          requesterName: typeof body['requesterName'] === 'string' ? body['requesterName'] : '',
          requesterEmail: typeof body['requesterEmail'] === 'string' ? body['requesterEmail'] : '',
          priority,
          category: typeof body['category'] === 'string' ? body['category'] : undefined,
          honeypot:
            typeof body['honeypot'] === 'string'
              ? body['honeypot']
              : typeof body['website'] === 'string'
                ? body['website']
                : '',
        });

        return reply.code(201).send({
          ok: true,
          ticketId: ticket.id,
          linearIdentifier: ticket.linearIdentifier,
          linearUrl: ticket.linearUrl,
          status: ticket.status,
        });
      } catch (err) {
        if (err instanceof IntakeValidationError) {
          return reply.code(err.statusCode).send({ error: err.code, message: err.message });
        }
        if (err instanceof QuotaExceededError) {
          return reply.code(402).send({ error: err.code, message: err.message });
        }
        throw err;
      }
    },
  );

  // ==================== SLACK WEBHOOKS (EVENTS & SLASH COMMANDS) ====================

  app.post('/webhooks/slack/events', async (req, reply) => {
    const rawBody = req.rawBody ?? Buffer.from(JSON.stringify(req.body ?? {}), 'utf8');
    const payload = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<
      string,
      unknown
    >;

    const teamId = typeof payload['team_id'] === 'string' ? payload['team_id'] : undefined;
    const workspace = teamId ? db.findWorkspaceBySlackTeamId(teamId) : null;
    const signingSecret = workspace?.slackSigningSecret || config.slackSigningSecret;

    const sigCheck = verifySlackSignature({
      signingSecret,
      timestampHeader: getHeaderSingle(req, 'x-slack-request-timestamp'),
      signatureHeader: getHeaderSingle(req, 'x-slack-signature'),
      rawBody,
      nowEpochSeconds: Math.floor(nowProvider().getTime() / 1000),
    });

    if (!sigCheck.valid) {
      return reply.code(401).send({ error: 'invalid_slack_signature', reason: sigCheck.reason });
    }

    if (payload['type'] === 'url_verification') {
      const challenge = typeof payload['challenge'] === 'string' ? payload['challenge'] : '';
      return reply.code(200).send({ challenge });
    }

    if (payload['type'] !== 'event_callback') {
      return reply.code(200).send({ ok: true, ignored: true });
    }

    if (!workspace) {
      return reply.code(404).send({ error: 'workspace_not_found_for_slack_team' });
    }

    const event = (payload['event'] && typeof payload['event'] === 'object'
      ? payload['event']
      : {}) as Record<string, unknown>;
    const eventId = typeof payload['event_id'] === 'string' ? payload['event_id'] : undefined;

    if (event['type'] === 'reaction_added') {
      const item = (event['item'] && typeof event['item'] === 'object'
        ? event['item']
        : {}) as Record<string, unknown>;
      if (item['type'] !== 'message') {
        return reply.code(200).send({ ok: true, ignored: true });
      }
      const channelId = typeof item['channel'] === 'string' ? item['channel'] : '';
      const messageTs = typeof item['ts'] === 'string' ? item['ts'] : '';
      const reaction = typeof event['reaction'] === 'string' ? event['reaction'] : '';
      const reactorUserId = typeof event['user'] === 'string' ? event['user'] : 'unknown';
      const eventSourceTeam =
        typeof event['user_team'] === 'string'
          ? event['user_team']
          : typeof event['team'] === 'string'
            ? event['team']
            : teamId ?? workspace.slackTeamId;

      try {
        const result = await router.handleSlackReactionAdded(workspace, {
          eventId,
          teamId: eventSourceTeam,
          channelId,
          messageTs,
          reaction,
          reactorUserId,
        });
        return reply.code(200).send({ ok: true, ...result });
      } catch (err) {
        if (err instanceof QuotaExceededError) {
          return reply.code(402).send({ error: err.code, message: err.message });
        }
        throw err;
      }
    }

    if (event['type'] === 'message') {
      const channel = typeof event['channel'] === 'string' ? event['channel'] : '';
      const threadTs = typeof event['thread_ts'] === 'string' ? event['thread_ts'] : '';
      const messageTs = typeof event['ts'] === 'string' ? event['ts'] : '';
      const text = typeof event['text'] === 'string' ? event['text'] : '';
      if (!channel || !threadTs || !messageTs) {
        return reply.code(200).send({ ok: true, action: 'ignored_non_thread_message' });
      }

      const outcome = await syncEngine.handleSlackThreadReply(workspace, {
        eventId,
        channel,
        threadTs,
        messageTs,
        text,
        userId: typeof event['user'] === 'string' ? event['user'] : undefined,
        botId: typeof event['bot_id'] === 'string' ? event['bot_id'] : undefined,
        subtype: typeof event['subtype'] === 'string' ? event['subtype'] : undefined,
      });

      return reply.code(200).send({ ok: true, outcome });
    }

    return reply.code(200).send({ ok: true, ignored: true });
  });

  app.post('/webhooks/slack/commands', async (req, reply) => {
    const rawBody = req.rawBody ?? Buffer.from('', 'utf8');
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<
      string,
      unknown
    >;

    const teamId = typeof body['team_id'] === 'string' ? body['team_id'] : '';
    const workspace = teamId ? db.findWorkspaceBySlackTeamId(teamId) : null;
    const signingSecret = workspace?.slackSigningSecret || config.slackSigningSecret;

    const sigCheck = verifySlackSignature({
      signingSecret,
      timestampHeader: getHeaderSingle(req, 'x-slack-request-timestamp'),
      signatureHeader: getHeaderSingle(req, 'x-slack-signature'),
      rawBody,
      nowEpochSeconds: Math.floor(nowProvider().getTime() / 1000),
    });

    if (!sigCheck.valid) {
      return reply.code(401).send({ error: 'invalid_slack_signature', reason: sigCheck.reason });
    }

    if (!workspace) {
      return reply.code(404).send({ error: 'workspace_not_found_for_slack_team' });
    }

    try {
      const result = await router.handleSlackSlashCommand(workspace, {
        teamId,
        channelId: typeof body['channel_id'] === 'string' ? body['channel_id'] : '',
        channelName: typeof body['channel_name'] === 'string' ? body['channel_name'] : undefined,
        userId: typeof body['user_id'] === 'string' ? body['user_id'] : 'unknown',
        userName: typeof body['user_name'] === 'string' ? body['user_name'] : 'Slack User',
        text: typeof body['text'] === 'string' ? body['text'] : '',
      });

      return reply.code(200).send({
        response_type: 'in_channel',
        text: result.responseText,
        ticketId: result.ticket.id,
        linearIdentifier: result.ticket.linearIdentifier,
      });
    } catch (err) {
      if (err instanceof IntakeValidationError) {
        return reply.code(200).send({ response_type: 'ephemeral', text: err.message });
      }
      if (err instanceof QuotaExceededError) {
        return reply.code(402).send({ error: err.code, message: err.message });
      }
      throw err;
    }
  });

  // ==================== LINEAR WEBHOOKS ====================

  app.post('/webhooks/linear', async (req, reply) => {
    const rawBody = req.rawBody ?? Buffer.from(JSON.stringify(req.body ?? {}), 'utf8');
    const payload = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<
      string,
      unknown
    >;

    const data = (payload['data'] && typeof payload['data'] === 'object'
      ? payload['data']
      : {}) as Record<string, unknown>;
    const type = typeof payload['type'] === 'string' ? payload['type'] : '';
    const action = typeof payload['action'] === 'string' ? payload['action'] : '';

    const querySlug = (req.query as Record<string, unknown> | undefined)?.['workspaceSlug'];
    let workspace: WorkspaceRecord | null = null;

    if (typeof querySlug === 'string' && querySlug.trim()) {
      workspace = db.getWorkspaceBySlug(querySlug);
    } else {
      const candidateIssueId =
        type === 'Comment'
          ? typeof data['issueId'] === 'string'
            ? data['issueId']
            : typeof (data['issue'] as Record<string, unknown> | undefined)?.['id'] === 'string'
              ? String((data['issue'] as Record<string, unknown>)['id'])
              : undefined
          : typeof data['id'] === 'string'
            ? data['id']
            : undefined;
      if (candidateIssueId) {
        workspace = db.findWorkspaceByLinearIssueId(candidateIssueId);
      }
    }

    const webhookSecret = workspace?.linearWebhookSecret || config.linearWebhookSecret;
    const sigCheck = verifyLinearWebhookSignature({
      webhookSecret,
      signatureHeader: getHeaderSingle(req, 'linear-signature'),
      rawBody,
      webhookTimestamp: payload['webhookTimestamp'],
      nowMs: nowProvider().getTime(),
    });

    if (!sigCheck.valid) {
      return reply.code(401).send({ error: 'invalid_linear_signature', reason: sigCheck.reason });
    }

    if (!workspace) {
      return reply.code(200).send({ ok: true, action: 'ignored_unmapped_workspace' });
    }

    const deliveryId = getHeaderSingle(req, 'linear-delivery');

    if (type === 'Comment' && action === 'create') {
      const issueObj =
        data['issue'] && typeof data['issue'] === 'object'
          ? (data['issue'] as Record<string, unknown>)
          : undefined;
      const userObj =
        data['user'] && typeof data['user'] === 'object'
          ? (data['user'] as Record<string, unknown>)
          : undefined;

      const issueId =
        typeof data['issueId'] === 'string'
          ? data['issueId']
          : typeof issueObj?.['id'] === 'string'
            ? issueObj['id']
            : '';
      const commentId = typeof data['id'] === 'string' ? data['id'] : '';
      const bodyText = typeof data['body'] === 'string' ? data['body'] : '';
      const authorName =
        typeof userObj?.['name'] === 'string'
          ? userObj['name']
          : typeof data['authorName'] === 'string'
            ? data['authorName']
            : 'Linear Engineer';

      const outcome = await syncEngine.handleLinearCommentWebhook(workspace, {
        deliveryId,
        commentId,
        issueId,
        body: bodyText,
        authorName,
        isInternal: data['isInternal'] === true || data['private'] === true,
        visibility: typeof data['visibility'] === 'string' ? data['visibility'] : undefined,
        isBotActor: Boolean(data['botActor']),
      });

      return reply.code(200).send({ ok: true, outcome });
    }

    if (type === 'Issue' && action === 'update') {
      const stateObj =
        data['state'] && typeof data['state'] === 'object'
          ? (data['state'] as Record<string, unknown>)
          : undefined;
      const assigneeObj =
        data['assignee'] && typeof data['assignee'] === 'object'
          ? (data['assignee'] as Record<string, unknown>)
          : undefined;
      const updatedFrom =
        payload['updatedFrom'] && typeof payload['updatedFrom'] === 'object'
          ? (payload['updatedFrom'] as Record<string, unknown>)
          : undefined;

      const issueId = typeof data['id'] === 'string' ? data['id'] : '';
      const stateName =
        typeof stateObj?.['name'] === 'string'
          ? stateObj['name']
          : typeof data['stateName'] === 'string'
            ? data['stateName']
            : undefined;
      const stateType =
        typeof stateObj?.['type'] === 'string'
          ? stateObj['type']
          : typeof data['stateType'] === 'string'
            ? data['stateType']
            : undefined;
      const assigneeName =
        assigneeObj && typeof assigneeObj['name'] === 'string'
          ? assigneeObj['name']
          : data['assignee'] === null
            ? null
            : undefined;

      const outcome = await syncEngine.handleLinearIssueUpdateWebhook(workspace, {
        deliveryId,
        issueId,
        stateName,
        stateType,
        assigneeName,
        updatedFromStateName:
          typeof updatedFrom?.['stateName'] === 'string' ? updatedFrom['stateName'] : undefined,
      });

      return reply.code(200).send({ ok: true, outcome });
    }

    return reply.code(200).send({ ok: true, ignored: true });
  });

  // ==================== POLAR.SH BILLING WEBHOOK ====================

  app.post('/webhooks/polar', async (req, reply) => {
    const rawBody = req.rawBody ?? Buffer.from(JSON.stringify(req.body ?? {}), 'utf8');
    const webhookId = getHeaderSingle(req, 'webhook-id');
    const webhookTimestamp = getHeaderSingle(req, 'webhook-timestamp');
    const webhookSignature = getHeaderSingle(req, 'webhook-signature');

    const check = verifyPolarWebhookSignature(
      config.polarWebhookSecret,
      { webhookId, webhookTimestamp, webhookSignature },
      rawBody,
      Math.floor(nowProvider().getTime() / 1000),
    );

    if (!check.valid) {
      return reply.code(401).send({ error: 'invalid_polar_signature', reason: check.reason });
    }

    const event = (req.body && typeof req.body === 'object'
      ? req.body
      : {}) as PolarSubscriptionEvent;

    const resolved = resolvePolarSubscriptionUpdate(event, {
      proProductId: config.polarProProductId,
      scaleProductId: config.polarScaleProductId,
    });

    if (!resolved) {
      return reply.code(200).send({ ok: true, ignored: true });
    }

    const workspace = resolved.workspaceId
      ? db.getWorkspaceById(resolved.workspaceId)
      : resolved.workspaceSlug
        ? db.getWorkspaceBySlug(resolved.workspaceSlug)
        : null;

    if (!workspace) {
      return reply.code(404).send({ error: 'workspace_not_found' });
    }

    const result = db.applyVerifiedBillingPlanUpdate({
      workspaceId: workspace.id,
      plan: resolved.plan,
      billingStatus: resolved.billingStatus,
      polarSubscriptionId: resolved.polarSubscriptionId,
      polarCustomerId: resolved.polarCustomerId,
      deliveryId: webhookId!,
      eventType: event.type,
    });

    return reply.code(200).send({
      ok: true,
      applied: result.applied,
      plan: result.workspace?.plan ?? workspace.plan,
      billingStatus: result.workspace?.billingStatus ?? workspace.billingStatus,
    });
  });

  // ==================== MULTI-TENANT AUTHENTICATED ADMIN API ====================

  async function requireWorkspaceAuth(req: FastifyRequest, reply: FastifyReply): Promise<void> {
    const apiKey = extractApiKey(req);
    if (!apiKey) {
      reply.code(401).send({ error: 'missing_api_key' });
      return;
    }

    const workspace = db.authenticateWorkspaceByApiKey(apiKey);
    if (!workspace) {
      reply.code(401).send({ error: 'invalid_api_key' });
      return;
    }

    // Explicitly block cross-tenant workspaceId parameter tampering in query or body
    const query = (req.query ?? {}) as Record<string, unknown>;
    const requestedQueryWs = query['workspaceId'] ?? query['workspace_id'];
    if (
      typeof requestedQueryWs === 'string' &&
      requestedQueryWs.trim().length > 0 &&
      requestedQueryWs.trim() !== workspace.id
    ) {
      reply.code(403).send({ error: 'cross_tenant_access_forbidden' });
      return;
    }

    if (req.body && typeof req.body === 'object' && !Array.isArray(req.body)) {
      const bodyObj = req.body as Record<string, unknown>;
      const requestedBodyWs = bodyObj['workspaceId'] ?? bodyObj['workspace_id'];
      if (
        typeof requestedBodyWs === 'string' &&
        requestedBodyWs.trim().length > 0 &&
        requestedBodyWs.trim() !== workspace.id
      ) {
        // Let PUT /api/workspace emit privileged_field_forbidden or block immediately on other routes
        if (!(req.method === 'PUT' && req.url.startsWith('/api/workspace'))) {
          reply.code(403).send({ error: 'cross_tenant_access_forbidden' });
          return;
        }
      }
    }

    req.workspace = workspace;
  }

  app.get('/api/workspace', { preHandler: requireWorkspaceAuth }, async (req) => {
    return { ok: true, workspace: db.toPublicWorkspaceView(req.workspace!) };
  });

  app.put('/api/workspace', { preHandler: requireWorkspaceAuth }, async (req, reply) => {
    const workspace = req.workspace!;
    const body =
      req.body && typeof req.body === 'object' && !Array.isArray(req.body)
        ? (req.body as Record<string, unknown>)
        : null;

    if (!body) {
      return reply.code(400).send({ error: 'invalid_json_object' });
    }

    const validation = validateAndBuildWorkspacePatch(workspace, body);
    if (!validation.ok) {
      return reply.code(validation.statusCode).send({
        error: validation.error,
        ...(validation.fields ? { fields: validation.fields } : {}),
      });
    }

    const updated = db.updateWorkspaceSafeConfig(workspace.id, validation.patch);
    return reply.code(200).send({
      ok: true,
      workspace: db.toPublicWorkspaceView(updated!),
    });
  });

  app.get('/api/tickets', { preHandler: requireWorkspaceAuth }, async (req) => {
    const workspace = req.workspace!;
    const q = (req.query ?? {}) as Record<string, unknown>;
    const status = typeof q['status'] === 'string' && q['status'].trim() ? q['status'].trim() : undefined;
    const rawSource = typeof q['source'] === 'string' ? q['source'].trim() : undefined;
    const source: TicketSource | undefined =
      rawSource === 'slack_command' || rawSource === 'slack_reaction' || rawSource === 'web_form'
        ? rawSource
        : undefined;
    const limit =
      typeof q['limit'] === 'string' && /^\d+$/.test(q['limit'])
        ? Number.parseInt(q['limit'], 10)
        : 100;

    const tickets = db.listTickets(workspace.id, { status, source, limit });
    return { ok: true, tickets };
  });

  app.get<{ Params: { id: string } }>(
    '/api/tickets/:id',
    { preHandler: requireWorkspaceAuth },
    async (req, reply) => {
      const workspace = req.workspace!;
      const ticket = db.getTicketById(workspace.id, req.params.id);
      if (!ticket) {
        return reply.code(404).send({ error: 'ticket_not_found' });
      }
      const messages = db.listSyncedMessages(workspace.id, ticket.id);
      return { ok: true, ticket, messages };
    },
  );

  app.delete<{ Params: { id: string } }>(
    '/api/tickets/:id',
    { preHandler: requireWorkspaceAuth },
    async (req, reply) => {
      const workspace = req.workspace!;
      const deleted = db.deleteTicket(workspace.id, req.params.id);
      if (!deleted) {
        return reply.code(404).send({ error: 'ticket_not_found' });
      }
      return { ok: true, deletedId: req.params.id };
    },
  );

  app.get('/api/sla/metrics', { preHandler: requireWorkspaceAuth }, async (req) => {
    const workspace = req.workspace!;
    const tickets = db.listTickets(workspace.id, { limit: 500 });
    const metrics = computeWorkspaceSlaMetrics(workspace, tickets, nowProvider());
    return { ok: true, metrics };
  });

  app.post('/api/sla/check', { preHandler: requireWorkspaceAuth }, async (req, reply) => {
    const workspace = req.workspace!;
    const planDef = getPlanDefinition(workspace.plan);
    if (!planDef.allowSlaAlerts) {
      return reply.code(403).send({
        error: 'sla_alerts_require_paid_plan',
        message: 'Automated SLA escalation alerts require the Pro ($29/mo) or Scale ($59/mo) plan.',
      });
    }
    const result = await slaMonitor.checkAndNotifyWorkspaceBreaches(workspace, nowProvider());
    return { ok: true, ...result };
  });

  app.get('/api/sla/export.csv', { preHandler: requireWorkspaceAuth }, async (req, reply) => {
    const workspace = req.workspace!;
    const tickets = db.listTickets(workspace.id, { limit: 500 });
    const q = (req.query ?? {}) as Record<string, unknown>;
    const exported = generateSlaMetricsCsv(workspace.slug, tickets, nowProvider());

    // Optional caller filename hint is strictly sanitized to eliminate Content-Disposition injection
    const requestedName =
      typeof q['filename'] === 'string' && q['filename'].trim().length > 0
        ? sanitizeDownloadFilename(q['filename'])
        : exported.filename;
    const safeFilename = requestedName.endsWith('.csv') ? requestedName : `${requestedName}.csv`;

    reply.header('Content-Type', 'text/csv; charset=utf-8');
    reply.header('Content-Disposition', `attachment; filename="${safeFilename}"`);
    return reply.send(exported.csv);
  });

  return { app, db, router, syncEngine, slaMonitor, rateLimiter };
}
