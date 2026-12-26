import { createHmac, timingSafeEqual } from 'node:crypto';
import type { BillingStatus, PlanDefinition, PlanTier, WorkspaceRecord } from '../types/domain.js';

export const PLAN_DEFINITIONS: Record<PlanTier, PlanDefinition> = {
  free: {
    id: 'free',
    name: 'Free',
    priceUsdMonthly: 0,
    monthlyTicketLimit: 50,
    maxChannels: 1,
    maxLinearTeams: 1,
    allowPrivateChannels: true,
    allowSlackConnect: false,
    allowSlaAlerts: false,
    allowCustomDomain: false,
    allowCsvExport: true,
  },
  pro: {
    id: 'pro',
    name: 'Pro Workspace',
    priceUsdMonthly: 29,
    monthlyTicketLimit: 5_000,
    maxChannels: -1,
    maxLinearTeams: 3,
    allowPrivateChannels: true,
    allowSlackConnect: false,
    allowSlaAlerts: true,
    allowCustomDomain: false,
    allowCsvExport: true,
  },
  scale: {
    id: 'scale',
    name: 'Scale Multi-Team',
    priceUsdMonthly: 59,
    monthlyTicketLimit: -1,
    maxChannels: -1,
    maxLinearTeams: -1,
    allowPrivateChannels: true,
    allowSlackConnect: true,
    allowSlaAlerts: true,
    allowCustomDomain: true,
    allowCsvExport: true,
  },
};

export function getPlanDefinition(plan: PlanTier): PlanDefinition {
  return PLAN_DEFINITIONS[plan] ?? PLAN_DEFINITIONS.free;
}

export function isWithinMonthlyTicketQuota(workspace: WorkspaceRecord, currentMonthCount: number): boolean {
  const def = getPlanDefinition(workspace.plan);
  if (def.monthlyTicketLimit < 0) return true;
  return currentMonthCount < def.monthlyTicketLimit;
}

export interface PolarWebhookVerifyResult {
  valid: boolean;
  reason?: string;
}

export interface PolarWebhookHeaders {
  webhookId?: string;
  webhookTimestamp?: string;
  webhookSignature?: string;
}

const MAX_REPLAY_WINDOW_SECONDS = 300;

/**
 * Decodes Polar.sh / Standard Webhooks signing secret bytes.
 * Per the Standard Webhooks specification, secrets prefixed with `whsec_` carry a base64-encoded key.
 */
function decodePolarSigningSecret(secret: string): Buffer | null {
  const trimmed = secret.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('whsec_')) {
    const b64Part = trimmed.slice('whsec_'.length);
    if (!b64Part || !/^[A-Za-z0-9+/]+=*$/.test(b64Part)) {
      return null;
    }
    const decoded = Buffer.from(b64Part, 'base64');
    return decoded.length > 0 ? decoded : null;
  }
  return Buffer.from(trimmed, 'utf8');
}

/**
 * Computes Standard Webhooks (Polar.sh) signature:
 * `v1,<base64(HMAC-SHA256(base64Decode(secret_without_whsec_), "${id}.${ts}.${body}"))>`.
 */
export function signPolarWebhook(
  secret: string,
  webhookId: string,
  webhookTimestamp: string | number,
  rawBody: Buffer | string,
): string {
  const ts = String(webhookTimestamp);
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : rawBody;
  const keyBytes = decodePolarSigningSecret(secret);
  if (!keyBytes) {
    throw new Error('Invalid Polar webhook signing secret');
  }
  const digest = createHmac('sha256', keyBytes).update(`${webhookId}.${ts}.${bodyStr}`, 'utf8').digest('base64');
  return `v1,${digest}`;
}

/**
 * Verifies Polar.sh Standard Webhooks signature using constant-time comparison + 5-minute replay check.
 */
export function verifyPolarWebhookSignature(
  secret: string,
  headers: PolarWebhookHeaders,
  rawBody: Buffer | string,
  nowEpochSeconds = Math.floor(Date.now() / 1000),
): PolarWebhookVerifyResult {
  const keyBytes = decodePolarSigningSecret(secret);
  if (!keyBytes) {
    return { valid: false, reason: 'missing_secret' };
  }

  const webhookId = headers.webhookId?.trim();
  const webhookTimestamp = headers.webhookTimestamp?.trim();
  const webhookSignature = headers.webhookSignature?.trim();

  if (!webhookId || !webhookTimestamp || !webhookSignature) {
    return { valid: false, reason: 'missing_headers' };
  }

  if (!/^\d{9,13}$/.test(webhookTimestamp)) {
    return { valid: false, reason: 'invalid_timestamp' };
  }

  const tsNum = Number.parseInt(webhookTimestamp, 10);
  if (!Number.isSafeInteger(tsNum)) {
    return { valid: false, reason: 'invalid_timestamp' };
  }

  if (Math.abs(nowEpochSeconds - tsNum) > MAX_REPLAY_WINDOW_SECONDS) {
    return { valid: false, reason: 'timestamp_expired' };
  }

  const expectedFull = signPolarWebhook(secret, webhookId, webhookTimestamp, rawBody);
  const expectedSig = expectedFull.slice(3); // base64 part after "v1,"
  const expectedBuf = Buffer.from(expectedSig, 'utf8');

  // Polar/Standard Webhooks may include multiple space-delimited signatures (key rotation)
  const candidates = webhookSignature.split(/\s+/).filter(Boolean);
  for (const candidate of candidates) {
    if (!candidate.startsWith('v1,')) continue;
    const provided = candidate.slice(3);
    const providedBuf = Buffer.from(provided, 'utf8');
    if (providedBuf.length === expectedBuf.length && timingSafeEqual(providedBuf, expectedBuf)) {
      return { valid: true };
    }
  }

  return { valid: false, reason: 'signature_mismatch' };
}

export interface PolarSubscriptionEvent {
  type: string;
  data?: {
    id?: string;
    status?: string;
    customer_id?: string;
    product_id?: string;
    metadata?: Record<string, unknown>;
  };
}

export interface ResolvedPolarPlanUpdate {
  workspaceId?: string;
  workspaceSlug?: string;
  plan: PlanTier;
  billingStatus: BillingStatus;
  polarSubscriptionId: string | null;
  polarCustomerId: string | null;
}

export function resolvePolarSubscriptionUpdate(
  event: PolarSubscriptionEvent,
  productIds: { proProductId: string; scaleProductId: string },
): ResolvedPolarPlanUpdate | null {
  const data = event.data;
  if (!data || typeof data !== 'object') return null;

  const metadata = data.metadata && typeof data.metadata === 'object' ? data.metadata : {};
  const workspaceId = typeof metadata['workspace_id'] === 'string' ? metadata['workspace_id'].trim() : undefined;
  const workspaceSlug =
    typeof metadata['workspace_slug'] === 'string' ? metadata['workspace_slug'].trim() : undefined;

  if (!workspaceId && !workspaceSlug) return null;

  const eventType = event.type.toLowerCase();
  const rawStatus = (data.status ?? '').toLowerCase().trim();
  const productId = data.product_id ?? '';

  // 1. Explicit revocation / cancellation / non-payment -> downgrade to Free
  if (
    eventType === 'subscription.revoked' ||
    eventType === 'subscription.canceled' ||
    rawStatus === 'canceled' ||
    rawStatus === 'revoked' ||
    rawStatus === 'incomplete_expired'
  ) {
    return {
      workspaceId,
      workspaceSlug,
      plan: 'free',
      billingStatus: 'canceled',
      polarSubscriptionId: data.id ?? null,
      polarCustomerId: data.customer_id ?? null,
    };
  }

  if (rawStatus === 'past_due' || rawStatus === 'unpaid') {
    return {
      workspaceId,
      workspaceSlug,
      plan: 'free',
      billingStatus: 'past_due',
      polarSubscriptionId: data.id ?? null,
      polarCustomerId: data.customer_id ?? null,
    };
  }

  // 2. Pending / incomplete checkouts MUST NEVER unlock paid tiers
  if (rawStatus === 'incomplete') {
    return null;
  }

  // 3. Only unlock paid tiers on verified active or trialing subscriptions
  const isPaidEligibleStatus =
    rawStatus === 'active' ||
    rawStatus === 'trialing' ||
    (eventType === 'subscription.active' && rawStatus === '');

  if (
    isPaidEligibleStatus &&
    (eventType === 'subscription.active' ||
      eventType === 'subscription.updated' ||
      eventType === 'subscription.created')
  ) {
    // Strictly map subscription tier from verified Polar product_id (never trust arbitrary checkout metadata.plan)
    let plan: PlanTier | null = null;
    if (productId === productIds.scaleProductId) {
      plan = 'scale';
    } else if (productId === productIds.proProductId) {
      plan = 'pro';
    } else {
      return null;
    }

    const billingStatus: BillingStatus = rawStatus === 'trialing' ? 'trialing' : 'active';

    return {
      workspaceId,
      workspaceSlug,
      plan,
      billingStatus,
      polarSubscriptionId: data.id ?? null,
      polarCustomerId: data.customer_id ?? null,
    };
  }

  return null;
}
