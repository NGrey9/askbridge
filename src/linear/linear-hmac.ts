import { createHmac, timingSafeEqual } from 'node:crypto';

export const LINEAR_REPLAY_WINDOW_MS = 300_000; // 5 minutes

export interface LinearVerificationResult {
  valid: boolean;
  reason?:
    | 'missing_secret'
    | 'missing_signature'
    | 'invalid_signature_format'
    | 'signature_mismatch'
    | 'missing_timestamp'
    | 'timestamp_expired';
  webhookTimestampMs?: number;
}

/**
 * Generates an official Linear webhook signature: lowercase hex HMAC-SHA256 over the raw request body.
 */
export function signLinearWebhook(webhookSecret: string, rawBody: Buffer | string): string {
  const buf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, 'utf8');
  return createHmac('sha256', webhookSecret).update(buf).digest('hex');
}

/**
 * Verifies Linear `Linear-Signature` header via `timingSafeEqual` AND validates `webhookTimestamp` against replay attacks.
 */
export function verifyLinearWebhookSignature(params: {
  webhookSecret: string;
  signatureHeader: string | undefined;
  rawBody: Buffer | string;
  webhookTimestamp?: unknown;
  nowMs?: number;
  maxAgeMs?: number;
}): LinearVerificationResult {
  const { webhookSecret, signatureHeader, rawBody, webhookTimestamp } = params;
  const nowMs = params.nowMs ?? Date.now();
  const maxAgeMs = params.maxAgeMs ?? LINEAR_REPLAY_WINDOW_MS;

  if (!webhookSecret || webhookSecret.trim().length === 0) {
    return { valid: false, reason: 'missing_secret' };
  }

  const sigRaw = signatureHeader?.trim();
  if (!sigRaw) {
    return { valid: false, reason: 'missing_signature' };
  }

  if (!/^[0-9a-f]{64}$/i.test(sigRaw)) {
    return { valid: false, reason: 'invalid_signature_format' };
  }

  const expected = signLinearWebhook(webhookSecret, rawBody);
  const expectedBuf = Buffer.from(expected, 'utf8');
  const providedBuf = Buffer.from(sigRaw.toLowerCase(), 'utf8');

  if (expectedBuf.length !== providedBuf.length || !timingSafeEqual(expectedBuf, providedBuf)) {
    return { valid: false, reason: 'signature_mismatch' };
  }

  // Validate replay protection timestamp (Linear sends webhookTimestamp as Unix ms epoch)
  if (webhookTimestamp === undefined || webhookTimestamp === null) {
    return { valid: false, reason: 'missing_timestamp' };
  }

  let tsMs: number;
  if (typeof webhookTimestamp === 'number' && Number.isFinite(webhookTimestamp)) {
    // Support seconds (10 digits) or milliseconds (13 digits)
    tsMs = webhookTimestamp < 1e12 ? webhookTimestamp * 1000 : webhookTimestamp;
  } else if (typeof webhookTimestamp === 'string' && /^\d{10,13}$/.test(webhookTimestamp.trim())) {
    const parsed = Number.parseInt(webhookTimestamp.trim(), 10);
    tsMs = parsed < 1e12 ? parsed * 1000 : parsed;
  } else {
    return { valid: false, reason: 'missing_timestamp' };
  }

  if (Math.abs(nowMs - tsMs) > maxAgeMs) {
    return { valid: false, reason: 'timestamp_expired', webhookTimestampMs: tsMs };
  }

  return { valid: true, webhookTimestampMs: tsMs };
}
