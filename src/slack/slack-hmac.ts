import { createHmac, timingSafeEqual } from 'node:crypto';

export const SLACK_REPLAY_WINDOW_SECONDS = 300; // 5 minutes per Slack official spec

export interface SlackVerificationResult {
  valid: boolean;
  reason?:
    | 'missing_secret'
    | 'missing_headers'
    | 'invalid_timestamp'
    | 'timestamp_expired'
    | 'invalid_signature_format'
    | 'signature_mismatch';
  timestamp?: number;
}

/**
 * Generates an official Slack request signature:
 * `v0=HMAC_SHA256(signingSecret, "v0:" + timestamp + ":" + rawBody)`
 */
export function signSlackRequest(
  signingSecret: string,
  timestamp: string | number,
  rawBody: Buffer | string,
): string {
  const ts = String(timestamp);
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : rawBody;
  const basestring = `v0:${ts}:${bodyStr}`;
  const digest = createHmac('sha256', signingSecret).update(basestring, 'utf8').digest('hex');
  return `v0=${digest}`;
}

/**
 * Verifies Slack request authenticity using `timingSafeEqual` and rejects replay attacks (|now - ts| > 300s).
 */
export function verifySlackSignature(params: {
  signingSecret: string;
  timestampHeader: string | undefined;
  signatureHeader: string | undefined;
  rawBody: Buffer | string;
  nowEpochSeconds?: number;
  maxAgeSeconds?: number;
}): SlackVerificationResult {
  const { signingSecret, timestampHeader, signatureHeader, rawBody } = params;
  const nowEpochSeconds = params.nowEpochSeconds ?? Math.floor(Date.now() / 1000);
  const maxAgeSeconds = params.maxAgeSeconds ?? SLACK_REPLAY_WINDOW_SECONDS;

  if (!signingSecret || signingSecret.trim().length === 0) {
    return { valid: false, reason: 'missing_secret' };
  }

  const tsRaw = timestampHeader?.trim();
  const sigRaw = signatureHeader?.trim();

  if (!tsRaw || !sigRaw) {
    return { valid: false, reason: 'missing_headers' };
  }

  // Strict integer Unix timestamp (prevents parseInt("1700000000abc") bypasses)
  if (!/^\d{9,12}$/.test(tsRaw)) {
    return { valid: false, reason: 'invalid_timestamp' };
  }

  const timestamp = Number.parseInt(tsRaw, 10);
  if (!Number.isSafeInteger(timestamp)) {
    return { valid: false, reason: 'invalid_timestamp' };
  }

  if (Math.abs(nowEpochSeconds - timestamp) > maxAgeSeconds) {
    return { valid: false, reason: 'timestamp_expired', timestamp };
  }

  if (!/^v0=[0-9a-f]{64}$/i.test(sigRaw)) {
    return { valid: false, reason: 'invalid_signature_format', timestamp };
  }

  const expected = signSlackRequest(signingSecret, timestamp, rawBody);
  const expectedBuf = Buffer.from(expected, 'utf8');
  const providedBuf = Buffer.from(sigRaw.toLowerCase(), 'utf8');

  if (expectedBuf.length !== providedBuf.length || !timingSafeEqual(expectedBuf, providedBuf)) {
    return { valid: false, reason: 'signature_mismatch', timestamp };
  }

  return { valid: true, timestamp };
}
