import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

export class SsrfViolationError extends Error {
  readonly code: string;

  constructor(message: string, code = 'SSRF_BLOCKED') {
    super(message);
    this.name = 'SsrfViolationError';
    this.code = code;
  }
}

export interface OutboundUrlPolicy {
  /** Exact lowercase hostnames allowed (e.g. ['slack.com'] or ['api.linear.app']). */
  allowedHosts?: readonly string[];
  /** Only enabled explicitly by test harnesses wiring a local HTTP mock server. */
  allowInsecureLocalTest?: boolean;
  /** Whether to perform live DNS resolution checks when hostname is not an IP literal. */
  resolveDns?: boolean;
}

/**
 * Parses an IPv4 string (including decimal, hex, octal, or shorthand forms if normalized) into a 32-bit unsigned integer.
 * Returns null if not a valid IPv4 literal.
 */
function parseIpv4ToUint32(raw: string): number | null {
  const host = raw.trim().toLowerCase();
  if (!host) return null;

  // Reject single-integer IPv4 encodings (e.g. 2130706433 or 0x7f000001)
  if (/^(0x[0-9a-f]+|0[0-7]+|[0-9]+)$/.test(host)) {
    const num = host.startsWith('0x')
      ? Number.parseInt(host.slice(2), 16)
      : host.startsWith('0') && host.length > 1
        ? Number.parseInt(host.slice(1), 8)
        : Number.parseInt(host, 10);
    if (Number.isSafeInteger(num) && num >= 0 && num <= 0xffffffff) {
      return num >>> 0;
    }
    return null;
  }

  const parts = host.split('.');
  if (parts.length < 2 || parts.length > 4) return null;

  const nums: number[] = [];
  for (const part of parts) {
    if (!part) return null;
    let val: number;
    if (/^0x[0-9a-f]+$/.test(part)) {
      val = Number.parseInt(part.slice(2), 16);
    } else if (/^0[0-7]+$/.test(part)) {
      val = Number.parseInt(part.slice(1), 8);
    } else if (/^[0-9]+$/.test(part)) {
      val = Number.parseInt(part, 10);
    } else {
      return null;
    }
    if (!Number.isSafeInteger(val) || val < 0) return null;
    nums.push(val);
  }

  // Standard 4-octet or POSIX inet_aton 2/3-part forms
  if (nums.length === 4) {
    if (nums.some((n) => n > 255)) return null;
    return (((nums[0]! << 24) | (nums[1]! << 16) | (nums[2]! << 8) | nums[3]!) >>> 0);
  }
  if (nums.length === 3) {
    if (nums[0]! > 255 || nums[1]! > 255 || nums[2]! > 0xffff) return null;
    return (((nums[0]! << 24) | (nums[1]! << 16) | nums[2]!) >>> 0);
  }
  if (nums.length === 2) {
    if (nums[0]! > 255 || nums[1]! > 0xffffff) return null;
    return (((nums[0]! << 24) | nums[1]!) >>> 0);
  }
  return null;
}

export function isPrivateOrReservedIpv4Uint32(ip: number): boolean {
  const a = (ip >>> 24) & 0xff;
  const b = (ip >>> 16) & 0xff;
  const c = (ip >>> 8) & 0xff;

  if (a === 0) return true; // 0.0.0.0/8 (this network)
  if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud IMDS)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 (IETF protocol)
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmark)
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (TEST-NET-3)
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + broadcast
  return false;
}

/**
 * Expands an IPv6 address (with or without embedded IPv4) into 8 x 16-bit unsigned integers.
 */
function parseIpv6ToHextets(raw: string): number[] | null {
  let addr = raw.trim().toLowerCase();
  if (addr.startsWith('[') && addr.endsWith(']')) {
    addr = addr.slice(1, -1);
  }
  // Strip IPv6 zone identifier (%eth0 or %25eth0)
  const zoneIdx = addr.indexOf('%');
  if (zoneIdx !== -1) {
    addr = addr.slice(0, zoneIdx);
  }
  if (!addr.includes(':')) return null;

  // Handle IPv4-embedded suffix (e.g. ::ffff:127.0.0.1 or 64:ff9b::169.254.169.254)
  const lastColon = addr.lastIndexOf(':');
  const tail = addr.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIpv4ToUint32(tail);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = addr.split('::');
  if (doubleColonParts.length > 2) return null;

  const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
  const right = doubleColonParts.length === 2 && doubleColonParts[1] ? doubleColonParts[1].split(':') : [];

  if (doubleColonParts.length === 1 && left.length !== 8) return null;
  if (doubleColonParts.length === 2 && left.length + right.length >= 8) return null;

  const missing = doubleColonParts.length === 2 ? 8 - (left.length + right.length) : 0;
  const groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;

  const out: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    out.push(Number.parseInt(g, 16));
  }
  return out;
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const cleaned = ip.trim().replace(/^\[|\]$/g, '');
  const v4 = parseIpv4ToUint32(cleaned);
  if (v4 !== null) {
    return isPrivateOrReservedIpv4Uint32(v4);
  }

  const h = parseIpv6ToHextets(cleaned);
  if (!h) {
    // Unparseable IP-like string should fail closed
    return true;
  }

  // :: (unspecified) and ::1 (loopback)
  const allFirstSevenZero =
    h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0 && h[6] === 0;
  if (allFirstSevenZero && (h[7] === 0 || h[7] === 1)) {
    return true;
  }

  // IPv4-mapped ::ffff:0:0/96 or IPv4-compatible ::/96 or IPv4-translated ::ffff:0:0:0/96
  const isV4Mapped =
    h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff;
  const isV4Compatible =
    h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
  const isV4Translated =
    h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0xffff && h[5] === 0;
  const isNat64 =
    h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;

  if (isV4Mapped || isV4Compatible || isV4Translated || isNat64) {
    const embeddedV4 = (((h[6]! << 16) | h[7]!) >>> 0);
    return isPrivateOrReservedIpv4Uint32(embeddedV4);
  }

  // 6to4 (2002::/16) — embeds IPv4 in h[1], h[2]
  if (h[0] === 0x2002) {
    const embeddedV4 = (((h[1]! << 16) | h[2]!) >>> 0);
    return isPrivateOrReservedIpv4Uint32(embeddedV4);
  }

  // Teredo (2001:0000::/32) — block tunnel addresses
  if (h[0] === 0x2001 && h[1] === 0x0000) return true;

  // Unique Local Addresses fc00::/7 (fc00..fdff)
  if ((h[0]! & 0xfe00) === 0xfc00) return true;

  // Link-Local fe80::/10 (fe80..febf) & Site-Local fec0::/10
  if ((h[0]! & 0xffc0) === 0xfe80 || (h[0]! & 0xffc0) === 0xfec0) return true;

  // Multicast ff00::/8
  if ((h[0]! & 0xff00) === 0xff00) return true;

  // Documentation 2001:db8::/32
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true;

  // Discard-only 0100::/64
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;

  return false;
}

const LOCALHOST_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa'];

function isLocalHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/\.$/, '');
  if (lower === 'localhost' || lower === 'localhost.localdomain' || lower === 'ip6-localhost') {
    return true;
  }
  return LOCALHOST_SUFFIXES.some((s) => lower.endsWith(s));
}

/**
 * Validates an outbound URL synchronously against protocol, credentials, host allowlist,
 * IPv4/IPv6 private ranges (including IPv4-mapped IPv6, NAT64, octal/hex/decimal IPv4), and localhost aliases.
 */
export function assertSafeOutboundUrlSync(rawUrl: string, policy: OutboundUrlPolicy = {}): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SsrfViolationError('Malformed outbound URL', 'INVALID_URL');
  }

  if (parsed.username || parsed.password) {
    throw new SsrfViolationError('Credentials in outbound URL are forbidden', 'CREDENTIALS_FORBIDDEN');
  }

  const hostname = parsed.hostname.toLowerCase();
  const bareHost = hostname.replace(/^\[|\]$/g, '');

  if (policy.allowInsecureLocalTest) {
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new SsrfViolationError(`Unsupported protocol: ${parsed.protocol}`, 'INVALID_PROTOCOL');
    }
    if (bareHost === '127.0.0.1' || bareHost === 'localhost' || bareHost === '::1') {
      return parsed;
    }
  }

  if (parsed.protocol !== 'https:') {
    throw new SsrfViolationError(`Only https: protocol is permitted (got ${parsed.protocol})`, 'HTTPS_REQUIRED');
  }

  if (parsed.port && parsed.port !== '443') {
    throw new SsrfViolationError(`Non-standard HTTPS port ${parsed.port} is forbidden`, 'INVALID_PORT');
  }

  if (isLocalHostname(bareHost)) {
    throw new SsrfViolationError(`Local hostname ${bareHost} is blocked`, 'LOCAL_HOST_BLOCKED');
  }

  // Detect any IP literal (standard IPv4, IPv6, decimal/hex/octal IPv4)
  if (
    isIP(bareHost) !== 0 ||
    parseIpv4ToUint32(bareHost) !== null ||
    bareHost.includes(':')
  ) {
    if (isPrivateOrReservedIp(bareHost)) {
      throw new SsrfViolationError(`Private or reserved IP ${bareHost} is blocked`, 'PRIVATE_IP_BLOCKED');
    }
  }

  if (policy.allowedHosts && policy.allowedHosts.length > 0) {
    const normalizedAllowed = policy.allowedHosts.map((h) => h.toLowerCase());
    if (!normalizedAllowed.includes(bareHost)) {
      throw new SsrfViolationError(
        `Host "${bareHost}" is not in allowed host list (${normalizedAllowed.join(', ')})`,
        'HOST_NOT_ALLOWED',
      );
    }
  }

  return parsed;
}

/**
 * Full async SSRF validation including DNS lookup check (blocks domains resolving to private/reserved IPs).
 */
export async function assertSafeOutboundUrl(rawUrl: string, policy: OutboundUrlPolicy = {}): Promise<URL> {
  const parsed = assertSafeOutboundUrlSync(rawUrl, policy);
  const bareHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');

  if (policy.allowInsecureLocalTest && (bareHost === '127.0.0.1' || bareHost === 'localhost' || bareHost === '::1')) {
    return parsed;
  }

  if (policy.resolveDns !== false && isIP(bareHost) === 0) {
    const records = await lookup(bareHost, { all: true, verbatim: true });
    if (records.length === 0) {
      throw new SsrfViolationError(`DNS lookup returned no records for ${bareHost}`, 'DNS_EMPTY');
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        throw new SsrfViolationError(
          `Host ${bareHost} resolved to private/reserved IP ${rec.address}`,
          'DNS_PRIVATE_IP',
        );
      }
    }
  }

  return parsed;
}

/**
 * Wraps fetch with strict SSRF checks and refuses ALL HTTP redirects (3xx) to eliminate redirect-based SSRF bypasses.
 */
export async function safeFetch(
  rawUrl: string,
  init: RequestInit,
  policy: OutboundUrlPolicy,
  fetchFn: typeof fetch = fetch,
): Promise<Response> {
  // Always run sync URL check first; perform DNS check when using real network (not local test mock)
  if (policy.resolveDns) {
    await assertSafeOutboundUrl(rawUrl, policy);
  } else {
    assertSafeOutboundUrlSync(rawUrl, policy);
  }

  const response = await fetchFn(rawUrl, {
    ...init,
    redirect: 'manual',
  });

  if (response.status >= 300 && response.status < 400) {
    const location = response.headers.get('location') ?? '(none)';
    throw new SsrfViolationError(
      `HTTP redirect (${response.status} -> ${location}) is blocked by outbound SSRF policy`,
      'REDIRECT_BLOCKED',
    );
  }

  return response;
}
