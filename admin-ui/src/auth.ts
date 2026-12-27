import crypto from 'node:crypto';
import net from 'node:net';

export type AdminAuthMode =
  | 'local-bearer'
  | 'tailscale-header'
  | 'forward-auth-header'
  | 'cloudflare-access';

export const ADMIN_AUTH_MODES: readonly AdminAuthMode[] = [
  'local-bearer',
  'tailscale-header',
  'forward-auth-header',
  'cloudflare-access',
] as const;

export const AUTH_MODE_LABELS: Record<AdminAuthMode, string> = {
  'local-bearer': 'Auth: Local',
  'tailscale-header': 'Auth: Tailscale',
  'forward-auth-header': 'Auth: Forward Auth',
  'cloudflare-access': 'Auth: CF Access',
};

export function constantTimeEqualSha256(a: string, b: string): boolean {
  const ha = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hb = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(ha, hb);
}

export function isLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase();
  return h === '127.0.0.1' || h === '::1' || h === 'localhost';
}

export interface ParsedCidr {
  family: 4 | 6;
  network: bigint;
  prefixLen: number;
  bits: number;
}

function ipv4ToBigInt(ip: string): bigint | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let val = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number.parseInt(p, 10);
    if (n < 0 || n > 255) return null;
    val = (val << 8n) | BigInt(n);
  }
  return val;
}

function ipv6ToBigInt(rawIp: string): bigint | null {
  let ip = rawIp.toLowerCase();
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);

  // Handle IPv4-embedded suffix (e.g. ::ffff:127.0.0.1)
  const lastColon = ip.lastIndexOf(':');
  if (lastColon !== -1 && ip.slice(lastColon + 1).includes('.')) {
    const v4 = ipv4ToBigInt(ip.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = Number((v4 >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4 & 0xffffn).toString(16);
    ip = `${ip.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = ip.split('::');
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) return null;

  const groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;

  let val = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    val = (val << 16n) | BigInt(Number.parseInt(g, 16));
  }
  return val;
}

export function normalizeIp(raw: string): { family: 4 | 6; value: bigint } | null {
  const ip = raw.trim().replace(/^\[|\]$/g, '');
  if (!ip) return null;
  if (net.isIPv4(ip)) {
    const v = ipv4ToBigInt(ip);
    return v === null ? null : { family: 4, value: v };
  }
  if (net.isIPv6(ip)) {
    const v6 = ipv6ToBigInt(ip);
    if (v6 === null) return null;
    // Unwrap IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) to IPv4 so IPv4 CIDRs match Node's dual-stack remoteAddress
    if (v6 >= 0xffff00000000n && v6 <= 0xffffffffffffn) {
      return { family: 4, value: v6 & 0xffffffffn };
    }
    return { family: 6, value: v6 };
  }
  return null;
}

export function parseCidr(raw: string): ParsedCidr {
  const s = raw.trim();
  const slash = s.indexOf('/');
  const ipPart = slash === -1 ? s : s.slice(0, slash);
  const parsed = normalizeIp(ipPart);
  if (!parsed) {
    throw new Error(`Invalid CIDR IP address: ${raw}`);
  }
  const bits = parsed.family === 4 ? 32 : 128;
  const prefixLen =
    slash === -1 ? bits : Number.parseInt(s.slice(slash + 1), 10);
  if (
    !Number.isInteger(prefixLen) ||
    prefixLen < 0 ||
    prefixLen > bits ||
    (slash !== -1 && !/^\d+$/.test(s.slice(slash + 1)))
  ) {
    throw new Error(`Invalid CIDR prefix length: ${raw}`);
  }
  const shift = BigInt(bits - prefixLen);
  const network = prefixLen === 0 ? 0n : (parsed.value >> shift) << shift;
  return { family: parsed.family, network, prefixLen, bits };
}

export function ipMatchesCidrs(rawIp: string, cidrs: readonly ParsedCidr[]): boolean {
  const parsed = normalizeIp(rawIp);
  if (!parsed) return false;
  for (const c of cidrs) {
    if (c.family !== parsed.family) continue;
    if (c.prefixLen === 0) return true;
    const shift = BigInt(c.bits - c.prefixLen);
    const masked = (parsed.value >> shift) << shift;
    if (masked === c.network) return true;
  }
  return false;
}

export const SESSION_COOKIE_NAME = 'kaze_admin_session';
export const SESSION_TTL_SEC = 12 * 3600; // 12 hours

export function createSessionCookieValue(
  sessionKey: Buffer,
  nowSec = Math.floor(Date.now() / 1000),
): string {
  const exp = nowSec + SESSION_TTL_SEC;
  const nonce = crypto.randomBytes(16).toString('base64url');
  const payload = `${exp}.${nonce}`;
  const sig = crypto.createHmac('sha256', sessionKey).update(payload, 'utf8').digest('base64url');
  return `${payload}.${sig}`;
}

export function verifySessionCookieValue(
  cookieVal: string,
  sessionKey: Buffer,
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  const parts = cookieVal.split('.');
  if (parts.length !== 3) return false;
  const [expStr, nonce, sig] = parts;
  if (!expStr || !nonce || !sig || !/^\d+$/.test(expStr)) return false;
  const exp = Number.parseInt(expStr, 10);
  if (!Number.isFinite(exp) || exp <= nowSec) return false;
  const expectedSig = crypto
    .createHmac('sha256', sessionKey)
    .update(`${expStr}.${nonce}`, 'utf8')
    .digest('base64url');
  return constantTimeEqualSha256(sig, expectedSig);
}

export function parseCookieHeader(header: string): Map<string, string> {
  const out = new Map<string, string>();
  if (!header) return out;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k) out.set(k, v);
  }
  return out;
}

interface JwkKey {
  kid?: string;
  kty: string;
  alg?: string;
  use?: string;
  n?: string;
  e?: string;
  crv?: string;
  x?: string;
  y?: string;
}

interface JwksCacheEntry {
  fetchedAtMs: number;
  keys: JwkKey[];
}

export class CloudflareAccessVerifier {
  private readonly teamDomain: string;
  private readonly certsUrl: string;
  private readonly expectedIssuer: string;
  private readonly expectedAud: string;
  private readonly allowedUsers: ReadonlySet<string>;
  private readonly fetchImpl: typeof fetch;
  private readonly nowSecFn: () => number;
  private cache: JwksCacheEntry | null = null;
  private readonly cacheTtlMs = 5 * 60 * 1000;
  private readonly minRefreshGapMs = 10 * 1000;

  constructor(opts: {
    teamDomain: string;
    aud: string;
    allowedUsers: ReadonlySet<string>;
    fetchImpl: typeof fetch;
    nowSecFn?: () => number;
  }) {
    const cleanDomain = opts.teamDomain
      .trim()
      .replace(/^https?:\/\//i, '')
      .replace(/\/+$/, '');
    this.teamDomain = cleanDomain;
    this.expectedIssuer = `https://${cleanDomain}`;
    this.certsUrl = `https://${cleanDomain}/cdn-cgi/access/certs`;
    this.expectedAud = opts.aud.trim();
    this.allowedUsers = opts.allowedUsers;
    this.fetchImpl = opts.fetchImpl;
    this.nowSecFn = opts.nowSecFn ?? (() => Math.floor(Date.now() / 1000));
  }

  private async getKeys(forceRefresh: boolean): Promise<JwkKey[]> {
    const nowMs = this.nowSecFn() * 1000;
    if (this.cache) {
      const age = nowMs - this.cache.fetchedAtMs;
      if (!forceRefresh && age < this.cacheTtlMs) {
        return this.cache.keys;
      }
      if (forceRefresh && age < this.minRefreshGapMs) {
        return this.cache.keys;
      }
    }

    const res = await this.fetchImpl(this.certsUrl, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(5_000),
    });
    if (!res.ok) {
      throw new Error(`JWKS fetch failed with HTTP ${res.status}`);
    }
    const body = (await res.json()) as { keys?: unknown };
    if (!Array.isArray(body.keys)) {
      throw new Error('JWKS response missing keys array');
    }
    const keys = body.keys.filter(
      (k): k is JwkKey => Boolean(k && typeof k === 'object' && typeof (k as JwkKey).kty === 'string'),
    );
    this.cache = { fetchedAtMs: nowMs, keys };
    return keys;
  }

  async verify(jwtToken: string): Promise<{ ok: true; email: string } | { ok: false; reason: string }> {
    const parts = jwtToken.trim().split('.');
    if (parts.length !== 3) {
      return { ok: false, reason: 'malformed_jwt' };
    }
    const [hdrB64, payloadB64, sigB64] = parts as [string, string, string];
    if (!hdrB64 || !payloadB64 || !sigB64) {
      return { ok: false, reason: 'malformed_jwt' };
    }

    let header: { alg?: unknown; kid?: unknown };
    let payload: {
      aud?: unknown;
      exp?: unknown;
      nbf?: unknown;
      iss?: unknown;
      email?: unknown;
    };
    try {
      header = JSON.parse(Buffer.from(hdrB64, 'base64url').toString('utf8')) as {
        alg?: unknown;
        kid?: unknown;
      };
      payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
        aud?: unknown;
        exp?: unknown;
        nbf?: unknown;
        iss?: unknown;
        email?: unknown;
      };
    } catch {
      return { ok: false, reason: 'invalid_json' };
    }

    const alg = typeof header.alg === 'string' ? header.alg : '';
    if (alg !== 'RS256' && alg !== 'ES256') {
      return { ok: false, reason: 'unsupported_alg' };
    }
    const kid = typeof header.kid === 'string' ? header.kid : '';

    let keys: JwkKey[];
    try {
      keys = await this.getKeys(false);
    } catch {
      return { ok: false, reason: 'jwks_unavailable' };
    }

    let jwk = kid ? keys.find((k) => k.kid === kid) : keys[0];
    if (!jwk && kid) {
      try {
        keys = await this.getKeys(true);
        jwk = keys.find((k) => k.kid === kid);
      } catch {
        return { ok: false, reason: 'jwks_unavailable' };
      }
    }
    if (!jwk) {
      return { ok: false, reason: 'unknown_kid' };
    }

    const signingInput = Buffer.from(`${hdrB64}.${payloadB64}`, 'utf8');
    const signature = Buffer.from(sigB64, 'base64url');
    let verified = false;
    try {
      const pubKey = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
      if (alg === 'RS256') {
        if (pubKey.asymmetricKeyType !== 'rsa') return { ok: false, reason: 'key_type_mismatch' };
        verified = crypto.verify('sha256', signingInput, pubKey, signature);
      } else {
        if (pubKey.asymmetricKeyType !== 'ec') return { ok: false, reason: 'key_type_mismatch' };
        verified = crypto.verify(
          'sha256',
          signingInput,
          { key: pubKey, dsaEncoding: 'ieee-p1363' },
          signature,
        );
      }
    } catch {
      return { ok: false, reason: 'signature_error' };
    }
    if (!verified) {
      return { ok: false, reason: 'invalid_signature' };
    }

    const nowSec = this.nowSecFn();
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || nowSec >= payload.exp) {
      return { ok: false, reason: 'token_expired' };
    }
    if (payload.nbf !== undefined) {
      if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf) || nowSec + 30 < payload.nbf) {
        return { ok: false, reason: 'token_not_yet_valid' };
      }
    }
    if (typeof payload.iss !== 'string' || payload.iss.replace(/\/+$/, '') !== this.expectedIssuer) {
      return { ok: false, reason: 'issuer_mismatch' };
    }

    const audList = Array.isArray(payload.aud)
      ? payload.aud.filter((v): v is string => typeof v === 'string')
      : typeof payload.aud === 'string'
        ? [payload.aud]
        : [];
    if (!audList.includes(this.expectedAud)) {
      return { ok: false, reason: 'aud_mismatch' };
    }

    const email = typeof payload.email === 'string' ? payload.email.trim().toLowerCase() : '';
    if (!email || !this.allowedUsers.has(email)) {
      return { ok: false, reason: 'user_not_allowed' };
    }

    return { ok: true, email };
  }
}
