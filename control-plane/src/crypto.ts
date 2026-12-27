import { AppError, type LeasePayload } from './types.ts';

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

// ASN.1 PKCS#8 header wrapping a 32-byte raw Ed25519 private seed (RFC 8410)
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

// ASN.1 SPKI header wrapping a 32-byte raw Ed25519 public key (RFC 8410)
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
  0x70, 0x03, 0x21, 0x00,
]);

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64DecodeFlexible(input: string): Uint8Array<ArrayBuffer> {
  const cleaned = input.trim().replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (cleaned.length % 4)) % 4;
  const padded = cleaned + '='.repeat(padLen);
  const binary = atob(padded);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function hexEncode(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

export function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  let diff = a.length ^ b.length;
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function constantTimeEqualString(a: string, b: string): boolean {
  return constantTimeEqualBytes(TEXT_ENCODER.encode(a), TEXT_ENCODER.encode(b));
}

/**
 * Compares two strings by SHA-256 hashing both first so the comparison
 * always runs over fixed 32-byte digests with zero length timing leak.
 */
export async function constantTimeEqualSha256(a: string, b: string): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest('SHA-256', TEXT_ENCODER.encode(a)),
    crypto.subtle.digest('SHA-256', TEXT_ENCODER.encode(b)),
  ]);
  return constantTimeEqualBytes(new Uint8Array(hashA), new Uint8Array(hashB));
}

export function randomBytes(len: number): Uint8Array {
  const buf = new Uint8Array(len);
  crypto.getRandomValues(buf);
  return buf;
}

export function generateCallerToken(): { callerId: string; secret: string; token: string } {
  const callerId = hexEncode(randomBytes(4)); // 8 hex chars
  const secret = base64UrlEncode(randomBytes(32)); // 43 base64url chars
  return {
    callerId,
    secret,
    token: `kz_${callerId}.${secret}`,
  };
}

export function parseCallerToken(token: string): { callerId: string; secret: string } | null {
  if (!token.startsWith('kz_')) return null;
  const rest = token.slice(3);
  const dot = rest.indexOf('.');
  if (dot <= 0 || dot === rest.length - 1) return null;
  const callerId = rest.slice(0, dot);
  const secret = rest.slice(dot + 1);
  if (!/^[a-z0-9]{8}$/.test(callerId)) return null;
  if (!/^[A-Za-z0-9_-]{24,128}$/.test(secret)) return null;
  return { callerId, secret };
}

export async function hashCallerSecret(
  masterPepper: string,
  callerId: string,
  secret: string,
): Promise<string> {
  if (!masterPepper || masterPepper.length < 16) {
    throw new AppError('INTERNAL', 'misconfigured_pepper', 'Server secret configuration invalid', 500);
  }
  const ikm = await crypto.subtle.importKey(
    'raw',
    TEXT_ENCODER.encode(masterPepper),
    'HKDF',
    false,
    ['deriveKey'],
  );
  const hmacKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: TEXT_ENCODER.encode('kaze-caller-v1'),
      info: TEXT_ENCODER.encode(callerId),
    },
    ikm,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign'],
  );
  const mac = await crypto.subtle.sign('HMAC', hmacKey, TEXT_ENCODER.encode(secret));
  return hexEncode(new Uint8Array(mac));
}

export async function verifyCallerSecret(
  masterPepper: string,
  callerId: string,
  secret: string,
  expectedHashHex: string,
): Promise<boolean> {
  const computed = await hashCallerSecret(masterPepper, callerId, secret);
  return constantTimeEqualString(computed, expectedHashHex);
}

export function generateLeaseId(): string {
  // 9 random bytes => 12 unpadded base64url chars ([A-Za-z0-9_-])
  return base64UrlEncode(randomBytes(9));
}

export async function importEd25519PrivateKey(keyB64: string): Promise<CryptoKey> {
  if (!keyB64 || !keyB64.trim()) {
    throw new AppError('INTERNAL', 'missing_signing_key', 'Signing key not configured', 500);
  }
  const raw = base64DecodeFlexible(keyB64);
  let pkcs8: Uint8Array<ArrayBuffer>;
  if (raw.length === 32) {
    pkcs8 = new Uint8Array(new ArrayBuffer(ED25519_PKCS8_PREFIX.length + 32));
    pkcs8.set(ED25519_PKCS8_PREFIX, 0);
    pkcs8.set(raw, ED25519_PKCS8_PREFIX.length);
  } else if (raw.length === 48) {
    pkcs8 = raw;
  } else {
    throw new AppError(
      'INTERNAL',
      'invalid_signing_key',
      `Unsupported Ed25519 private key length: ${raw.length}`,
      500,
    );
  }
  return crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign']);
}

export async function importEd25519PublicKey(keyB64: string): Promise<CryptoKey> {
  const raw = base64DecodeFlexible(keyB64);
  let spki: Uint8Array<ArrayBuffer>;
  if (raw.length === 32) {
    spki = new Uint8Array(new ArrayBuffer(ED25519_SPKI_PREFIX.length + 32));
    spki.set(ED25519_SPKI_PREFIX, 0);
    spki.set(raw, ED25519_SPKI_PREFIX.length);
  } else if (raw.length === 44) {
    spki = raw;
  } else {
    throw new AppError('VALIDATION', 'invalid_public_key', `Unsupported Ed25519 public key length: ${raw.length}`, 400);
  }
  return crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
}

export async function signLeaseCredential(
  privateKeyB64: string,
  payload: LeasePayload,
): Promise<{ username: string; password: string }> {
  const key = await importEd25519PrivateKey(privateKeyB64);
  const compactJson = JSON.stringify({
    lid: payload.lid,
    cid: payload.cid,
    iat: payload.iat,
    exp: payload.exp,
    p80: payload.p80,
    dom: payload.dom,
  });
  const payloadB64 = base64UrlEncode(TEXT_ENCODER.encode(compactJson));
  const signingInput = TEXT_ENCODER.encode(`v1.${payloadB64}`);
  const sigBuf = await crypto.subtle.sign({ name: 'Ed25519' }, key, signingInput);
  const sigB64 = base64UrlEncode(new Uint8Array(sigBuf));
  return {
    username: `l_${payload.lid}`,
    password: `v1.${payloadB64}.${sigB64}`,
  };
}

export async function verifyLeaseCredential(
  publicKeyB64: string,
  username: string,
  password: string,
  nowSec: number,
): Promise<{ ok: true; payload: LeasePayload } | { ok: false; reason: string }> {
  const parts = password.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') {
    return { ok: false, reason: 'malformed_token' };
  }
  const payloadB64 = parts[1]!;
  const sigB64 = parts[2]!;
  let sigBytes: Uint8Array<ArrayBuffer>;
  let payloadBytes: Uint8Array<ArrayBuffer>;
  try {
    sigBytes = base64DecodeFlexible(sigB64);
    payloadBytes = base64DecodeFlexible(payloadB64);
  } catch {
    return { ok: false, reason: 'invalid_base64' };
  }
  if (sigBytes.length !== 64) {
    return { ok: false, reason: 'invalid_signature_length' };
  }
  const pubKey = await importEd25519PublicKey(publicKeyB64);
  const valid = await crypto.subtle.verify(
    { name: 'Ed25519' },
    pubKey,
    sigBytes,
    TEXT_ENCODER.encode(`v1.${payloadB64}`),
  );
  if (!valid) {
    return { ok: false, reason: 'invalid_signature' };
  }
  let parsed: LeasePayload;
  try {
    parsed = JSON.parse(TEXT_DECODER.decode(payloadBytes)) as LeasePayload;
  } catch {
    return { ok: false, reason: 'invalid_payload_json' };
  }
  if (username !== `l_${parsed.lid}`) {
    return { ok: false, reason: 'username_mismatch' };
  }
  if (nowSec >= parsed.exp) {
    return { ok: false, reason: 'expired' };
  }
  return { ok: true, payload: parsed };
}
