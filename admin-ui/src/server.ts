import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { pathToFileURL } from 'node:url';
import {
  ADMIN_AUTH_MODES,
  CloudflareAccessVerifier,
  SESSION_COOKIE_NAME,
  SESSION_TTL_SEC,
  constantTimeEqualSha256,
  createSessionCookieValue,
  ipMatchesCidrs,
  isLoopbackHost,
  parseCidr,
  parseCookieHeader,
  verifySessionCookieValue,
  type AdminAuthMode,
  type ParsedCidr,
} from './auth.ts';
import { renderAdminHtml, renderLoginHtml } from './html.ts';

export interface AdminUiConfig {
  authMode: AdminAuthMode;
  listenHost: string;
  listenPort: number;
  allowContainerBind?: boolean;
  controlPlaneUrl: string;
  adminSecret: string;
  proxyHost: string;
  proxyPort: number;
  // local-bearer
  uiPassword?: string;
  sessionSecretKey?: Buffer;
  loginMaxFailures?: number;
  loginLockoutSec?: number;
  // tailscale-header
  ownerLogin?: string;
  // forward-auth-header & container-bind trusted peer CIDRs
  authHeader?: string;
  allowedUsers?: string[];
  trustedProxyCidrs?: string[];
  // cloudflare-access
  cfAccessTeamDomain?: string;
  cfAccessAud?: string;
  // injectable dependencies for testing
  fetchImpl?: typeof fetch;
  nowSecFn?: () => number;
}

const MAX_BODY_BYTES = 128 * 1024;
const UPSTREAM_TIMEOUT_MS = 15_000;
const DEFAULT_LOGIN_MAX_FAILURES = 5;
const DEFAULT_LOGIN_LOCKOUT_SEC = 60;
const HSTS_HEADER = 'max-age=31536000; includeSubDomains';
const DEFAULT_LOOPBACK_CIDRS: readonly ParsedCidr[] = [
  parseCidr('127.0.0.1/32'),
  parseCidr('::1/128'),
];
const DEFAULT_CONTAINER_BRIDGE_CIDRS: readonly ParsedCidr[] = [
  parseCidr('127.0.0.1/32'),
  parseCidr('::1/128'),
  parseCidr('172.16.0.0/12'),
  parseCidr('192.168.0.0/16'),
  parseCidr('10.0.0.0/8'),
];

function baseHeaders(extra?: Record<string, string>): Record<string, string> {
  return {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Strict-Transport-Security': HSTS_HEADER,
    ...(extra ?? {}),
  };
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  payload: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const body = JSON.stringify(payload);
  res.writeHead(
    status,
    baseHeaders({
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': String(Buffer.byteLength(body, 'utf8')),
      ...(extraHeaders ?? {}),
    }),
  );
  res.end(body);
}

/**
 * Opens a secret file atomically with O_NOFOLLOW (rejecting symlinks and closing the
 * stat/open TOCTOU race), validates regular-file & 0600/0400 permissions on the open fd,
 * and reads its trimmed contents.
 */
export function readSecretFileStrict(filePath: string, minLen: number, label: string): string {
  const lst = fs.lstatSync(filePath);
  if (lst.isSymbolicLink()) {
    throw new Error(`${label} path must not be a symlink: ${filePath}`);
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`${label} path is not a regular file: ${filePath}`);
    }
    const inRunSecrets = filePath.startsWith('/run/secrets/');
    if (process.platform !== 'win32' && !inRunSecrets) {
      const mode = st.mode & 0o777;
      if ((mode & 0o077) !== 0) {
        throw new Error(
          `${label} file ${filePath} has insecure mode 0${mode.toString(8)} (expected 0600 or 0400)`,
        );
      }
    }
    const secret = fs.readFileSync(fd, 'utf8').trim();
    if (secret.length < minLen) {
      throw new Error(`${label} file ${filePath} is empty or shorter than ${minLen} chars`);
    }
    return secret;
  } finally {
    fs.closeSync(fd);
  }
}

function parseAllowedUsers(raw: string | undefined): string[] {
  if (!raw) return [];
  return [...new Set(raw.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean))];
}

function parseCsvList(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw.split(',').map((s) => s.trim()).filter(Boolean);
}

function parseBoolEnv(raw: string | undefined): boolean {
  const v = (raw ?? '').trim().toLowerCase();
  return v === '1' || v === 'true';
}

export function loadConfigFromEnv(
  env: Record<string, string | undefined> = process.env,
): AdminUiConfig {
  const modeRaw = (env['KAZE_ADMIN_AUTH_MODE'] || 'local-bearer').trim().toLowerCase();
  if (!(ADMIN_AUTH_MODES as readonly string[]).includes(modeRaw)) {
    throw new Error(
      `Invalid KAZE_ADMIN_AUTH_MODE "${modeRaw}" (expected one of: ${ADMIN_AUTH_MODES.join(', ')})`,
    );
  }
  const authMode = modeRaw as AdminAuthMode;

  const listenRaw = (env['KAZE_ADMIN_LISTEN'] || '127.0.0.1:9155').trim();
  const lastColon = listenRaw.lastIndexOf(':');
  if (lastColon <= 0) {
    throw new Error(`Invalid KAZE_ADMIN_LISTEN: ${listenRaw}`);
  }
  const listenHost = listenRaw.slice(0, lastColon).replace(/^\[|\]$/g, '');
  const listenPort = Number.parseInt(listenRaw.slice(lastColon + 1), 10);
  if (!Number.isInteger(listenPort) || listenPort < 0 || listenPort > 65535) {
    throw new Error(`Invalid KAZE_ADMIN_LISTEN port: ${listenRaw}`);
  }

  const allowContainerBind = parseBoolEnv(env['KAZE_ADMIN_ALLOW_CONTAINER_BIND']);
  const trustedProxyCidrs = parseCsvList(env['KAZE_ADMIN_TRUSTED_PROXY_CIDRS']);
  for (const cidr of trustedProxyCidrs) {
    parseCidr(cidr);
  }

  const controlPlaneUrl = (env['KAZE_CONTROL_PLANE_URL'] || 'https://kaze-api.example.invalid')
    .trim()
    .replace(/\/+$/, '');

  const secretFile = (env['KAZE_ADMIN_SECRET_FILE'] || '').trim();
  const adminSecret = secretFile
    ? readSecretFileStrict(secretFile, 16, 'Admin secret')
    : (env['KAZE_ADMIN_SECRET'] || '').trim();
  if (adminSecret.length < 16) {
    throw new Error('KAZE_ADMIN_SECRET_FILE or KAZE_ADMIN_SECRET (>=16 chars) is required');
  }

  const proxyHost = (env['KAZE_PROXY_HOST'] || 'kaze.example.invalid').trim();
  const proxyPort = Number.parseInt(env['KAZE_PROXY_PORT'] || '8443', 10) || 8443;

  const cfg: AdminUiConfig = {
    authMode,
    listenHost,
    listenPort,
    allowContainerBind,
    trustedProxyCidrs: trustedProxyCidrs.length > 0 ? trustedProxyCidrs : undefined,
    controlPlaneUrl,
    adminSecret,
    proxyHost,
    proxyPort,
  };

  if (authMode === 'local-bearer') {
    if (!isLoopbackHost(listenHost) && !allowContainerBind) {
      throw new Error(
        `KAZE_ADMIN_AUTH_MODE=local-bearer refuses non-loopback KAZE_ADMIN_LISTEN host: ${listenHost} (set KAZE_ADMIN_ALLOW_CONTAINER_BIND=1 only behind a host 127.0.0.1 Docker publish)`,
      );
    }
    const pwFile = (env['KAZE_ADMIN_UI_PASSWORD_FILE'] || '').trim();
    if (!pwFile) {
      throw new Error(
        'KAZE_ADMIN_UI_PASSWORD_FILE is required when KAZE_ADMIN_AUTH_MODE=local-bearer (mode 0600/0400, >=24 chars)',
      );
    }
    const uiPassword = readSecretFileStrict(pwFile, 24, 'Admin UI password');
    if (constantTimeEqualSha256(uiPassword, adminSecret)) {
      throw new Error('KAZE_ADMIN_UI_PASSWORD_FILE must be distinct from KAZE_ADMIN_SECRET');
    }
    cfg.uiPassword = uiPassword;
  } else if (authMode === 'tailscale-header') {
    if (!isLoopbackHost(listenHost) && !allowContainerBind) {
      throw new Error(
        `KAZE_ADMIN_AUTH_MODE=tailscale-header refuses non-loopback KAZE_ADMIN_LISTEN host: ${listenHost} (set KAZE_ADMIN_ALLOW_CONTAINER_BIND=1 only behind a host 127.0.0.1 Docker publish)`,
      );
    }
    const ownerLogin = (env['KAZE_ADMIN_OWNER_LOGIN'] || '').trim().toLowerCase();
    if (!ownerLogin) {
      throw new Error('KAZE_ADMIN_OWNER_LOGIN is required when KAZE_ADMIN_AUTH_MODE=tailscale-header');
    }
    cfg.ownerLogin = ownerLogin;
  } else if (authMode === 'forward-auth-header') {
    const authHeader = (env['KAZE_ADMIN_AUTH_HEADER'] || '').trim();
    if (!authHeader || !/^[A-Za-z0-9-]+$/.test(authHeader)) {
      throw new Error(
        'KAZE_ADMIN_AUTH_HEADER (valid HTTP header name, e.g. Remote-User) is required when KAZE_ADMIN_AUTH_MODE=forward-auth-header',
      );
    }
    const allowedUsers = parseAllowedUsers(env['KAZE_ADMIN_ALLOWED_USERS']);
    if (allowedUsers.length === 0) {
      throw new Error(
        'KAZE_ADMIN_ALLOWED_USERS (comma-separated) is required when KAZE_ADMIN_AUTH_MODE=forward-auth-header',
      );
    }
    if (!isLoopbackHost(listenHost) && trustedProxyCidrs.length === 0) {
      throw new Error(
        'KAZE_ADMIN_TRUSTED_PROXY_CIDRS is required when KAZE_ADMIN_AUTH_MODE=forward-auth-header binds to a non-loopback host',
      );
    }
    cfg.authHeader = authHeader;
    cfg.allowedUsers = allowedUsers;
  } else if (authMode === 'cloudflare-access') {
    const teamDomain = (env['KAZE_CF_ACCESS_TEAM_DOMAIN'] || '').trim();
    const aud = (env['KAZE_CF_ACCESS_AUD'] || '').trim();
    const allowedUsers = parseAllowedUsers(env['KAZE_ADMIN_ALLOWED_USERS']);
    if (!teamDomain) {
      throw new Error(
        'KAZE_CF_ACCESS_TEAM_DOMAIN is required when KAZE_ADMIN_AUTH_MODE=cloudflare-access',
      );
    }
    if (!aud) {
      throw new Error('KAZE_CF_ACCESS_AUD is required when KAZE_ADMIN_AUTH_MODE=cloudflare-access');
    }
    if (allowedUsers.length === 0) {
      throw new Error(
        'KAZE_ADMIN_ALLOWED_USERS is required when KAZE_ADMIN_AUTH_MODE=cloudflare-access',
      );
    }
    cfg.cfAccessTeamDomain = teamDomain;
    cfg.cfAccessAud = aud;
    cfg.allowedUsers = allowedUsers;
  }

  return cfg;
}

function getHeaderSingle(req: http.IncomingMessage, name: string): string {
  const v = req.headers[name.toLowerCase()];
  if (Array.isArray(v)) return (v[0] ?? '').trim();
  return typeof v === 'string' ? v.trim() : '';
}

function readRequestBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.byteLength;
      if (total > MAX_BODY_BYTES) {
        reject(new Error('body_too_large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function mapAdminApiPath(pathname: string, method: string): string | null {
  if (method === 'GET' && pathname === '/api/admin/status') return '/internal/admin/status';
  if ((method === 'GET' || method === 'POST') && pathname === '/api/admin/callers') {
    return '/internal/admin/callers';
  }
  const callerMatch = /^\/api\/admin\/callers\/([a-z0-9]{4,32})$/.exec(pathname);
  if ((method === 'PATCH' || method === 'DELETE') && callerMatch) {
    return `/internal/admin/callers/${callerMatch[1]!}`;
  }
  if (method === 'GET' && pathname === '/api/admin/leases') return '/internal/admin/leases';
  const leaseMatch = /^\/api\/admin\/leases\/([A-Za-z0-9_-]{4,64})$/.exec(pathname);
  if (method === 'DELETE' && leaseMatch) {
    return `/internal/admin/leases/${leaseMatch[1]!}`;
  }
  if (method === 'PUT' && pathname === '/api/admin/kill-switch') return '/internal/admin/kill-switch';
  if (method === 'GET' && pathname === '/api/admin/audit') return '/internal/admin/audit';
  if (method === 'GET' && pathname === '/api/admin/traffic') return '/internal/admin/traffic';
  return null;
}

function enforceCsrfAndContentType(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  method: string,
  hostHeader: string,
  trustForwardedHeaders: boolean,
): boolean {
  const secFetchSite = getHeaderSingle(req, 'Sec-Fetch-Site').toLowerCase();
  if (secFetchSite !== 'same-origin') {
    sendJson(res, 403, {
      error: {
        code: 'csrf_rejected',
        message: 'Sec-Fetch-Site must be same-origin',
      },
    });
    return false;
  }

  const origin = getHeaderSingle(req, 'Origin');
  const forwardedProto = trustForwardedHeaders
    ? getHeaderSingle(req, 'X-Forwarded-Proto').toLowerCase()
    : '';
  const forwardedHostRaw = trustForwardedHeaders
    ? getHeaderSingle(req, 'X-Forwarded-Host')
    : '';
  const forwardedHost = forwardedHostRaw ? forwardedHostRaw.split(',')[0]!.trim() : '';

  const allowedOrigins = new Set<string>();
  const candidates = trustForwardedHeaders ? [forwardedHost, hostHeader] : [hostHeader];
  for (const candidateHost of candidates) {
    if (!candidateHost) continue;
    const normalizedHttpsHost = candidateHost.replace(/:443$/i, '');
    allowedOrigins.add(`https://${candidateHost}`);
    allowedOrigins.add(`https://${normalizedHttpsHost}`);
    const hostnameOnly = candidateHost.startsWith('[')
      ? candidateHost.slice(1, candidateHost.indexOf(']'))
      : (candidateHost.split(':')[0] ?? '');
    if (forwardedProto !== 'https' && isLoopbackHost(hostnameOnly)) {
      allowedOrigins.add(`http://${candidateHost}`);
    }
  }
  if (!origin || !allowedOrigins.has(origin)) {
    sendJson(res, 403, {
      error: {
        code: 'csrf_rejected',
        message: 'Origin mismatch',
      },
    });
    return false;
  }

  if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
    const ct = getHeaderSingle(req, 'Content-Type').toLowerCase();
    if (ct !== 'application/json' && !ct.startsWith('application/json;')) {
      sendJson(res, 415, {
        error: {
          code: 'unsupported_media_type',
          message: 'Content-Type must be application/json',
        },
      });
      return false;
    }
  }

  return true;
}

function buildHtmlCsp(nonce: string): string {
  return [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ');
}

export function createAdminUiHandler(cfg: AdminUiConfig): http.RequestListener {
  const fetchFn = cfg.fetchImpl ?? globalThis.fetch;
  const nowSecFn = cfg.nowSecFn ?? (() => Math.floor(Date.now() / 1000));
  const allowContainerBind = cfg.allowContainerBind === true;

  // Validate mode invariants even when cfg is constructed programmatically
  if (cfg.authMode === 'local-bearer') {
    if (!isLoopbackHost(cfg.listenHost) && !allowContainerBind) {
      throw new Error(`local-bearer refuses non-loopback host: ${cfg.listenHost}`);
    }
    if (!cfg.uiPassword || cfg.uiPassword.length < 24) {
      throw new Error('local-bearer requires uiPassword (>=24 chars)');
    }
    if (constantTimeEqualSha256(cfg.uiPassword, cfg.adminSecret)) {
      throw new Error('local-bearer uiPassword must be distinct from adminSecret');
    }
  } else if (cfg.authMode === 'tailscale-header') {
    if (!isLoopbackHost(cfg.listenHost) && !allowContainerBind) {
      throw new Error(`tailscale-header refuses non-loopback host: ${cfg.listenHost}`);
    }
    if (!cfg.ownerLogin || !cfg.ownerLogin.trim()) {
      throw new Error('tailscale-header requires ownerLogin');
    }
  } else if (cfg.authMode === 'forward-auth-header') {
    if (!cfg.authHeader || !/^[A-Za-z0-9-]+$/.test(cfg.authHeader)) {
      throw new Error('forward-auth-header requires a valid authHeader');
    }
    if (!cfg.allowedUsers || cfg.allowedUsers.length === 0) {
      throw new Error('forward-auth-header requires allowedUsers');
    }
    if (!isLoopbackHost(cfg.listenHost) && (!cfg.trustedProxyCidrs || cfg.trustedProxyCidrs.length === 0)) {
      throw new Error('forward-auth-header non-loopback bind requires trustedProxyCidrs');
    }
  } else if (cfg.authMode === 'cloudflare-access') {
    if (!cfg.cfAccessTeamDomain || !cfg.cfAccessAud || !cfg.allowedUsers || cfg.allowedUsers.length === 0) {
      throw new Error('cloudflare-access requires cfAccessTeamDomain, cfAccessAud, and allowedUsers');
    }
  }

  const sessionKey = cfg.sessionSecretKey ?? crypto.randomBytes(32);
  const expectedOwner = (cfg.ownerLogin ?? '').trim().toLowerCase();
  const allowedUsersSet = new Set((cfg.allowedUsers ?? []).map((u) => u.trim().toLowerCase()).filter(Boolean));
  const trustedCidrs: readonly ParsedCidr[] =
    cfg.trustedProxyCidrs && cfg.trustedProxyCidrs.length > 0
      ? cfg.trustedProxyCidrs.map(parseCidr)
      : allowContainerBind
        ? DEFAULT_CONTAINER_BRIDGE_CIDRS
        : DEFAULT_LOOPBACK_CIDRS;
  const cfVerifier =
    cfg.authMode === 'cloudflare-access'
      ? new CloudflareAccessVerifier({
          teamDomain: cfg.cfAccessTeamDomain!,
          aud: cfg.cfAccessAud!,
          allowedUsers: allowedUsersSet,
          fetchImpl: fetchFn,
          nowSecFn,
        })
      : null;

  // Lightweight per-process brute-force throttle for POST /api/auth/login (F-07)
  const loginMaxFailures = Math.max(1, cfg.loginMaxFailures ?? DEFAULT_LOGIN_MAX_FAILURES);
  const loginLockoutSec = Math.max(1, cfg.loginLockoutSec ?? DEFAULT_LOGIN_LOCKOUT_SEC);
  let consecutiveLoginFailures = 0;
  let loginLockedUntilSec = 0;

  function isTrustedPeer(req: http.IncomingMessage): boolean {
    const remoteAddr = req.socket?.remoteAddress ?? '';
    return Boolean(remoteAddr && ipMatchesCidrs(remoteAddr, trustedCidrs));
  }

  async function authenticateRequest(
    req: http.IncomingMessage,
  ): Promise<{ ok: true; actor: string } | { ok: false; status: number; message: string }> {
    if (cfg.authMode === 'local-bearer') {
      if (!isTrustedPeer(req)) {
        return { ok: false, status: 403, message: 'Untrusted peer address' };
      }
      // 1. Check Authorization: Bearer <password>
      const authHdr = getHeaderSingle(req, 'Authorization');
      if (authHdr.startsWith('Bearer ')) {
        const candidate = authHdr.slice(7).trim();
        if (candidate && constantTimeEqualSha256(candidate, cfg.uiPassword!)) {
          return { ok: true, actor: 'local-admin' };
        }
        return { ok: false, status: 401, message: 'Invalid credentials' };
      }
      // 2. Check signed HMAC session cookie
      const cookies = parseCookieHeader(getHeaderSingle(req, 'Cookie'));
      const sess = cookies.get(SESSION_COOKIE_NAME);
      if (sess && verifySessionCookieValue(sess, sessionKey, nowSecFn())) {
        return { ok: true, actor: 'local-admin' };
      }
      return { ok: false, status: 401, message: 'Authentication required' };
    }

    if (cfg.authMode === 'tailscale-header') {
      if (!isTrustedPeer(req)) {
        return { ok: false, status: 403, message: 'Untrusted peer address' };
      }
      const tsUser = getHeaderSingle(req, 'Tailscale-User-Login').toLowerCase();
      if (!expectedOwner || !tsUser || tsUser !== expectedOwner) {
        return { ok: false, status: 403, message: 'Tailnet owner identity required' };
      }
      return { ok: true, actor: tsUser };
    }

    if (cfg.authMode === 'forward-auth-header') {
      if (!isTrustedPeer(req)) {
        return { ok: false, status: 403, message: 'Untrusted proxy peer' };
      }
      const user = getHeaderSingle(req, cfg.authHeader!).toLowerCase();
      if (!user || !allowedUsersSet.has(user)) {
        return { ok: false, status: 403, message: 'Authorized user identity required' };
      }
      return { ok: true, actor: user };
    }

    // cloudflare-access
    let jwt = getHeaderSingle(req, 'Cf-Access-Jwt-Assertion');
    if (!jwt) {
      const cookies = parseCookieHeader(getHeaderSingle(req, 'Cookie'));
      jwt = cookies.get('CF_Authorization') ?? '';
    }
    if (!jwt) {
      return { ok: false, status: 403, message: 'Cloudflare Access JWT required' };
    }
    const verified = await cfVerifier!.verify(jwt);
    if (!verified.ok) {
      return { ok: false, status: 403, message: 'Cloudflare Access verification failed' };
    }
    return { ok: true, actor: verified.email };
  }

  return async (req: http.IncomingMessage, res: http.ServerResponse) => {
    const method = (req.method ?? 'GET').toUpperCase();
    const hostHeader = getHeaderSingle(req, 'host') || `${cfg.listenHost}:${cfg.listenPort}`;

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url ?? '/', `http://${hostHeader}`);
    } catch {
      sendJson(res, 400, { error: { code: 'bad_request', message: 'Invalid URL' } });
      return;
    }

    const pathname = parsedUrl.pathname;

    // Local health probe (no secrets, no upstream data)
    if (method === 'GET' && pathname === '/healthz') {
      sendJson(res, 200, { ok: true });
      return;
    }

    // F-15: Only trust X-Forwarded-Host/X-Forwarded-Proto from trusted proxy peers
    const trustForwarded = isTrustedPeer(req);

    // Local-bearer login & logout routes
    if (cfg.authMode === 'local-bearer' && method === 'POST' && pathname === '/api/auth/login') {
      if (!isTrustedPeer(req)) {
        sendJson(res, 403, { error: { code: 'forbidden', message: 'Untrusted peer address' } });
        return;
      }
      if (!enforceCsrfAndContentType(req, res, method, hostHeader, trustForwarded)) return;

      const nowSec = nowSecFn();
      if (nowSec < loginLockedUntilSec) {
        const retryAfter = Math.max(1, loginLockedUntilSec - nowSec);
        sendJson(
          res,
          429,
          { error: { code: 'too_many_requests', message: 'Too many failed login attempts; try again later' } },
          { 'Retry-After': String(retryAfter) },
        );
        return;
      }

      let raw: string;
      try {
        raw = await readRequestBody(req);
      } catch {
        sendJson(res, 413, { error: { code: 'body_too_large', message: 'Request body too large' } });
        return;
      }
      let parsed: { password?: unknown };
      try {
        parsed = JSON.parse(raw) as { password?: unknown };
      } catch {
        sendJson(res, 400, { error: { code: 'invalid_json', message: 'Request body must be valid JSON' } });
        return;
      }
      const candidate = typeof parsed.password === 'string' ? parsed.password : '';
      if (!candidate || !constantTimeEqualSha256(candidate, cfg.uiPassword!)) {
        consecutiveLoginFailures += 1;
        if (consecutiveLoginFailures >= loginMaxFailures) {
          const exponent = Math.min(consecutiveLoginFailures - loginMaxFailures, 4);
          loginLockedUntilSec = nowSec + loginLockoutSec * (1 << exponent);
        }
        sendJson(res, 401, { error: { code: 'unauthorized', message: 'Invalid password' } });
        return;
      }

      consecutiveLoginFailures = 0;
      loginLockedUntilSec = 0;

      const cookieVal = createSessionCookieValue(sessionKey, nowSec);
      const isHttps =
        trustForwarded && getHeaderSingle(req, 'X-Forwarded-Proto').toLowerCase() === 'https';
      const cookieParts = [
        `${SESSION_COOKIE_NAME}=${cookieVal}`,
        'HttpOnly',
        'SameSite=Strict',
        'Path=/',
        `Max-Age=${SESSION_TTL_SEC}`,
      ];
      if (isHttps) cookieParts.push('Secure');
      sendJson(res, 200, { ok: true }, { 'Set-Cookie': cookieParts.join('; ') });
      return;
    }

    if (cfg.authMode === 'local-bearer' && method === 'POST' && pathname === '/api/auth/logout') {
      if (!enforceCsrfAndContentType(req, res, method, hostHeader, trustForwarded)) return;
      const isHttps =
        trustForwarded && getHeaderSingle(req, 'X-Forwarded-Proto').toLowerCase() === 'https';
      const cookieParts = [
        `${SESSION_COOKIE_NAME}=`,
        'HttpOnly',
        'SameSite=Strict',
        'Path=/',
        'Max-Age=0',
      ];
      if (isHttps) cookieParts.push('Secure');
      sendJson(res, 200, { ok: true }, { 'Set-Cookie': cookieParts.join('; ') });
      return;
    }

    const isHtmlRoute =
      method === 'GET' && (pathname === '/' || pathname === '/admin' || pathname === '/admin/');

    const authResult = await authenticateRequest(req);
    if (!authResult.ok) {
      if (cfg.authMode === 'local-bearer' && isHtmlRoute && authResult.status === 401) {
        const nonce = crypto.randomBytes(16).toString('base64');
        const html = renderLoginHtml({
          nonce,
          proxyHost: cfg.proxyHost,
          proxyPort: cfg.proxyPort,
        });
        res.writeHead(
          200,
          baseHeaders({
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Security-Policy': buildHtmlCsp(nonce),
            'Content-Length': String(Buffer.byteLength(html, 'utf8')),
          }),
        );
        res.end(html);
        return;
      }
      sendJson(res, authResult.status, {
        error: {
          code: authResult.status === 401 ? 'unauthorized' : 'forbidden',
          message: authResult.message,
        },
      });
      return;
    }

    // Serve Admin UI HTML with fresh per-request cryptographic nonce CSP (zero 'unsafe-inline')
    if (isHtmlRoute) {
      const nonce = crypto.randomBytes(16).toString('base64');
      const html = renderAdminHtml({
        nonce,
        actor: authResult.actor,
        authMode: cfg.authMode,
        proxyHost: cfg.proxyHost,
        proxyPort: cfg.proxyPort,
      });

      res.writeHead(
        200,
        baseHeaders({
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': buildHtmlCsp(nonce),
          'Content-Length': String(Buffer.byteLength(html, 'utf8')),
        }),
      );
      res.end(html);
      return;
    }

    // Admin API proxy routes (/api/admin/* -> Worker /internal/admin/*)
    const upstreamPath = mapAdminApiPath(pathname, method);
    if (!upstreamPath) {
      sendJson(res, 404, { error: { code: 'not_found', message: 'Not found' } });
      return;
    }

    // Strict CSRF + Content-Type checks on ALL mutating routes
    const isMutating =
      method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';
    if (isMutating && !enforceCsrfAndContentType(req, res, method, hostHeader, trustForwarded)) {
      return;
    }

    let rawBody: string | undefined;
    if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
      try {
        rawBody = await readRequestBody(req);
      } catch (err) {
        const msg =
          err instanceof Error && err.message === 'body_too_large'
            ? 'Request body too large'
            : 'Failed to read request body';
        sendJson(res, 413, { error: { code: 'body_too_large', message: msg } });
        return;
      }
    }

    const upstreamUrl = `${cfg.controlPlaneUrl}${upstreamPath}${parsedUrl.search}`;
    const upstreamHeaders: Record<string, string> = {
      Authorization: `Bearer ${cfg.adminSecret}`,
      'X-Kaze-Admin-Actor': authResult.actor,
      Accept: 'application/json',
    };
    if (rawBody !== undefined) {
      upstreamHeaders['Content-Type'] = 'application/json';
    }

    try {
      const upstreamRes = await fetchFn(upstreamUrl, {
        method,
        headers: upstreamHeaders,
        body: rawBody,
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
      });
      const text = await upstreamRes.text();
      res.writeHead(
        upstreamRes.status,
        baseHeaders({
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': String(Buffer.byteLength(text, 'utf8')),
        }),
      );
      res.end(text);
    } catch {
      sendJson(res, 502, {
        error: {
          code: 'upstream_error',
          message: 'Failed to reach control plane',
        },
      });
    }
  };
}

export function startAdminUiServer(cfg: AdminUiConfig): Promise<http.Server> {
  return new Promise((resolve, reject) => {
    const server = http.createServer(createAdminUiHandler(cfg));
    server.on('error', reject);
    server.listen(cfg.listenPort, cfg.listenHost, () => {
      resolve(server);
    });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  const cfg = loadConfigFromEnv();
  const srv = await startAdminUiServer(cfg);
  const addr = srv.address();
  const port = addr && typeof addr !== 'string' ? addr.port : cfg.listenPort;
  process.stdout.write(
    `kaze-admin-ui (${cfg.authMode}) listening on http://${cfg.listenHost}:${port}\n`,
  );
}
