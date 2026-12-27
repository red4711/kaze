import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createAdminUiHandler, loadConfigFromEnv, type AdminUiConfig } from '../src/server.ts';

interface CapturedUpstream {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | null;
}

const TEST_ADMIN_SECRET = 'synthetic-admin-secret-for-unit-tests-0123456789';
const TEST_UI_PASSWORD = 'synthetic-local-ui-password-different-from-admin-987654321';

function createMockFetch(calls: CapturedUpstream[], extraRoutes?: (url: string) => Response | null): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input.toString();
    if (extraRoutes) {
      const special = extraRoutes(url);
      if (special) return special;
    }
    const hdrs: Record<string, string> = {};
    if (init?.headers && typeof init.headers === 'object' && !Array.isArray(init.headers)) {
      for (const [k, v] of Object.entries(init.headers as Record<string, string>)) {
        hdrs[k.toLowerCase()] = v;
      }
    }
    calls.push({
      url,
      method: init?.method ?? 'GET',
      headers: hdrs,
      body: typeof init?.body === 'string' ? init.body : null,
    });
    if (url.includes('/internal/admin/traffic')) {
      return new Response(
        JSON.stringify({
          events: [
            {
              id: 1,
              ts: 1766780000,
              event: 'allow_connect',
              caller_id: 'clr1',
              lease_id: 'les1',
              target_host: 'api.example.invalid',
              target_port: 443,
              verdict: 'allow',
              bytes_in: 0,
              bytes_out: 0,
              detail: 'ok',
            },
          ],
          summary_24h: { total_allows: 1, total_denies: 0, bytes_in: 100, bytes_out: 200, top_hosts: [] },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;
}

async function createTestServer(overrides: Partial<AdminUiConfig> = {}, extraRoutes?: (url: string) => Response | null) {
  const calls: CapturedUpstream[] = [];
  const cfg: AdminUiConfig = {
    authMode: 'tailscale-header',
    listenHost: '127.0.0.1',
    listenPort: 0,
    controlPlaneUrl: 'https://kaze-api.example.invalid',
    adminSecret: TEST_ADMIN_SECRET,
    ownerLogin: 'owner@example.invalid',
    proxyHost: 'kaze.example.invalid',
    proxyPort: 8443,
    fetchImpl: createMockFetch(calls, extraRoutes),
    ...overrides,
  };

  const srv = http.createServer(createAdminUiHandler(cfg));
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
  const addr = srv.address();
  assert.ok(addr && typeof addr !== 'string');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const host = `127.0.0.1:${addr.port}`;

  return {
    baseUrl,
    host,
    secret: cfg.adminSecret,
    calls,
    close: () => new Promise<void>((resolve) => srv.close(() => resolve())),
  };
}

function signTestJwt(opts: {
  alg: 'RS256' | 'ES256';
  kid: string;
  privateKey: crypto.KeyObject;
  payload: Record<string, unknown>;
}): string {
  const hdr = Buffer.from(JSON.stringify({ alg: opts.alg, typ: 'JWT', kid: opts.kid })).toString('base64url');
  const body = Buffer.from(JSON.stringify(opts.payload)).toString('base64url');
  const input = Buffer.from(`${hdr}.${body}`, 'utf8');
  const sig =
    opts.alg === 'RS256'
      ? crypto.sign('sha256', input, opts.privateKey)
      : crypto.sign('sha256', input, { key: opts.privateKey, dsaEncoding: 'ieee-p1363' });
  return `${hdr}.${body}.${sig.toString('base64url')}`;
}

test('tailscale-header mode: owner enforcement, nonce CSP (zero unsafe-inline), neutral HTML, no secret leak', async () => {
  const ctx = await createTestServer({ authMode: 'tailscale-header' });
  try {
    const noUser = await fetch(`${ctx.baseUrl}/`);
    assert.equal(noUser.status, 403);

    const wrongUser = await fetch(`${ctx.baseUrl}/`, {
      headers: { 'Tailscale-User-Login': 'intruder@example.invalid' },
    });
    assert.equal(wrongUser.status, 403);

    const ok1 = await fetch(`${ctx.baseUrl}/`, {
      headers: { 'Tailscale-User-Login': 'OWNER@example.invalid' },
    });
    assert.equal(ok1.status, 200);
    const csp1 = ok1.headers.get('Content-Security-Policy') ?? '';
    assert.match(csp1, /script-src 'nonce-[A-Za-z0-9+/=]+'/);
    assert.match(csp1, /style-src 'nonce-[A-Za-z0-9+/=]+'/);
    assert.doesNotMatch(csp1, /unsafe-inline/);
    assert.equal(ok1.headers.get('Strict-Transport-Security'), 'max-age=31536000; includeSubDomains');
    const html1 = await ok1.text();
    assert.match(html1, /<title>kaze Admin<\/title>/);
    assert.match(html1, /Auth: Tailscale/);
    assert.match(html1, /Traffic &amp; Denies/);
    assert.match(html1, /<select id="filterCaller">/);
    assert.match(html1, /<input id="filterLease"/);
    assert.match(html1, /<select id="filterLeaseSelect">/);
    assert.match(html1, /<input id="filterHost"/);
    assert.match(html1, /id="clearTrafficFiltersBtn"/);
    assert.match(html1, /handler\.observer/);
    assert.doesNotMatch(html1, /style="/);
    assert.doesNotMatch(html1, /\bon(?:click|change|input|submit|keydown)=/i);
    assert.ok(!html1.includes(ctx.secret), 'ADMIN_SECRET MUST NEVER appear in HTML');

    const backdropIdx = html1.indexOf('.modal-backdrop {');
    const hiddenIdx = html1.indexOf('.hidden, [hidden] { display: none !important; }');
    assert.ok(backdropIdx > 0 && hiddenIdx > backdropIdx, '.hidden rule must come after .modal-backdrop');
    assert.match(html1, /id="tokenModal" class="modal-backdrop hidden" hidden/);

    const ok2 = await fetch(`${ctx.baseUrl}/`, {
      headers: { 'Tailscale-User-Login': 'owner@example.invalid' },
    });
    const csp2 = ok2.headers.get('Content-Security-Policy') ?? '';
    assert.notEqual(csp1, csp2, 'Each request must generate a fresh CSP nonce');
  } finally {
    await ctx.close();
  }
});

test('CSRF (Sec-Fetch-Site + Origin) and Content-Type enforcement on mutating routes', async () => {
  const ctx = await createTestServer({ authMode: 'tailscale-header' });
  try {
    const owner = { 'Tailscale-User-Login': 'owner@example.invalid' };

    const rCross = await fetch(`${ctx.baseUrl}/api/admin/kill-switch`, {
      method: 'PUT',
      headers: {
        ...owner,
        'Sec-Fetch-Site': 'cross-site',
        Origin: `https://${ctx.host}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ enabled: true }),
    });
    assert.equal(rCross.status, 403);

    const rSameSite = await fetch(`${ctx.baseUrl}/api/admin/kill-switch`, {
      method: 'PUT',
      headers: {
        ...owner,
        'Sec-Fetch-Site': 'same-site',
        Origin: `https://${ctx.host}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ enabled: true }),
    });
    assert.equal(rSameSite.status, 403);

    const rBadOrigin = await fetch(`${ctx.baseUrl}/api/admin/kill-switch`, {
      method: 'PUT',
      headers: {
        ...owner,
        'Sec-Fetch-Site': 'same-origin',
        Origin: 'https://evil.example.invalid',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ enabled: true }),
    });
    assert.equal(rBadOrigin.status, 403);

    const rBadCt = await fetch(`${ctx.baseUrl}/api/admin/kill-switch`, {
      method: 'PUT',
      headers: {
        ...owner,
        'Sec-Fetch-Site': 'same-origin',
        Origin: `https://${ctx.host}`,
        'Content-Type': 'text/plain',
      },
      body: JSON.stringify({ enabled: true }),
    });
    assert.equal(rBadCt.status, 415);

    const rOk = await fetch(`${ctx.baseUrl}/api/admin/kill-switch`, {
      method: 'PUT',
      headers: {
        ...owner,
        'Sec-Fetch-Site': 'same-origin',
        Origin: `https://${ctx.host}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ enabled: true }),
    });
    assert.equal(rOk.status, 200);
    assert.equal(ctx.calls.length, 1);
    assert.equal(ctx.calls[0]!.url, 'https://kaze-api.example.invalid/internal/admin/kill-switch');
    assert.equal(ctx.calls[0]!.headers['authorization'], `Bearer ${ctx.secret}`);
    assert.equal(ctx.calls[0]!.headers['x-kaze-admin-actor'], 'owner@example.invalid');

    const rMagicDns = await fetch(`${ctx.baseUrl}/api/admin/kill-switch`, {
      method: 'PUT',
      headers: {
        ...owner,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Host': 'kaze.example.invalid',
        'Sec-Fetch-Site': 'same-origin',
        Origin: 'https://kaze.example.invalid',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(rMagicDns.status, 200);

    const rDowngrade = await fetch(`${ctx.baseUrl}/api/admin/kill-switch`, {
      method: 'PUT',
      headers: {
        ...owner,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Host': 'kaze.example.invalid',
        'Sec-Fetch-Site': 'same-origin',
        Origin: 'http://kaze.example.invalid',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(rDowngrade.status, 403);

    const rTraffic = await fetch(
      `${ctx.baseUrl}/api/admin/traffic?limit=500&caller_id=clr1&lease_id=les1&verdict=allow&host=api.example`,
      { headers: owner },
    );
    assert.equal(rTraffic.status, 200);
    const tJson = (await rTraffic.json()) as { events: Array<{ target_host: string }> };
    assert.equal(tJson.events[0]!.target_host, 'api.example.invalid');
    assert.equal(
      ctx.calls[2]!.url,
      'https://kaze-api.example.invalid/internal/admin/traffic?limit=500&caller_id=clr1&lease_id=les1&verdict=allow&host=api.example',
    );
  } finally {
    await ctx.close();
  }
});

test('local-bearer mode: login form with nonce CSP, signed HttpOnly cookie, Bearer header, logout, expiry', async () => {
  let fakeNow = 1766780000;
  const ctx = await createTestServer({
    authMode: 'local-bearer',
    uiPassword: TEST_UI_PASSWORD,
    ownerLogin: undefined,
    nowSecFn: () => fakeNow,
  });
  try {
    // Unauthenticated API -> 401
    const unauthApi = await fetch(`${ctx.baseUrl}/api/admin/status`);
    assert.equal(unauthApi.status, 401);

    // Unauthenticated GET / -> 200 login page with nonce CSP and zero unsafe-inline
    const loginPage = await fetch(`${ctx.baseUrl}/`);
    assert.equal(loginPage.status, 200);
    const loginCsp = loginPage.headers.get('Content-Security-Policy') ?? '';
    assert.match(loginCsp, /script-src 'nonce-[A-Za-z0-9+/=]+'/);
    assert.doesNotMatch(loginCsp, /unsafe-inline/);
    const loginHtml = await loginPage.text();
    assert.match(loginHtml, /Local Session Login/);
    assert.doesNotMatch(loginHtml, /style="/);
    assert.ok(!loginHtml.includes(TEST_UI_PASSWORD));
    assert.ok(!loginHtml.includes(TEST_ADMIN_SECRET));

    // Wrong password -> 401
    const badLogin = await fetch(`${ctx.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Sec-Fetch-Site': 'same-origin',
        Origin: ctx.baseUrl,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ password: 'wrong-password-12345678901234567890' }),
    });
    assert.equal(badLogin.status, 401);

    // Valid login sets HttpOnly SameSite=Strict Path=/ cookie
    const okLogin = await fetch(`${ctx.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Sec-Fetch-Site': 'same-origin',
        Origin: ctx.baseUrl,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ password: TEST_UI_PASSWORD }),
    });
    assert.equal(okLogin.status, 200);
    const setCookie = okLogin.headers.get('Set-Cookie') ?? '';
    assert.match(setCookie, /^kaze_admin_session=/);
    assert.match(setCookie, /HttpOnly/);
    assert.match(setCookie, /SameSite=Strict/);
    assert.match(setCookie, /Path=\//);
    const cookiePair = setCookie.split(';')[0]!;

    // Cookie authenticates both HTML (shows Auth: Local + Sign Out) and API
    const authedHtml = await fetch(`${ctx.baseUrl}/`, {
      headers: { Cookie: cookiePair },
    });
    assert.equal(authedHtml.status, 200);
    const html = await authedHtml.text();
    assert.match(html, /Auth: Local/);
    assert.match(html, /id="logoutBtn"/);

    const authedApi = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { Cookie: cookiePair },
    });
    assert.equal(authedApi.status, 200);
    assert.equal(ctx.calls[0]!.headers['x-kaze-admin-actor'], 'local-admin');
    assert.equal(ctx.calls[0]!.headers['authorization'], `Bearer ${ctx.secret}`);

    // Tampered cookie -> 401
    const tamperedApi = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { Cookie: `${cookiePair}tampered` },
    });
    assert.equal(tamperedApi.status, 401);

    // Loopback Authorization: Bearer works too
    const bearerApi = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { Authorization: `Bearer ${TEST_UI_PASSWORD}` },
    });
    assert.equal(bearerApi.status, 200);

    // Wrong Bearer -> 401
    const badBearer = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { Authorization: 'Bearer not-valid' },
    });
    assert.equal(badBearer.status, 401);

    // Cookie expires after 12h
    fakeNow += 12 * 3600 + 5;
    const expiredApi = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { Cookie: cookiePair },
    });
    assert.equal(expiredApi.status, 401);

    // Logout clears cookie
    const logoutRes = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: {
        'Sec-Fetch-Site': 'same-origin',
        Origin: ctx.baseUrl,
        'Content-Type': 'application/json',
      },
      body: '{}',
    });
    assert.equal(logoutRes.status, 200);
    assert.match(logoutRes.headers.get('Set-Cookie') ?? '', /Max-Age=0/);
  } finally {
    await ctx.close();
  }
});

test('forward-auth-header mode: configurable header, allowlist, and trustedProxyCidrs check', async () => {
  // 1. Trusted loopback peer matches default loopback CIDR
  const ctx = await createTestServer({
    authMode: 'forward-auth-header',
    ownerLogin: undefined,
    authHeader: 'Remote-User',
    allowedUsers: ['alice@example.invalid', 'bob@example.invalid'],
    trustedProxyCidrs: ['127.0.0.0/8'],
  });
  try {
    const missing = await fetch(`${ctx.baseUrl}/api/admin/status`);
    assert.equal(missing.status, 403);

    const wrong = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { 'Remote-User': 'mallory@example.invalid' },
    });
    assert.equal(wrong.status, 403);

    const ok = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { 'Remote-User': 'Alice@example.invalid' },
    });
    assert.equal(ok.status, 200);
    assert.equal(ctx.calls[0]!.headers['x-kaze-admin-actor'], 'alice@example.invalid');

    const htmlRes = await fetch(`${ctx.baseUrl}/`, {
      headers: { 'Remote-User': 'bob@example.invalid' },
    });
    assert.equal(htmlRes.status, 200);
    assert.match(await htmlRes.text(), /Auth: Forward Auth/);
  } finally {
    await ctx.close();
  }

  // 2. Peer outside trustedProxyCidrs MUST be rejected even with valid header
  const untrusted = await createTestServer({
    authMode: 'forward-auth-header',
    ownerLogin: undefined,
    authHeader: 'Remote-User',
    allowedUsers: ['alice@example.invalid'],
    trustedProxyCidrs: ['192.0.2.0/24'],
  });
  try {
    const denied = await fetch(`${untrusted.baseUrl}/api/admin/status`, {
      headers: { 'Remote-User': 'alice@example.invalid' },
    });
    assert.equal(denied.status, 403);
  } finally {
    await untrusted.close();
  }
});

test('cloudflare-access mode: RS256 + ES256 JWKS verification, aud/exp/nbf/email, and fail-closed on JWKS error', async () => {
  const rsaPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const rsaJwk = { ...rsaPair.publicKey.export({ format: 'jwk' }), kid: 'rsa-1', alg: 'RS256', use: 'sig' };
  const ecJwk = { ...ecPair.publicKey.export({ format: 'jwk' }), kid: 'ec-1', alg: 'ES256', use: 'sig' };

  const teamDomain = 'demo-team.example.invalid';
  const aud = 'cf-access-aud-synthetic-123456';
  const nowSec = 1766780000;
  let jwksFailing = false;

  const ctx = await createTestServer(
    {
      authMode: 'cloudflare-access',
      ownerLogin: undefined,
      cfAccessTeamDomain: teamDomain,
      cfAccessAud: aud,
      allowedUsers: ['admin@example.invalid'],
      nowSecFn: () => nowSec,
    },
    (url) => {
      if (url === `https://${teamDomain}/cdn-cgi/access/certs`) {
        if (jwksFailing) {
          return new Response('upstream unavailable', { status: 503 });
        }
        return new Response(JSON.stringify({ keys: [rsaJwk, ecJwk] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return null;
    },
  );

  try {
    // Missing JWT -> 403
    const noJwt = await fetch(`${ctx.baseUrl}/api/admin/status`);
    assert.equal(noJwt.status, 403);

    // Valid RS256 JWT -> 200
    const rsaJwt = signTestJwt({
      alg: 'RS256',
      kid: 'rsa-1',
      privateKey: rsaPair.privateKey,
      payload: {
        iss: `https://${teamDomain}`,
        aud: [aud],
        exp: nowSec + 600,
        nbf: nowSec - 10,
        email: 'admin@example.invalid',
      },
    });
    const okRsa = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { 'Cf-Access-Jwt-Assertion': rsaJwt },
    });
    assert.equal(okRsa.status, 200);
    assert.equal(ctx.calls[0]!.headers['x-kaze-admin-actor'], 'admin@example.invalid');

    // Valid ES256 JWT -> 200 & shows Auth: CF Access
    const ecJwt = signTestJwt({
      alg: 'ES256',
      kid: 'ec-1',
      privateKey: ecPair.privateKey,
      payload: {
        iss: `https://${teamDomain}`,
        aud,
        exp: nowSec + 600,
        email: 'admin@example.invalid',
      },
    });
    const okEcHtml = await fetch(`${ctx.baseUrl}/`, {
      headers: { 'Cf-Access-Jwt-Assertion': ecJwt },
    });
    assert.equal(okEcHtml.status, 200);
    assert.match(await okEcHtml.text(), /Auth: CF Access/);

    // Expired JWT -> 403
    const expiredJwt = signTestJwt({
      alg: 'RS256',
      kid: 'rsa-1',
      privateKey: rsaPair.privateKey,
      payload: {
        iss: `https://${teamDomain}`,
        aud: [aud],
        exp: nowSec - 5,
        email: 'admin@example.invalid',
      },
    });
    const rExpired = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { 'Cf-Access-Jwt-Assertion': expiredJwt },
    });
    assert.equal(rExpired.status, 403);

    // Future nbf -> 403
    const futureNbfJwt = signTestJwt({
      alg: 'RS256',
      kid: 'rsa-1',
      privateKey: rsaPair.privateKey,
      payload: {
        iss: `https://${teamDomain}`,
        aud: [aud],
        exp: nowSec + 600,
        nbf: nowSec + 120,
        email: 'admin@example.invalid',
      },
    });
    const rNbf = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { 'Cf-Access-Jwt-Assertion': futureNbfJwt },
    });
    assert.equal(rNbf.status, 403);

    // Wrong aud -> 403
    const badAudJwt = signTestJwt({
      alg: 'RS256',
      kid: 'rsa-1',
      privateKey: rsaPair.privateKey,
      payload: {
        iss: `https://${teamDomain}`,
        aud: ['other-aud'],
        exp: nowSec + 600,
        email: 'admin@example.invalid',
      },
    });
    const rAud = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { 'Cf-Access-Jwt-Assertion': badAudJwt },
    });
    assert.equal(rAud.status, 403);

    // Unauthorized email -> 403
    const badEmailJwt = signTestJwt({
      alg: 'RS256',
      kid: 'rsa-1',
      privateKey: rsaPair.privateKey,
      payload: {
        iss: `https://${teamDomain}`,
        aud: [aud],
        exp: nowSec + 600,
        email: 'other@example.invalid',
      },
    });
    const rEmail = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { 'Cf-Access-Jwt-Assertion': badEmailJwt },
    });
    assert.equal(rEmail.status, 403);

    // F-05: Missing iss -> 403
    const missingIssJwt = signTestJwt({
      alg: 'RS256',
      kid: 'rsa-1',
      privateKey: rsaPair.privateKey,
      payload: {
        aud: [aud],
        exp: nowSec + 600,
        email: 'admin@example.invalid',
      },
    });
    const rMissingIss = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { 'Cf-Access-Jwt-Assertion': missingIssJwt },
    });
    assert.equal(rMissingIss.status, 403);

    // F-05: Non-string iss -> 403
    const nonStringIssJwt = signTestJwt({
      alg: 'RS256',
      kid: 'rsa-1',
      privateKey: rsaPair.privateKey,
      payload: {
        iss: 12345,
        aud: [aud],
        exp: nowSec + 600,
        email: 'admin@example.invalid',
      },
    });
    const rNonStringIss = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { 'Cf-Access-Jwt-Assertion': nonStringIssJwt },
    });
    assert.equal(rNonStringIss.status, 403);

    // F-05: Wrong iss -> 403
    const wrongIssJwt = signTestJwt({
      alg: 'RS256',
      kid: 'rsa-1',
      privateKey: rsaPair.privateKey,
      payload: {
        iss: 'https://other-team.example.invalid',
        aud: [aud],
        exp: nowSec + 600,
        email: 'admin@example.invalid',
      },
    });
    const rWrongIss = await fetch(`${ctx.baseUrl}/api/admin/status`, {
      headers: { 'Cf-Access-Jwt-Assertion': wrongIssJwt },
    });
    assert.equal(rWrongIss.status, 403);
  } finally {
    await ctx.close();
  }

  // Fail-closed when JWKS endpoint returns 503 (fresh uncached server)
  jwksFailing = true;
  const failCtx = await createTestServer(
    {
      authMode: 'cloudflare-access',
      ownerLogin: undefined,
      cfAccessTeamDomain: teamDomain,
      cfAccessAud: aud,
      allowedUsers: ['admin@example.invalid'],
      nowSecFn: () => nowSec,
    },
    (url) => {
      if (url === `https://${teamDomain}/cdn-cgi/access/certs`) {
        return new Response('unavailable', { status: 503 });
      }
      return null;
    },
  );
  try {
    const validJwt = signTestJwt({
      alg: 'RS256',
      kid: 'rsa-1',
      privateKey: rsaPair.privateKey,
      payload: {
        iss: `https://${teamDomain}`,
        aud: [aud],
        exp: nowSec + 600,
        email: 'admin@example.invalid',
      },
    });
    const rFail = await fetch(`${failCtx.baseUrl}/api/admin/status`, {
      headers: { 'Cf-Access-Jwt-Assertion': validJwt },
    });
    assert.equal(rFail.status, 403);
  } finally {
    await failCtx.close();
  }
});

test('loadConfigFromEnv: enforces bind invariants, file permissions, password length & distinctness', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kaze-admin-cfg-'));
  try {
    const pwGood = path.join(tmpDir, 'ui.pw');
    fs.writeFileSync(pwGood, `${TEST_UI_PASSWORD}\n`, { mode: 0o600 });

    const pwBadPerm = path.join(tmpDir, 'ui-world.pw');
    fs.writeFileSync(pwBadPerm, `${TEST_UI_PASSWORD}\n`, { mode: 0o644 });
    fs.chmodSync(pwBadPerm, 0o644);

    const pwShort = path.join(tmpDir, 'ui-short.pw');
    fs.writeFileSync(pwShort, 'too-short-pw\n', { mode: 0o600 });

    const pwSameAsAdmin = path.join(tmpDir, 'ui-same.pw');
    fs.writeFileSync(pwSameAsAdmin, `${TEST_ADMIN_SECRET}\n`, { mode: 0o600 });

    // Default mode is local-bearer
    const cfgDefault = loadConfigFromEnv({
      KAZE_ADMIN_SECRET: TEST_ADMIN_SECRET,
      KAZE_ADMIN_UI_PASSWORD_FILE: pwGood,
    });
    assert.equal(cfgDefault.authMode, 'local-bearer');
    assert.equal(cfgDefault.uiPassword, TEST_UI_PASSWORD);

    // local-bearer rejects non-loopback bind
    assert.throws(
      () =>
        loadConfigFromEnv({
          KAZE_ADMIN_AUTH_MODE: 'local-bearer',
          KAZE_ADMIN_LISTEN: '0.0.0.0:9155',
          KAZE_ADMIN_SECRET: TEST_ADMIN_SECRET,
          KAZE_ADMIN_UI_PASSWORD_FILE: pwGood,
        }),
      /refuses non-loopback/i,
    );

    // local-bearer rejects insecure permissions (0644)
    assert.throws(
      () =>
        loadConfigFromEnv({
          KAZE_ADMIN_AUTH_MODE: 'local-bearer',
          KAZE_ADMIN_SECRET: TEST_ADMIN_SECRET,
          KAZE_ADMIN_UI_PASSWORD_FILE: pwBadPerm,
        }),
      /insecure mode/i,
    );

    // local-bearer rejects <24 char password
    assert.throws(
      () =>
        loadConfigFromEnv({
          KAZE_ADMIN_AUTH_MODE: 'local-bearer',
          KAZE_ADMIN_SECRET: TEST_ADMIN_SECRET,
          KAZE_ADMIN_UI_PASSWORD_FILE: pwShort,
        }),
      /shorter than 24/i,
    );

    // local-bearer rejects password equal to ADMIN_SECRET
    assert.throws(
      () =>
        loadConfigFromEnv({
          KAZE_ADMIN_AUTH_MODE: 'local-bearer',
          KAZE_ADMIN_SECRET: TEST_ADMIN_SECRET,
          KAZE_ADMIN_UI_PASSWORD_FILE: pwSameAsAdmin,
        }),
      /distinct from KAZE_ADMIN_SECRET/i,
    );

    // tailscale-header rejects non-loopback bind
    assert.throws(
      () =>
        loadConfigFromEnv({
          KAZE_ADMIN_AUTH_MODE: 'tailscale-header',
          KAZE_ADMIN_LISTEN: '0.0.0.0:9155',
          KAZE_ADMIN_SECRET: TEST_ADMIN_SECRET,
          KAZE_ADMIN_OWNER_LOGIN: 'owner@example.invalid',
        }),
      /refuses non-loopback/i,
    );

    // forward-auth-header rejects non-loopback without trusted CIDRs
    assert.throws(
      () =>
        loadConfigFromEnv({
          KAZE_ADMIN_AUTH_MODE: 'forward-auth-header',
          KAZE_ADMIN_LISTEN: '0.0.0.0:9155',
          KAZE_ADMIN_SECRET: TEST_ADMIN_SECRET,
          KAZE_ADMIN_AUTH_HEADER: 'Remote-User',
          KAZE_ADMIN_ALLOWED_USERS: 'alice@example.invalid',
        }),
      /KAZE_ADMIN_TRUSTED_PROXY_CIDRS/i,
    );

    // forward-auth-header accepts non-loopback WITH valid trusted CIDRs
    const cfgFwd = loadConfigFromEnv({
      KAZE_ADMIN_AUTH_MODE: 'forward-auth-header',
      KAZE_ADMIN_LISTEN: '0.0.0.0:9155',
      KAZE_ADMIN_SECRET: TEST_ADMIN_SECRET,
      KAZE_ADMIN_AUTH_HEADER: 'Remote-User',
      KAZE_ADMIN_ALLOWED_USERS: 'alice@example.invalid',
      KAZE_ADMIN_TRUSTED_PROXY_CIDRS: '192.0.2.0/24',
    });
    assert.equal(cfgFwd.authMode, 'forward-auth-header');
    assert.deepEqual(cfgFwd.trustedProxyCidrs, ['192.0.2.0/24']);

    // F-01: local-bearer and tailscale-header allow 0.0.0.0 ONLY with explicit KAZE_ADMIN_ALLOW_CONTAINER_BIND=1
    const cfgContainerLocal = loadConfigFromEnv({
      KAZE_ADMIN_AUTH_MODE: 'local-bearer',
      KAZE_ADMIN_LISTEN: '0.0.0.0:9155',
      KAZE_ADMIN_ALLOW_CONTAINER_BIND: '1',
      KAZE_ADMIN_SECRET: TEST_ADMIN_SECRET,
      KAZE_ADMIN_UI_PASSWORD_FILE: pwGood,
    });
    assert.equal(cfgContainerLocal.allowContainerBind, true);
    assert.equal(cfgContainerLocal.listenHost, '0.0.0.0');

    const cfgContainerTs = loadConfigFromEnv({
      KAZE_ADMIN_AUTH_MODE: 'tailscale-header',
      KAZE_ADMIN_LISTEN: '0.0.0.0:9155',
      KAZE_ADMIN_ALLOW_CONTAINER_BIND: '1',
      KAZE_ADMIN_SECRET: TEST_ADMIN_SECRET,
      KAZE_ADMIN_OWNER_LOGIN: 'owner@example.invalid',
    });
    assert.equal(cfgContainerTs.allowContainerBind, true);

    // F-09: symlink to a 0600 secret file MUST be rejected
    const pwSymlink = path.join(tmpDir, 'ui-link.pw');
    fs.symlinkSync(pwGood, pwSymlink);
    assert.throws(
      () =>
        loadConfigFromEnv({
          KAZE_ADMIN_AUTH_MODE: 'local-bearer',
          KAZE_ADMIN_SECRET: TEST_ADMIN_SECRET,
          KAZE_ADMIN_UI_PASSWORD_FILE: pwSymlink,
        }),
      /symlink/i,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('F-07: local-bearer login brute-force throttle locks after max failures and resets on success', async () => {
  let fakeNow = 1766780000;
  const ctx = await createTestServer({
    authMode: 'local-bearer',
    uiPassword: TEST_UI_PASSWORD,
    ownerLogin: undefined,
    loginMaxFailures: 3,
    loginLockoutSec: 30,
    nowSecFn: () => fakeNow,
  });
  try {
    const loginHeaders = {
      'Sec-Fetch-Site': 'same-origin',
      Origin: ctx.baseUrl,
      'Content-Type': 'application/json',
    };
    for (let i = 0; i < 3; i++) {
      const r = await fetch(`${ctx.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: loginHeaders,
        body: JSON.stringify({ password: 'wrong-password-12345678901234567890' }),
      });
      assert.equal(r.status, 401);
    }

    // 4th attempt during lockout -> 429 with Retry-After even with valid password
    const locked = await fetch(`${ctx.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: loginHeaders,
      body: JSON.stringify({ password: TEST_UI_PASSWORD }),
    });
    assert.equal(locked.status, 429);
    assert.equal(locked.headers.get('Retry-After'), '30');

    // After lockout expires, valid password succeeds and resets counter
    fakeNow += 31;
    const ok = await fetch(`${ctx.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: loginHeaders,
      body: JSON.stringify({ password: TEST_UI_PASSWORD }),
    });
    assert.equal(ok.status, 200);
  } finally {
    await ctx.close();
  }
});

test('F-15: X-Forwarded-Host is ignored when peer is outside trustedProxyCidrs', async () => {
  const rsaPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsaJwk = { ...rsaPair.publicKey.export({ format: 'jwk' }), kid: 'rsa-1', alg: 'RS256', use: 'sig' };
  const teamDomain = 'demo-team.example.invalid';
  const aud = 'cf-access-aud-synthetic-123456';
  const nowSec = 1766780000;

  const ctx = await createTestServer(
    {
      authMode: 'cloudflare-access',
      ownerLogin: undefined,
      cfAccessTeamDomain: teamDomain,
      cfAccessAud: aud,
      allowedUsers: ['admin@example.invalid'],
      trustedProxyCidrs: ['192.0.2.0/24'], // 127.0.0.1 is NOT trusted here
      nowSecFn: () => nowSec,
    },
    (url) => {
      if (url === `https://${teamDomain}/cdn-cgi/access/certs`) {
        return new Response(JSON.stringify({ keys: [rsaJwk] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return null;
    },
  );
  try {
    const jwt = signTestJwt({
      alg: 'RS256',
      kid: 'rsa-1',
      privateKey: rsaPair.privateKey,
      payload: {
        iss: `https://${teamDomain}`,
        aud: [aud],
        exp: nowSec + 600,
        email: 'admin@example.invalid',
      },
    });
    // Untrusted peer spoofing X-Forwarded-Host MUST be rejected (403 Origin mismatch)
    const spoofed = await fetch(`${ctx.baseUrl}/api/admin/kill-switch`, {
      method: 'PUT',
      headers: {
        'Cf-Access-Jwt-Assertion': jwt,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Host': 'spoofed.example.invalid',
        'Sec-Fetch-Site': 'same-origin',
        Origin: 'https://spoofed.example.invalid',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(spoofed.status, 403);
  } finally {
    await ctx.close();
  }
});
