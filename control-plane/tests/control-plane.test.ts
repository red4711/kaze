import assert from 'node:assert/strict';
import test from 'node:test';
import { verifyLeaseCredential } from '../src/crypto.ts';
import { createWorkerHandler } from '../src/index.ts';
import { createTestEnv } from './helpers.ts';

function jsonReq(
  url: string,
  method: string,
  headers: Record<string, string>,
  body?: unknown,
): Request {
  return new Request(url, {
    method,
    headers: {
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...headers,
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}

test('F-01, F-02, F-08, F-11, F-12, F-13: public surface hygiene, path normalization, HSTS & uniform 404/401', async () => {
  const now = 1766780000;
  const { env } = await createTestEnv();
  const handle = createWorkerHandler({ nowSec: () => now });
  const adminHeaders = { Authorization: `Bearer ${env.ADMIN_SECRET}` };

  // F-13: minimal /healthz + F-08 HSTS
  const hRes = await handle(new Request('https://kaze-api.example.invalid/healthz'), env);
  assert.equal(hRes.status, 200);
  assert.equal(hRes.headers.get('Strict-Transport-Security'), 'max-age=31536000; includeSubDomains');
  const hJson = (await hRes.json()) as Record<string, unknown>;
  assert.deepEqual(hJson, { ok: true });

  // F-01: unauthenticated /llms.txt and /openapi.json MUST return uniform 404 with zero path echo
  for (const p of ['/llms.txt', '/openapi.json', '/', '/nonexistent']) {
    const res = await handle(new Request(`https://kaze-api.example.invalid${p}`), env);
    assert.equal(res.status, 404, `Expected 404 on unauth ${p}`);
    assert.equal(res.headers.get('Strict-Transport-Security'), 'max-age=31536000; includeSubDomains');
    const body = (await res.json()) as { error: { code: string; message: string } };
    assert.deepEqual(body, { error: { code: 'not_found', message: 'Not found' } });
  }

  // F-02 & F-11: retired public /admin + /api/v1/admin/* + all path-normalization variants -> uniform 404
  const forbiddenPaths = [
    '/admin',
    '/admin/',
    '//admin',
    '/ADMIN',
    '/%61dmin',
    '/api/v1/admin/callers',
    '/api/v1/admin%2fcallers',
    '/api/v1/leases/../admin/callers',
    '/internal/admin%2fcallers',
    '/internal/admin/callers', // unauthenticated
    '/internal/sync',          // unauthenticated
    '/internal/events',        // unauthenticated
    '/.well-known/cloudflare-access-protected-resource/admin',
  ];
  for (const p of forbiddenPaths) {
    const res = await handle(new Request(`https://kaze-api.example.invalid${p}`), env);
    assert.equal(res.status, 404, `Expected uniform 404 on ${p}`);
    const body = (await res.json()) as { error: { code: string; message: string } };
    assert.deepEqual(body, { error: { code: 'not_found', message: 'Not found' } });
  }

  // Create caller to test authenticated /llms.txt and /openapi.json (F-01)
  const createRes = await handle(
    jsonReq('https://kaze-api.example.invalid/internal/admin/callers', 'POST', adminHeaders, {
      name: 'disc-caller',
    }),
    env,
  );
  assert.equal(createRes.status, 201);
  const { api_token } = (await createRes.json()) as { api_token: string };
  const callerHeaders = { Authorization: `Bearer ${api_token}` };

  const oaRes = await handle(
    new Request('https://kaze-api.example.invalid/openapi.json', { headers: callerHeaders }),
    env,
  );
  assert.equal(oaRes.status, 200);
  const oaText = await oaRes.text();
  const oa = JSON.parse(oaText) as { openapi: string; paths: Record<string, unknown>; components: { securitySchemes: Record<string, unknown> } };
  assert.equal(oa.openapi, '3.1.0');
  assert.ok(oa.paths['/api/v1/leases']);
  assert.ok(oa.paths['/api/v1/leases/{leaseId}/activity']);
  assert.ok(oa.paths['/api/v1/status']);
  assert.equal(oa.paths['/api/v1/admin/callers'], undefined);
  assert.equal(oa.paths['/internal/admin/callers'], undefined);
  assert.equal(oa.components.securitySchemes['cfAccessJwt'], undefined);
  assert.doesNotMatch(oaText, /Cf-Access-Jwt-Assertion|ADMIN_SECRET|kz_<id>\.<secret>|admin\.caller/i);

  const llmsRes = await handle(
    new Request('https://kaze-api.example.invalid/llms.txt', { headers: callerHeaders }),
    env,
  );
  assert.equal(llmsRes.status, 200);
  const llms = await llmsRes.text();
  assert.match(llms, /mint_proxy_lease/);
  assert.match(llms, /get_lease_activity/);
  assert.match(llms, /proxy_url_http/);
  assert.match(llms, /:3128/);
  assert.match(llms, /<=10s/);
  assert.match(llms, /120s/);
  assert.doesNotMatch(llms, /ADMIN_SECRET|internal\/admin|Cf-Access-Jwt-Assertion|residential exit IP|kz_<id>\.<secret>/i);

  // F-12: collapse all caller auth failures (missing, bad format, bad creds, disabled) to uniform 401
  const badAuthCases: Array<Record<string, string>> = [
    {},
    { Authorization: 'Bearer bad-format' },
    { Authorization: 'Bearer kz_00000000.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' },
    { Authorization: `Bearer ${api_token.slice(0, -4)}ZZZZ` },
  ];
  for (const h of badAuthCases) {
    const r = await handle(
      new Request('https://kaze-api.example.invalid/api/v1/status', { headers: h }),
      env,
    );
    assert.equal(r.status, 401);
    const body = (await r.json()) as { error: { code: string; message: string } };
    assert.deepEqual(body, { error: { code: 'invalid_credentials', message: 'Authentication failed' } });
  }
});

test('F-02 & F-04: /internal/admin/* requires ADMIN_SECRET (rejects kz_ tokens with 404) & enforces Content-Type: application/json', async () => {
  const now = 1766780000;
  const { env } = await createTestEnv();
  const handle = createWorkerHandler({ nowSec: () => now });
  const adminHeaders = { Authorization: `Bearer ${env.ADMIN_SECRET}` };

  // Unconfigured ADMIN_SECRET fails closed with 404
  const unconfRes = await handle(
    new Request('https://kaze-api.example.invalid/internal/admin/callers', { headers: adminHeaders }),
    { ...env, ADMIN_SECRET: '' },
  );
  assert.equal(unconfRes.status, 404);

  // Create a caller
  const createRes = await handle(
    jsonReq('https://kaze-api.example.invalid/internal/admin/callers', 'POST', adminHeaders, {
      name: 'ct-caller',
    }),
    env,
  );
  assert.equal(createRes.status, 201);
  const { api_token } = (await createRes.json()) as { api_token: string };

  // Caller token on /internal/admin/* MUST return uniform 404 (never 200 or 403 oracle)
  for (const p of ['/internal/admin/callers', '/internal/admin/kill-switch', '/internal/admin/audit', '/internal/admin/traffic']) {
    const r = await handle(
      new Request(`https://kaze-api.example.invalid${p}`, {
        method: p.includes('kill-switch') ? 'PUT' : 'GET',
        headers: { Authorization: `Bearer ${api_token}` },
      }),
      env,
    );
    assert.equal(r.status, 404, `Expected 404 for caller token on ${p}`);
  }

  // F-04: non-JSON Content-Type rejected with 415 on mutating JSON endpoints
  const badCtAdmin = await handle(
    new Request('https://kaze-api.example.invalid/internal/admin/kill-switch', {
      method: 'PUT',
      headers: { ...adminHeaders, 'Content-Type': 'text/plain' },
      body: JSON.stringify({ enabled: true }),
    }),
    env,
  );
  assert.equal(badCtAdmin.status, 415);

  const badCtCaller = await handle(
    new Request('https://kaze-api.example.invalid/api/v1/leases', {
      method: 'POST',
      headers: { Authorization: `Bearer ${api_token}`, 'Content-Type': 'text/plain' },
      body: JSON.stringify({}),
    }),
    env,
  );
  assert.equal(badCtCaller.status, 415);
});

test('F-05: atomic mint quota enforces exact ceiling under Promise.all concurrency', async () => {
  const now = 1766780000;
  const { env } = await createTestEnv();
  const handle = createWorkerHandler({ nowSec: () => now });
  const adminHeaders = { Authorization: `Bearer ${env.ADMIN_SECRET}` };

  const maxActive = 3;
  const createRes = await handle(
    jsonReq('https://kaze-api.example.invalid/internal/admin/callers', 'POST', adminHeaders, {
      name: 'concurrent-caller',
      max_active_leases: maxActive,
      max_mints_per_hour: 50,
    }),
    env,
  );
  assert.equal(createRes.status, 201);
  const { api_token } = (await createRes.json()) as { api_token: string };
  const callerHeaders = { Authorization: `Bearer ${api_token}` };

  // Fire max_active_leases + 5 simultaneous mint requests
  const totalRequests = maxActive + 5;
  const responses = await Promise.all(
    Array.from({ length: totalRequests }, (_, idx) =>
      handle(
        jsonReq('https://kaze-api.example.invalid/api/v1/leases', 'POST', callerHeaders, {
          reason: `race-${idx}`,
        }),
        env,
      ),
    ),
  );

  const createdCount = responses.filter((r) => r.status === 201).length;
  const conflictCount = responses.filter((r) => r.status === 409).length;
  assert.equal(createdCount, maxActive, `Expected exactly ${maxActive} minted leases, got ${createdCount}`);
  assert.equal(conflictCount, totalRequests - maxActive);
});

test('caller lifecycle, Ed25519 lease minting, policy ceilings, dry_run, revocation, sync & traffic telemetry', async () => {
  const now = 1766780000;
  const { env, ed } = await createTestEnv();
  const handle = createWorkerHandler({ nowSec: () => now });
  const adminHeaders = { Authorization: `Bearer ${env.ADMIN_SECRET}` };

  // Create caller via dry_run first
  const dryCreate = await handle(
    jsonReq('https://kaze-api.example.invalid/internal/admin/callers', 'POST', adminHeaders, {
      name: 'agent-alpha',
      max_ttl_sec: 1800,
      max_active_leases: 2,
      max_mints_per_hour: 5,
      allow_http_80: false,
      allowed_domains: ['example.com', '*.trusted.example.invalid'],
      dry_run: true,
    }),
    env,
  );
  assert.equal(dryCreate.status, 200);
  assert.equal(((await dryCreate.json()) as { dry_run: boolean }).dry_run, true);

  // Real create caller
  const createRes = await handle(
    jsonReq('https://kaze-api.example.invalid/internal/admin/callers', 'POST', adminHeaders, {
      name: 'agent-alpha',
      default_ttl_sec: 900,
      max_ttl_sec: 1800,
      max_active_leases: 2,
      max_mints_per_hour: 5,
      allow_http_80: false,
      allowed_domains: ['example.com', '*.trusted.example.invalid'],
    }),
    env,
  );
  assert.equal(createRes.status, 201);
  const created = (await createRes.json()) as {
    api_token: string;
    caller: { caller_id: string; name: string };
  };
  assert.match(created.api_token, /^kz_[a-z0-9]{8}\.[A-Za-z0-9_-]+$/);
  const callerHeaders = { Authorization: `Bearer ${created.api_token}` };

  // Policy checks
  const overTtl = await handle(
    jsonReq('https://kaze-api.example.invalid/api/v1/leases', 'POST', callerHeaders, { ttl_seconds: 3600 }),
    env,
  );
  assert.equal(overTtl.status, 403);

  const deny80 = await handle(
    jsonReq('https://kaze-api.example.invalid/api/v1/leases', 'POST', callerHeaders, { allow_http_80: true }),
    env,
  );
  assert.equal(deny80.status, 403);

  const denyDom = await handle(
    jsonReq('https://kaze-api.example.invalid/api/v1/leases', 'POST', callerHeaders, {
      allowed_domains: ['evil.example.invalid'],
    }),
    env,
  );
  assert.equal(denyDom.status, 403);

  // Dry-run mint
  const dryMint = await handle(
    jsonReq('https://kaze-api.example.invalid/api/v1/leases', 'POST', callerHeaders, {
      ttl_seconds: 600,
      allowed_domains: ['app.trusted.example.invalid'],
      dry_run: true,
    }),
    env,
  );
  assert.equal(dryMint.status, 200);
  const dryMintBody = (await dryMint.json()) as { dry_run: boolean; proxy_url?: string };
  assert.equal(dryMintBody.dry_run, true);
  assert.equal(dryMintBody.proxy_url, undefined);

  // Mint real lease (inherits caller allowed_domains)
  const mintRes = await handle(
    jsonReq('https://kaze-api.example.invalid/api/v1/leases', 'POST', callerHeaders, {
      ttl_seconds: 900,
      reason: 'browser-session',
    }),
    env,
  );
  assert.equal(mintRes.status, 201);
  const minted = (await mintRes.json()) as {
    lease_id: string;
    proxy_url: string;
    proxy_url_http: string;
    http_port: number;
    proxy: { host: string; port: number; scheme: string; username: string; password: string };
    proxy_http: { host: string; port: number; scheme: string; username: string; password: string };
    expires_at: number;
    allowed_domains: string[];
  };
  assert.deepEqual(minted.allowed_domains, ['example.com', '*.trusted.example.invalid']);

  const parsedUrl = new URL(minted.proxy_url);
  assert.equal(parsedUrl.protocol, 'https:');
  assert.equal(parsedUrl.hostname, 'kaze.example.invalid');
  assert.equal(parsedUrl.port, '8443');
  assert.equal(parsedUrl.username, `l_${minted.lease_id}`);

  const parsedHttpUrl = new URL(minted.proxy_url_http);
  assert.equal(parsedHttpUrl.protocol, 'http:');
  assert.equal(parsedHttpUrl.hostname, 'kaze.example.invalid');
  assert.equal(parsedHttpUrl.port, '3128');
  assert.equal(parsedHttpUrl.username, parsedUrl.username);
  assert.equal(parsedHttpUrl.password, parsedUrl.password);
  assert.equal(minted.http_port, 3128);
  assert.deepEqual(minted.proxy_http, {
    host: 'kaze.example.invalid',
    port: 3128,
    scheme: 'http',
    username: parsedUrl.username,
    password: parsedUrl.password,
  });
  assert.deepEqual(minted.proxy, {
    host: 'kaze.example.invalid',
    port: 8443,
    scheme: 'https',
    username: parsedUrl.username,
    password: parsedUrl.password,
  });

  const verified = await verifyLeaseCredential(
    ed.publicKeyRawB64,
    parsedUrl.username,
    parsedUrl.password,
    now,
  );
  assert.equal(verified.ok, true);

  // Revoke lease -> bumps sync_version & appears in /internal/sync
  const revRes = await handle(
    new Request(`https://kaze-api.example.invalid/api/v1/leases/${minted.lease_id}`, {
      method: 'DELETE',
      headers: callerHeaders,
    }),
    env,
  );
  assert.equal(revRes.status, 200);
  const revBody = (await revRes.json()) as { revoked: boolean; sync_version: number };
  assert.equal(revBody.revoked, true);

  // Node sync auth: missing/wrong secret -> uniform 404
  const badSync = await handle(
    new Request('https://kaze-api.example.invalid/internal/sync?since_version=0', {
      headers: { Authorization: 'Bearer wrong-secret' },
    }),
    env,
  );
  assert.equal(badSync.status, 404);

  const syncHeaders = { Authorization: `Bearer ${env.NODE_SYNC_SECRET}` };
  const sync1 = await handle(
    new Request('https://kaze-api.example.invalid/internal/sync?since_version=0', {
      headers: syncHeaders,
    }),
    env,
  );
  assert.equal(sync1.status, 200);
  const snap1 = (await sync1.json()) as { sync_version: number; revoked_leases: string[] };
  assert.ok(snap1.revoked_leases.includes(minted.lease_id));

  const sync304 = await handle(
    new Request(`https://kaze-api.example.invalid/internal/sync?since_version=${snap1.sync_version}`, {
      headers: syncHeaders,
    }),
    env,
  );
  assert.equal(sync304.status, 304);
  assert.equal(sync304.headers.get('Strict-Transport-Security'), 'max-age=31536000; includeSubDomains');

  // Traffic events ingest (/internal/events) + secret scrubbing + /internal/admin/traffic query
  const badEventsAuth = await handle(
    jsonReq('https://kaze-api.example.invalid/internal/events', 'POST', callerHeaders, {
      events: [{ ts: now, event: 'allow_connect', target_host: 'example.com' }],
    }),
    env,
  );
  assert.equal(badEventsAuth.status, 404);

  const ingestRes = await handle(
    jsonReq('https://kaze-api.example.invalid/internal/events', 'POST', syncHeaders, {
      events: [
        {
          ts: now,
          event: 'allow_connect',
          caller_id: created.caller.caller_id,
          lease_id: minted.lease_id,
          target_host: 'api.example.invalid',
          target_port: 443,
          verdict: 'allow',
          bytes_in: 1200,
          bytes_out: 4500,
          detail: `should scrub ${created.api_token} and ${parsedUrl.password}`,
          unexpected_field: 'ignored',
        },
        {
          ts: now,
          event: 'deny_ssrf',
          caller_id: created.caller.caller_id,
          lease_id: minted.lease_id,
          target_host: '192.0.2.5',
          target_port: 443,
          resolved_ip: '192.0.2.5',
          verdict: 'deny',
          detail: 'blocked_ip_literal',
        },
      ],
    }),
    env,
  );
  assert.equal(ingestRes.status, 200);
  const ingestJson = (await ingestRes.json()) as { ok: boolean; accepted: number };
  assert.equal(ingestJson.accepted, 2);

  const trafficRes = await handle(
    new Request('https://kaze-api.example.invalid/internal/admin/traffic?limit=50', {
      headers: adminHeaders,
    }),
    env,
  );
  assert.equal(trafficRes.status, 200);
  const trafficText = await trafficRes.text();
  assert.ok(!trafficText.includes(created.api_token), 'Caller token must be scrubbed from traffic events');
  assert.ok(!trafficText.includes(parsedUrl.password), 'Lease password must be scrubbed from traffic events');
  const trafficJson = JSON.parse(trafficText) as {
    events: Array<{ event: string; target_host: string; verdict: string }>;
    summary_24h: { total_allows: number; total_denies: number; bytes_in: number; bytes_out: number };
  };
  assert.equal(trafficJson.events.length, 2);
  assert.equal(trafficJson.summary_24h.total_allows, 1);
  assert.equal(trafficJson.summary_24h.total_denies, 1);
  assert.equal(trafficJson.summary_24h.bytes_in, 1200);
  assert.equal(trafficJson.summary_24h.bytes_out, 4500);

  // Filter traffic by verdict=deny
  const denyOnlyRes = await handle(
    new Request('https://kaze-api.example.invalid/internal/admin/traffic?verdict=deny', {
      headers: adminHeaders,
    }),
    env,
  );
  const denyOnly = (await denyOnlyRes.json()) as { events: Array<{ event: string }> };
  assert.equal(denyOnly.events.length, 1);
  assert.equal(denyOnly.events[0]!.event, 'deny_ssrf');

  // Engage global kill-switch via /internal/admin/kill-switch
  const ksRes = await handle(
    jsonReq('https://kaze-api.example.invalid/internal/admin/kill-switch', 'PUT', adminHeaders, {
      enabled: true,
      reason: 'incident-drill',
    }),
    env,
  );
  assert.equal(ksRes.status, 200);

  const blockedMint = await handle(
    jsonReq('https://kaze-api.example.invalid/api/v1/leases', 'POST', callerHeaders, {}),
    env,
  );
  assert.equal(blockedMint.status, 503);
});

test('Remote MCP Streamable HTTP: initialize, tools/list (4 caller tools + honest revocation copy), tools/call', async () => {
  const now = 1766780000;
  const { env } = await createTestEnv();
  const handle = createWorkerHandler({ nowSec: () => now });
  const adminHeaders = { Authorization: `Bearer ${env.ADMIN_SECRET}` };

  const createRes = await handle(
    jsonReq('https://kaze-api.example.invalid/internal/admin/callers', 'POST', adminHeaders, {
      name: 'mcp-agent',
    }),
    env,
  );
  const { api_token } = (await createRes.json()) as { api_token: string };
  const mcpHeaders = { Authorization: `Bearer ${api_token}` };

  const listRes = await handle(
    jsonReq('https://kaze-api.example.invalid/mcp', 'POST', mcpHeaders, {
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/list',
    }),
    env,
  );
  assert.equal(listRes.status, 200);
  assert.equal(listRes.headers.get('Strict-Transport-Security'), 'max-age=31536000; includeSubDomains');
  const listJson = (await listRes.json()) as {
    result: { tools: Array<{ name: string; description: string }> };
  };
  const toolNames = listJson.result.tools.map((t) => t.name).sort();
  assert.deepEqual(toolNames, [
    'get_lease_activity',
    'get_proxy_status',
    'list_my_leases',
    'mint_proxy_lease',
    'revoke_proxy_lease',
  ]);
  const revokeTool = listJson.result.tools.find((t) => t.name === 'revoke_proxy_lease')!;
  assert.match(revokeTool.description, /<=10s/);
  assert.match(revokeTool.description, /120s/);

  const mintCall = await handle(
    jsonReq('https://kaze-api.example.invalid/mcp', 'POST', mcpHeaders, {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'mint_proxy_lease', arguments: { ttl_seconds: 300, reason: 'mcp-test' } },
    }),
    env,
  );
  const mintJson = (await mintCall.json()) as {
    result: { isError: boolean; structuredContent: { lease_id: string; proxy_url: string } };
  };
  assert.equal(mintJson.result.isError, false);
  const leaseId = mintJson.result.structuredContent.lease_id;

  const revokeCall = await handle(
    jsonReq('https://kaze-api.example.invalid/mcp', 'POST', mcpHeaders, {
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'revoke_proxy_lease', arguments: { lease_id: leaseId } },
    }),
    env,
  );
  const revokeJson = (await revokeCall.json()) as {
    result: { isError: boolean; structuredContent: { revoked: boolean } };
  };
  assert.equal(revokeJson.result.isError, false);
  assert.equal(revokeJson.result.structuredContent.revoked, true);
});

test('caller cannot revoke another caller lease (403) and admin caller revoke cascades', async () => {
  const now = 1766780000;
  const { env } = await createTestEnv();
  const handle = createWorkerHandler({ nowSec: () => now });
  const adminHeaders = { Authorization: `Bearer ${env.ADMIN_SECRET}` };

  const c1 = (await (
    await handle(
      jsonReq('https://kaze-api.example.invalid/internal/admin/callers', 'POST', adminHeaders, { name: 'caller-a' }),
      env,
    )
  ).json()) as { api_token: string; caller: { caller_id: string } };
  const c2 = (await (
    await handle(
      jsonReq('https://kaze-api.example.invalid/internal/admin/callers', 'POST', adminHeaders, { name: 'caller-b' }),
      env,
    )
  ).json()) as { api_token: string; caller: { caller_id: string } };

  const m1 = (await (
    await handle(
      jsonReq('https://kaze-api.example.invalid/api/v1/leases', 'POST', { Authorization: `Bearer ${c1.api_token}` }, {}),
      env,
    )
  ).json()) as { lease_id: string };

  const crossRevoke = await handle(
    new Request(`https://kaze-api.example.invalid/api/v1/leases/${m1.lease_id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${c2.api_token}` },
    }),
    env,
  );
  assert.equal(crossRevoke.status, 403);

  const admRev = await handle(
    new Request(`https://kaze-api.example.invalid/internal/admin/callers/${c1.caller.caller_id}`, {
      method: 'DELETE',
      headers: adminHeaders,
    }),
    env,
  );
  assert.equal(admRev.status, 200);

  // Disabled/revoked caller token gets uniform 401 invalid_credentials (F-12)
  const disabledCheck = await handle(
    new Request('https://kaze-api.example.invalid/api/v1/status', {
      headers: { Authorization: `Bearer ${c1.api_token}` },
    }),
    env,
  );
  assert.equal(disabledCheck.status, 401);
  assert.deepEqual(await disabledCheck.json(), {
    error: { code: 'invalid_credentials', message: 'Authentication failed' },
  });
});

test('GET /internal/admin/traffic: filters by caller_id, lease_id, verdict, host, limit; enriches caller_name; filters summary_24h', async () => {
  const now = 1766780000;
  const { env } = await createTestEnv();
  const handle = createWorkerHandler({ nowSec: () => now });
  const adminHeaders = { Authorization: `Bearer ${env.ADMIN_SECRET}` };
  const syncHeaders = { Authorization: `Bearer ${env.NODE_SYNC_SECRET}` };

  // Create two callers with human-readable synthetic names
  const cAlpha = (await (
    await handle(
      jsonReq('https://kaze-api.example.invalid/internal/admin/callers', 'POST', adminHeaders, {
        name: 'alpha-agent',
      }),
      env,
    )
  ).json()) as { api_token: string; caller: { caller_id: string; name: string } };

  const cBeta = (await (
    await handle(
      jsonReq('https://kaze-api.example.invalid/internal/admin/callers', 'POST', adminHeaders, {
        name: 'beta-agent',
      }),
      env,
    )
  ).json()) as { api_token: string; caller: { caller_id: string; name: string } };

  // Mint leases for both callers
  const lAlpha1 = (await (
    await handle(
      jsonReq('https://kaze-api.example.invalid/api/v1/leases', 'POST', { Authorization: `Bearer ${cAlpha.api_token}` }, { reason: 'a1' }),
      env,
    )
  ).json()) as { lease_id: string };
  const lAlpha2 = (await (
    await handle(
      jsonReq('https://kaze-api.example.invalid/api/v1/leases', 'POST', { Authorization: `Bearer ${cAlpha.api_token}` }, { reason: 'a2' }),
      env,
    )
  ).json()) as { lease_id: string };
  const lBeta1 = (await (
    await handle(
      jsonReq('https://kaze-api.example.invalid/api/v1/leases', 'POST', { Authorization: `Bearer ${cBeta.api_token}` }, { reason: 'b1' }),
      env,
    )
  ).json()) as { lease_id: string };

  // Ingest multi-caller, multi-lease, multi-host, allow/deny/observer traffic events
  const ingestRes = await handle(
    jsonReq('https://kaze-api.example.invalid/internal/events', 'POST', syncHeaders, {
      events: [
        {
          ts: now - 30,
          event: 'allow_connect',
          caller_id: cAlpha.caller.caller_id,
          lease_id: lAlpha1.lease_id,
          target_host: 'Api.Docs.Example.Invalid',
          target_port: 443,
          verdict: 'allow',
          detail: 'ok',
        },
        {
          ts: now - 25,
          event: 'observer_stats',
          caller_id: cAlpha.caller.caller_id,
          lease_id: lAlpha1.lease_id,
          verdict: 'allow',
          bytes_in: 1000,
          bytes_out: 4000,
          detail: 'kind=handler conns=1 errs=0',
        },
        {
          ts: now - 20,
          event: 'deny_ssrf',
          caller_id: cAlpha.caller.caller_id,
          lease_id: lAlpha2.lease_id,
          target_host: '192.0.2.10',
          target_port: 443,
          resolved_ip: '192.0.2.10',
          verdict: 'deny',
          detail: 'blocked_ip_literal',
        },
        {
          ts: now - 15,
          event: 'allow_connect',
          caller_id: cBeta.caller.caller_id,
          lease_id: lBeta1.lease_id,
          target_host: 'cdn.assets.example.invalid',
          target_port: 443,
          verdict: 'allow',
          detail: 'ok',
        },
        {
          ts: now - 10,
          event: 'observer_stats',
          caller_id: cBeta.caller.caller_id,
          lease_id: lBeta1.lease_id,
          verdict: 'allow',
          bytes_in: 500,
          bytes_out: 2500,
          detail: 'kind=handler conns=1 errs=0',
        },
        {
          ts: now - 5,
          event: 'deny_port',
          caller_id: cBeta.caller.caller_id,
          lease_id: lBeta1.lease_id,
          target_host: 'mail.example.invalid',
          target_port: 587,
          verdict: 'deny',
          detail: 'port_not_allowed',
        },
        {
          ts: now - 1,
          event: 'deny_auth',
          caller_id: '',
          lease_id: '',
          target_host: '',
          target_port: 0,
          verdict: 'deny',
          detail: 'invalid_signature',
        },
      ],
    }),
    env,
  );
  assert.equal(ingestRes.status, 200);

  type TrafficResp = {
    events: Array<{
      event: string;
      caller_id: string;
      caller_name: string;
      lease_id: string;
      target_host: string;
      verdict: string;
      bytes_in: number;
      bytes_out: number;
    }>;
    summary_24h: {
      total_allows: number;
      total_denies: number;
      bytes_in: number;
      bytes_out: number;
      top_hosts: Array<{ target_host: string; count: number; allows: number; denies: number }>;
    };
  };

  // 1. Unfiltered query: caller_name enriched via LEFT JOIN (empty when caller_id is empty)
  const allRes = await handle(
    new Request('https://kaze-api.example.invalid/internal/admin/traffic', { headers: adminHeaders }),
    env,
  );
  assert.equal(allRes.status, 200);
  const allJson = (await allRes.json()) as TrafficResp;
  assert.equal(allJson.events.length, 7);
  assert.equal(allJson.summary_24h.total_allows, 2);
  assert.equal(allJson.summary_24h.total_denies, 3);
  assert.equal(allJson.summary_24h.bytes_in, 1500);
  assert.equal(allJson.summary_24h.bytes_out, 6500);
  const alphaEv = allJson.events.find((e) => e.lease_id === lAlpha1.lease_id && e.event === 'allow_connect')!;
  assert.equal(alphaEv.caller_name, 'alpha-agent');
  const anonEv = allJson.events.find((e) => e.event === 'deny_auth')!;
  assert.equal(anonEv.caller_name, '');

  // 2. Filter by caller_id: only alpha-agent events AND summary_24h reflects ONLY alpha-agent
  const callerRes = await handle(
    new Request(`https://kaze-api.example.invalid/internal/admin/traffic?caller_id=${cAlpha.caller.caller_id}`, {
      headers: adminHeaders,
    }),
    env,
  );
  assert.equal(callerRes.status, 200);
  const callerJson = (await callerRes.json()) as TrafficResp;
  assert.equal(callerJson.events.length, 3);
  assert.ok(callerJson.events.every((e) => e.caller_id === cAlpha.caller.caller_id && e.caller_name === 'alpha-agent'));
  assert.equal(callerJson.summary_24h.total_allows, 1);
  assert.equal(callerJson.summary_24h.total_denies, 1);
  assert.equal(callerJson.summary_24h.bytes_in, 1000);
  assert.equal(callerJson.summary_24h.bytes_out, 4000);
  assert.deepEqual(
    callerJson.summary_24h.top_hosts.map((h) => h.target_host).sort(),
    ['192.0.2.10', 'Api.Docs.Example.Invalid'],
  );

  // 3. Filter by lease_id (exact match): only lAlpha1 events + lAlpha1 bytes/aggregates
  const leaseRes = await handle(
    new Request(`https://kaze-api.example.invalid/internal/admin/traffic?lease_id=${lAlpha1.lease_id}`, {
      headers: adminHeaders,
    }),
    env,
  );
  assert.equal(leaseRes.status, 200);
  const leaseJson = (await leaseRes.json()) as TrafficResp;
  assert.equal(leaseJson.events.length, 2);
  assert.ok(leaseJson.events.every((e) => e.lease_id === lAlpha1.lease_id));
  assert.equal(leaseJson.summary_24h.total_allows, 1);
  assert.equal(leaseJson.summary_24h.total_denies, 0);
  assert.equal(leaseJson.summary_24h.bytes_in, 1000);
  assert.equal(leaseJson.summary_24h.bytes_out, 4000);
  assert.deepEqual(leaseJson.summary_24h.top_hosts, [
    { target_host: 'Api.Docs.Example.Invalid', count: 1, allows: 1, denies: 0 },
  ]);

  // 4. Filter by host (case-insensitive substring)
  const hostRes = await handle(
    new Request('https://kaze-api.example.invalid/internal/admin/traffic?host=DOCS.example', {
      headers: adminHeaders,
    }),
    env,
  );
  assert.equal(hostRes.status, 200);
  const hostJson = (await hostRes.json()) as TrafficResp;
  assert.equal(hostJson.events.length, 1);
  assert.equal(hostJson.events[0]!.target_host, 'Api.Docs.Example.Invalid');
  assert.equal(hostJson.events[0]!.caller_name, 'alpha-agent');
  assert.equal(hostJson.summary_24h.total_allows, 1);
  assert.equal(hostJson.summary_24h.total_denies, 0);

  // LIKE wildcard characters in host query are escaped literally (must not match everything)
  const wildcardHostRes = await handle(
    new Request('https://kaze-api.example.invalid/internal/admin/traffic?host=%25', {
      headers: adminHeaders,
    }),
    env,
  );
  assert.equal(wildcardHostRes.status, 200);
  const wildcardHostJson = (await wildcardHostRes.json()) as TrafficResp;
  assert.equal(wildcardHostJson.events.length, 0);

  // 5. Combined filter: caller_id + verdict=deny
  const combinedRes = await handle(
    new Request(
      `https://kaze-api.example.invalid/internal/admin/traffic?caller_id=${cBeta.caller.caller_id}&verdict=deny`,
      { headers: adminHeaders },
    ),
    env,
  );
  assert.equal(combinedRes.status, 200);
  const combinedJson = (await combinedRes.json()) as TrafficResp;
  assert.equal(combinedJson.events.length, 1);
  assert.equal(combinedJson.events[0]!.event, 'deny_port');
  assert.equal(combinedJson.events[0]!.caller_name, 'beta-agent');
  assert.equal(combinedJson.summary_24h.total_allows, 0);
  assert.equal(combinedJson.summary_24h.total_denies, 1);

  // 6. Limit bounds: 500 accepted, 501 rejected with 400
  const maxLimitRes = await handle(
    new Request('https://kaze-api.example.invalid/internal/admin/traffic?limit=500', { headers: adminHeaders }),
    env,
  );
  assert.equal(maxLimitRes.status, 200);

  const overLimitRes = await handle(
    new Request('https://kaze-api.example.invalid/internal/admin/traffic?limit=501', { headers: adminHeaders }),
    env,
  );
  assert.equal(overLimitRes.status, 400);
});

test('GET /api/v1/leases/{id}/activity + MCP get_lease_activity: owner-scoped, 404 cross-caller, zero secrets, optional PROXY_HTTP_PORT', async () => {
  const now = 1766780000;
  const { env } = await createTestEnv();
  const handle = createWorkerHandler({ nowSec: () => now });
  const adminHeaders = { Authorization: `Bearer ${env.ADMIN_SECRET}` };
  const syncHeaders = { Authorization: `Bearer ${env.NODE_SYNC_SECRET}` };

  const c1 = (await (
    await handle(
      jsonReq('https://kaze-api.example.invalid/internal/admin/callers', 'POST', adminHeaders, { name: 'owner-a' }),
      env,
    )
  ).json()) as { api_token: string; caller: { caller_id: string } };

  const c2 = (await (
    await handle(
      jsonReq('https://kaze-api.example.invalid/internal/admin/callers', 'POST', adminHeaders, { name: 'owner-b' }),
      env,
    )
  ).json()) as { api_token: string; caller: { caller_id: string } };

  const c1Headers = { Authorization: `Bearer ${c1.api_token}` };
  const c2Headers = { Authorization: `Bearer ${c2.api_token}` };

  const mint1 = (await (
    await handle(
      jsonReq('https://kaze-api.example.invalid/api/v1/leases', 'POST', c1Headers, { reason: 'activity-test' }),
      env,
    )
  ).json()) as { lease_id: string; proxy_url: string; proxy_url_http: string };

  // When PROXY_HTTP_PORT is unset, mint cleanly omits proxy_url_http / proxy_http / http_port
  const mintNoHttp = (await (
    await handle(
      jsonReq('https://kaze-api.example.invalid/api/v1/leases', 'POST', c2Headers, { reason: 'no-http' }),
      { ...env, PROXY_HTTP_PORT: '' },
    )
  ).json()) as Record<string, unknown>;
  assert.equal(mintNoHttp['proxy_url_http'], undefined);
  assert.equal(mintNoHttp['proxy_http'], undefined);
  assert.equal(mintNoHttp['http_port'], undefined);

  // Ingest allow, deny_ssrf, deny_port, and observer_stats for c1's lease
  const parsedPwd = new URL(mint1.proxy_url).password;
  const ingestRes = await handle(
    jsonReq('https://kaze-api.example.invalid/internal/events', 'POST', syncHeaders, {
      events: [
        {
          ts: now - 20,
          event: 'allow_connect',
          caller_id: c1.caller.caller_id,
          lease_id: mint1.lease_id,
          target_host: 'api.example.invalid',
          target_port: 443,
          verdict: 'allow',
          detail: 'ok',
        },
        {
          ts: now - 15,
          event: 'deny_ssrf',
          caller_id: c1.caller.caller_id,
          lease_id: mint1.lease_id,
          target_host: '192.0.2.9',
          target_port: 443,
          resolved_ip: '192.0.2.9',
          verdict: 'deny',
          detail: `blocked_ip_literal ${parsedPwd}`,
        },
        {
          ts: now - 10,
          event: 'deny_port',
          caller_id: c1.caller.caller_id,
          lease_id: mint1.lease_id,
          target_host: 'mail.example.invalid',
          target_port: 25,
          verdict: 'deny',
          detail: 'port_not_allowed',
        },
        {
          ts: now - 5,
          event: 'observer_stats',
          caller_id: c1.caller.caller_id,
          lease_id: mint1.lease_id,
          verdict: 'allow',
          bytes_in: 4096,
          bytes_out: 16384,
          detail: 'kind=handler conns=2 errs=0',
        },
      ],
    }),
    env,
  );
  assert.equal(ingestRes.status, 200);

  // 1. Unauthenticated -> 401
  const unauthRes = await handle(
    new Request(`https://kaze-api.example.invalid/api/v1/leases/${mint1.lease_id}/activity`),
    env,
  );
  assert.equal(unauthRes.status, 401);

  // 2. Owner caller gets sanitized activity with summary & zero secrets
  const ownRes = await handle(
    new Request(`https://kaze-api.example.invalid/api/v1/leases/${mint1.lease_id}/activity`, {
      headers: c1Headers,
    }),
    env,
  );
  assert.equal(ownRes.status, 200);
  const ownText = await ownRes.text();
  assert.ok(!ownText.includes(parsedPwd), 'Activity response must never contain lease password');
  assert.ok(!ownText.includes(c1.api_token), 'Activity response must never contain caller token');
  const ownJson = JSON.parse(ownText) as {
    lease_id: string;
    status: string;
    summary: { total_allows: number; total_denies: number; bytes_in: number; bytes_out: number };
    events: Array<{ event: string; target_host: string; target_port: number; resolved_ip?: string; verdict: string }>;
    telemetry_note: string;
  };
  assert.equal(ownJson.lease_id, mint1.lease_id);
  assert.equal(ownJson.status, 'active');
  assert.equal(ownJson.summary.total_allows, 1);
  assert.equal(ownJson.summary.total_denies, 2);
  assert.equal(ownJson.summary.bytes_in, 4096);
  assert.equal(ownJson.summary.bytes_out, 16384);
  assert.equal(ownJson.events.length, 4);
  const ssrfEv = ownJson.events.find((e) => e.event === 'deny_ssrf')!;
  assert.equal(ssrfEv.resolved_ip, '192.0.2.9');
  assert.match(ownJson.telemetry_note, /10s incremental/);

  // 3. Verdict filter
  const denyOnly = await handle(
    new Request(`https://kaze-api.example.invalid/api/v1/leases/${mint1.lease_id}/activity?verdict=deny`, {
      headers: c1Headers,
    }),
    env,
  );
  assert.equal(denyOnly.status, 200);
  const denyJson = (await denyOnly.json()) as { events: Array<{ verdict: string }> };
  assert.equal(denyJson.events.length, 2);
  assert.ok(denyJson.events.every((e) => e.verdict === 'deny'));

  // 4. Different caller MUST receive 404 (strict ownership isolation, zero existence oracle)
  const crossRes = await handle(
    new Request(`https://kaze-api.example.invalid/api/v1/leases/${mint1.lease_id}/activity`, {
      headers: c2Headers,
    }),
    env,
  );
  assert.equal(crossRes.status, 404);

  // 5. Unknown lease -> 404
  const missingRes = await handle(
    new Request('https://kaze-api.example.invalid/api/v1/leases/nonexistent_lease/activity', {
      headers: c1Headers,
    }),
    env,
  );
  assert.equal(missingRes.status, 404);

  // 6. MCP get_lease_activity works for owner and errors (404) for other caller
  const mcpOwn = await handle(
    jsonReq('https://kaze-api.example.invalid/mcp', 'POST', c1Headers, {
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: { name: 'get_lease_activity', arguments: { lease_id: mint1.lease_id, limit: 10 } },
    }),
    env,
  );
  const mcpOwnJson = (await mcpOwn.json()) as {
    result: { isError: boolean; structuredContent: { lease_id: string; events: unknown[] } };
  };
  assert.equal(mcpOwnJson.result.isError, false);
  assert.equal(mcpOwnJson.result.structuredContent.lease_id, mint1.lease_id);
  assert.equal(mcpOwnJson.result.structuredContent.events.length, 4);

  const mcpCross = await handle(
    jsonReq('https://kaze-api.example.invalid/mcp', 'POST', c2Headers, {
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: { name: 'get_lease_activity', arguments: { lease_id: mint1.lease_id } },
    }),
    env,
  );
  const mcpCrossJson = (await mcpCross.json()) as {
    result: { isError: boolean; structuredContent: { error: { code: string } } };
  };
  assert.equal(mcpCrossJson.result.isError, true);
  assert.equal(mcpCrossJson.result.structuredContent.error.code, 'lease_not_found');

  // 7. Admin route /internal/admin/leases/{id}/activity works for admin, 404 for caller
  const adminAct = await handle(
    new Request(`https://kaze-api.example.invalid/internal/admin/leases/${mint1.lease_id}/activity`, {
      headers: adminHeaders,
    }),
    env,
  );
  assert.equal(adminAct.status, 200);

  const callerOnAdminAct = await handle(
    new Request(`https://kaze-api.example.invalid/internal/admin/leases/${mint1.lease_id}/activity`, {
      headers: c1Headers,
    }),
    env,
  );
  assert.equal(callerOnAdminAct.status, 404);
});
