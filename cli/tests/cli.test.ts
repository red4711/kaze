import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_DIR = path.resolve(__dirname, '..');
const CLI_SCRIPT = path.join(CLI_DIR, 'src', 'cli.ts');
const CLI_BIN = path.join(CLI_DIR, 'bin', 'kaze');

const SYNTHETIC_TOKEN = 'kz_test0001.syntheticTokenValue0000000000000001';
const SYNTHETIC_LEASE_ID = 'l_synlease01';
const SYNTHETIC_PROXY_PASS = 'v1.eyJsaWQiOiJsX3N5bmxlYXNlMDEifQ.syntheticSignatureValue0123456789';
const SYNTHETIC_PROXY_URL = `https://${SYNTHETIC_LEASE_ID}:${SYNTHETIC_PROXY_PASS}@kaze.example.invalid:8443`;

interface RecordedRequest {
  method: string;
  url: string;
  authorization: string | undefined;
  body: Record<string, unknown> | null;
}

interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

function runProcess(
  command: string,
  args: string[],
  opts: {
    env?: Record<string, string | undefined>;
    stdin?: string;
  } = {},
): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    const cleanEnv: Record<string, string> = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (
        v !== undefined &&
        !k.startsWith('KAZE_')
      ) {
        cleanEnv[k] = v;
      }
    }
    if (opts.env) {
      for (const [k, v] of Object.entries(opts.env)) {
        if (v === undefined) {
          delete cleanEnv[k];
        } else {
          cleanEnv[k] = v;
        }
      }
    }

    const child = spawn(command, args, {
      cwd: CLI_DIR,
      env: cleanEnv,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    child.stdout.on('data', (chunk: Buffer) => outChunks.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => errChunks.push(chunk));
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({
        code: code ?? 1,
        stdout: Buffer.concat(outChunks).toString('utf8'),
        stderr: Buffer.concat(errChunks).toString('utf8'),
      });
    });

    if (opts.stdin !== undefined) {
      child.stdin.write(opts.stdin);
    }
    child.stdin.end();
  });
}

function runKaze(
  args: string[],
  opts: {
    env?: Record<string, string | undefined>;
    stdin?: string;
    useBin?: boolean;
  } = {},
): Promise<RunResult> {
  if (opts.useBin) {
    return runProcess(CLI_BIN, args, opts);
  }
  return runProcess(process.execPath, [CLI_SCRIPT, ...args], opts);
}

describe('kaze CLI', () => {
  let server: http.Server;
  let baseUrl: string;
  let tmpDir: string;
  let lastRequest: RecordedRequest | null = null;
  const getLastRequest = (): RecordedRequest | null => lastRequest;
  let forcedStatus: { status: number; body: unknown; delayMs?: number } | null = null;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kaze-cli-test-'));

    server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const rawBody = Buffer.concat(chunks).toString('utf8');
        let parsedBody: Record<string, unknown> | null = null;
        if (rawBody.trim()) {
          try {
            parsedBody = JSON.parse(rawBody) as Record<string, unknown>;
          } catch {
            parsedBody = null;
          }
        }

        lastRequest = {
          method: req.method ?? 'GET',
          url: req.url ?? '/',
          authorization: req.headers['authorization'],
          body: parsedBody,
        };

        const sendJson = (status: number, payload: unknown) => {
          const text = JSON.stringify(payload);
          res.writeHead(status, {
            'Content-Type': 'application/json',
            'Content-Length': String(Buffer.byteLength(text, 'utf8')),
          });
          res.end(text);
        };

        if (forcedStatus) {
          const next = forcedStatus;
          forcedStatus = null;
          if (next.delayMs) {
            setTimeout(() => {
              if (!res.destroyed) {
                sendJson(next.status, next.body);
              }
            }, next.delayMs);
            return;
          }
          sendJson(next.status, next.body);
          return;
        }

        const parsedUrl = new URL(req.url ?? '/', 'http://127.0.0.1');

        if (req.method === 'GET' && parsedUrl.pathname === '/openapi.json') {
          sendJson(200, {
            openapi: '3.1.0',
            info: { title: 'kaze control plane', version: '0.1.0' },
            servers: [{ url: 'https://kaze-api.example.invalid' }],
            paths: { '/api/v1/leases': {} },
          });
          return;
        }

        if (req.headers['authorization'] !== `Bearer ${SYNTHETIC_TOKEN}`) {
          sendJson(401, {
            error: {
              code: 'unauthorized',
              message: `Invalid token ${String(req.headers['authorization'] ?? '')}`,
            },
          });
          return;
        }

        if (req.method === 'POST' && parsedUrl.pathname === '/api/v1/leases') {
          const dryRun = parsedBody?.['dry_run'] === true;
          const ttl = typeof parsedBody?.['ttl_seconds'] === 'number' ? parsedBody['ttl_seconds'] : 900;
          const allowHttp80 = parsedBody?.['allow_http_80'] === true;
          const allowedDomains = Array.isArray(parsedBody?.['allowed_domains'])
            ? parsedBody['allowed_domains']
            : undefined;
          sendJson(200, {
            lease_id: dryRun ? 'l_dryrun_preview' : SYNTHETIC_LEASE_ID,
            ...(dryRun ? {} : { proxy_url: SYNTHETIC_PROXY_URL }),
            host: 'kaze.example.invalid',
            port: 8443,
            scheme: 'https',
            expires_at: '2026-12-26T21:00:00Z',
            ttl_seconds: ttl,
            allowed_ports: allowHttp80 ? [80, 443] : [443],
            ...(allowedDomains ? { allowed_domains: allowedDomains } : {}),
            ...(dryRun ? { dry_run: true } : {}),
            note: 'Treat proxy_url as a secret; do not log.',
          });
          return;
        }

        if (req.method === 'DELETE' && parsedUrl.pathname.startsWith('/api/v1/leases/')) {
          const leaseId = decodeURIComponent(parsedUrl.pathname.slice('/api/v1/leases/'.length));
          const dryRun = parsedUrl.searchParams.get('dry_run') === 'true';
          sendJson(200, {
            lease_id: leaseId,
            revoked: !dryRun,
            ...(dryRun ? { dry_run: true } : { revoked_at: '2026-12-26T20:45:00Z' }),
            propagation_max_seconds: 10,
          });
          return;
        }

        if (req.method === 'GET' && parsedUrl.pathname === '/api/v1/leases') {
          const includeExpired = parsedUrl.searchParams.get('include_expired') === 'true';
          const leases = [
            {
              lease_id: SYNTHETIC_LEASE_ID,
              status: 'active',
              expires_at: '2026-12-26T21:00:00Z',
              reason: 'browser-smoke',
            },
            ...(includeExpired
              ? [
                  {
                    lease_id: 'l_synexpired',
                    status: 'expired',
                    expires_at: '2026-12-26T19:00:00Z',
                    reason: 'old-session',
                  },
                ]
              : []),
          ];
          sendJson(200, { leases });
          return;
        }

        if (req.method === 'GET' && parsedUrl.pathname === '/api/v1/status') {
          sendJson(200, {
            healthy: true,
            kill_switch_active: false,
            data_plane_sync_age_seconds: 4,
            proxy_host: 'kaze.example.invalid',
            proxy_port: 8443,
            active_lease_count: 1,
            max_active_leases: 3,
          });
          return;
        }

        sendJson(404, { error: { code: 'not_found', message: 'Route not found' } });
      });
    });

    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address();
    assert.ok(addr && typeof addr !== 'string');
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('prints help with exit 0 via --help, -h, help, and bin/kaze', async () => {
    for (const args of [['--help'], ['-h'], ['help'], []]) {
      const res = await runKaze(args);
      assert.equal(res.code, 0);
      assert.match(res.stdout, /kaze — Self-Hosted On-Demand HTTPS Egress Proxy CLI/);
      assert.match(res.stdout, /kaze-api\.example\.invalid/);
      assert.doesNotMatch(res.stdout, /https?:\/\/(?!kaze-api\.example\.invalid)/i);
    }

    const binRes = await runKaze(['--help'], { useBin: true });
    assert.equal(binRes.code, 0);
    assert.match(binRes.stdout, /Commands:/);
  });

  it('forbids --token and --token=... anywhere on argv with exit 2', async () => {
    const cases = [
      ['mint', '--url', baseUrl, '--token', SYNTHETIC_TOKEN],
      ['--token=' + SYNTHETIC_TOKEN, 'status', '--url', baseUrl],
      ['status', '--token=secret123'],
      ['--help', '--token', 'secret123'],
    ];
    for (const args of cases) {
      const res = await runKaze(args);
      assert.equal(res.code, 2, `Expected exit 2 for ${args.join(' ')}`);
      const errJson = JSON.parse(res.stderr) as { error: { code: string; message: string } };
      assert.equal(errJson.error.code, 'secret_on_argv_forbidden');
      assert.match(errJson.error.message, /ps/i);
      assert.doesNotMatch(res.stderr, new RegExp(SYNTHETIC_TOKEN));
    }
  });

  it('enforces 0600/0400 permissions on --token-file and accepts --token-stdin & env/config sources', async () => {
    const badFile = path.join(tmpDir, 'token-0644');
    fs.writeFileSync(badFile, `${SYNTHETIC_TOKEN}\n`, { mode: 0o644 });
    fs.chmodSync(badFile, 0o644);

    const rejected = await runKaze(['status', '--url', baseUrl, '--token-file', badFile]);
    assert.equal(rejected.code, 2);
    const errJson = JSON.parse(rejected.stderr) as { error: { code: string; message: string } };
    assert.equal(errJson.error.code, 'insecure_token_file_perms');

    const overridden = await runKaze([
      'status',
      '--url',
      baseUrl,
      '--token-file',
      badFile,
      '--allow-insecure-perms',
    ]);
    assert.equal(overridden.code, 0);

    const goodFile = path.join(tmpDir, 'token-0600');
    fs.writeFileSync(goodFile, `  ${SYNTHETIC_TOKEN}  \n`, { mode: 0o600 });
    fs.chmodSync(goodFile, 0o600);
    const okFile = await runKaze(['status', '--url', baseUrl, '--token-file', goodFile]);
    assert.equal(okFile.code, 0);
    assert.equal(getLastRequest()?.authorization, `Bearer ${SYNTHETIC_TOKEN}`);

    const okStdin = await runKaze(['status', '--url', baseUrl, '--token-stdin'], {
      stdin: `  ${SYNTHETIC_TOKEN}\n`,
    });
    assert.equal(okStdin.code, 0);
    assert.equal(getLastRequest()?.authorization, `Bearer ${SYNTHETIC_TOKEN}`);

    const okEnvToken = await runKaze(['status'], {
      env: { KAZE_API_URL: baseUrl, KAZE_API_TOKEN: SYNTHETIC_TOKEN },
    });
    assert.equal(okEnvToken.code, 0);

    const okEnvFile = await runKaze(['status'], {
      env: { KAZE_API_URL: baseUrl, KAZE_TOKEN_FILE: goodFile },
    });
    assert.equal(okEnvFile.code, 0);

    // Config file ~/.config/kaze/config.json fallback
    const fakeHome = path.join(tmpDir, 'fake-home');
    const cfgDir = path.join(fakeHome, '.config', 'kaze');
    fs.mkdirSync(cfgDir, { recursive: true, mode: 0o700 });
    const cfgPath = path.join(cfgDir, 'config.json');
    fs.writeFileSync(cfgPath, JSON.stringify({ url: baseUrl, tokenFile: goodFile }), { mode: 0o600 });
    const okCfg = await runKaze(['status'], { env: { HOME: fakeHome } });
    assert.equal(okCfg.code, 0);
  });

  it('supports mint normal, --dry-run, --table, --quiet, and --out-file (0600, O_EXCL, stdout redacted)', async () => {
    const env = { KAZE_API_URL: baseUrl, KAZE_API_TOKEN: SYNTHETIC_TOKEN };

    // Normal mint (non-TTY defaults to JSON)
    const mintRes = await runKaze(
      [
        'mint',
        '--ttl',
        '1800',
        '--reason',
        'agent-task',
        '--allow-http-80',
        '--domain',
        'one.example.invalid',
        '--domain',
        'two.example.invalid',
      ],
      { env },
    );
    assert.equal(mintRes.code, 0);
    assert.equal(getLastRequest()?.method, 'POST');
    assert.equal(getLastRequest()?.url, '/api/v1/leases');
    assert.deepEqual(getLastRequest()?.body, {
      ttl_seconds: 1800,
      reason: 'agent-task',
      allow_http_80: true,
      allowed_domains: ['one.example.invalid', 'two.example.invalid'],
    });
    const mintJson = JSON.parse(mintRes.stdout) as Record<string, unknown>;
    assert.equal(mintJson['lease_id'], SYNTHETIC_LEASE_ID);
    assert.equal(mintJson['proxy_url'], SYNTHETIC_PROXY_URL);

    // Quiet mint prints bare proxy_url
    const quietMint = await runKaze(['mint', '-q'], { env });
    assert.equal(quietMint.code, 0);
    assert.equal(quietMint.stdout.trim(), SYNTHETIC_PROXY_URL);

    // Table mint
    const tableMint = await runKaze(['mint', '--table'], { env });
    assert.equal(tableMint.code, 0);
    assert.match(tableMint.stdout, /FIELD\s+VALUE/);
    assert.match(tableMint.stdout, /LEASE_ID/);

    // Dry-run mint (does not create --out-file even if specified)
    const dryOutPath = path.join(tmpDir, 'should-not-exist.url');
    const dryMint = await runKaze(['mint', '--dry-run', '--out-file', dryOutPath], { env });
    assert.equal(dryMint.code, 0);
    assert.equal(getLastRequest()?.body?.['dry_run'], true);
    assert.equal(fs.existsSync(dryOutPath), false);
    const dryJson = JSON.parse(dryMint.stdout) as Record<string, unknown>;
    assert.equal(dryJson['dry_run'], true);

    const dryQuiet = await runKaze(['mint', '--dry-run', '--quiet'], { env });
    assert.equal(dryQuiet.code, 0);
    assert.equal(dryQuiet.stdout.trim(), 'l_dryrun_preview');

    // --out-file writes 0600 atomically and OMITS proxy_url from stdout
    const outPath = path.join(tmpDir, 'lease.proxy_url');
    const outMint = await runKaze(['mint', '--out-file', outPath], { env });
    assert.equal(outMint.code, 0);
    const outJson = JSON.parse(outMint.stdout) as Record<string, unknown>;
    assert.equal(outJson['proxy_url'], undefined);
    assert.equal(outJson['proxy_url_written_to'], outPath);
    assert.doesNotMatch(outMint.stdout, new RegExp(SYNTHETIC_PROXY_PASS));

    const st = fs.statSync(outPath);
    assert.equal(st.mode & 0o777, 0o600);
    assert.equal(fs.readFileSync(outPath, 'utf8'), `${SYNTHETIC_PROXY_URL}\n`);

    // --out-file with --quiet prints lease_id, NEVER proxy_url
    const outPath2 = path.join(tmpDir, 'lease2.proxy_url');
    const outQuiet = await runKaze(['mint', '--out-file', outPath2, '--quiet'], { env });
    assert.equal(outQuiet.code, 0);
    assert.equal(outQuiet.stdout.trim(), SYNTHETIC_LEASE_ID);
    assert.doesNotMatch(outQuiet.stdout, new RegExp(SYNTHETIC_PROXY_PASS));

    // O_EXCL collision fails with exit 2 and does NOT overwrite existing file
    fs.writeFileSync(outPath, 'existing-sentinel\n', { mode: 0o600 });
    const collision = await runKaze(['mint', '--out-file', outPath], { env });
    assert.equal(collision.code, 2);
    const colErr = JSON.parse(collision.stderr) as { error: { code: string } };
    assert.equal(colErr.error.code, 'out_file_exists');
    assert.equal(fs.readFileSync(outPath, 'utf8'), 'existing-sentinel\n');
  });

  it('enforces --yes on revoke unless --dry-run is set', async () => {
    const env = { KAZE_API_URL: baseUrl, KAZE_API_TOKEN: SYNTHETIC_TOKEN };

    const missingYes = await runKaze(['revoke', SYNTHETIC_LEASE_ID], { env });
    assert.equal(missingYes.code, 2);
    const errJson = JSON.parse(missingYes.stderr) as { error: { code: string; message: string } };
    assert.equal(errJson.error.code, 'confirmation_required');

    const dryRevoke = await runKaze(['revoke', SYNTHETIC_LEASE_ID, '--dry-run'], { env });
    assert.equal(dryRevoke.code, 0);
    assert.equal(getLastRequest()?.method, 'DELETE');
    assert.equal(getLastRequest()?.url, `/api/v1/leases/${SYNTHETIC_LEASE_ID}?dry_run=true`);

    const yesRevoke = await runKaze(['revoke', SYNTHETIC_LEASE_ID, '--yes'], { env });
    assert.equal(yesRevoke.code, 0);
    assert.equal(getLastRequest()?.method, 'DELETE');
    assert.equal(getLastRequest()?.url, `/api/v1/leases/${SYNTHETIC_LEASE_ID}`);
    const revJson = JSON.parse(yesRevoke.stdout) as Record<string, unknown>;
    assert.equal(revJson['revoked'], true);

    const quietRevoke = await runKaze(['revoke', SYNTHETIC_LEASE_ID, '-y', '-q'], { env });
    assert.equal(quietRevoke.code, 0);
    assert.equal(quietRevoke.stdout.trim(), SYNTHETIC_LEASE_ID);
  });

  it('supports list, status, and schema (local offline & --remote)', async () => {
    const env = { KAZE_API_URL: baseUrl, KAZE_API_TOKEN: SYNTHETIC_TOKEN };

    // list JSON default
    const listRes = await runKaze(['list'], { env });
    assert.equal(listRes.code, 0);
    const listJson = JSON.parse(listRes.stdout) as { leases: Array<{ lease_id: string }> };
    assert.equal(listJson.leases.length, 1);

    // list --include-expired --table
    const listTable = await runKaze(['list', '--include-expired', '--table'], { env });
    assert.equal(listTable.code, 0);
    assert.equal(getLastRequest()?.url, '/api/v1/leases?include_expired=true');
    assert.match(listTable.stdout, /LEASE_ID\s+STATUS\s+EXPIRES_AT\s+REASON/);
    assert.match(listTable.stdout, /l_synexpired/);

    // list --include-expired --quiet
    const listQuiet = await runKaze(['list', '--include-expired', '-q'], { env });
    assert.equal(listQuiet.code, 0);
    assert.deepEqual(listQuiet.stdout.trim().split('\n'), [SYNTHETIC_LEASE_ID, 'l_synexpired']);

    // status JSON default & --table
    const statusJsonRes = await runKaze(['status'], { env });
    assert.equal(statusJsonRes.code, 0);
    const statusJson = JSON.parse(statusJsonRes.stdout) as { healthy: boolean; proxy_host: string };
    assert.equal(statusJson.healthy, true);
    assert.equal(statusJson.proxy_host, 'kaze.example.invalid');

    const statusTable = await runKaze(['status', '--table'], { env });
    assert.equal(statusTable.code, 0);
    assert.match(statusTable.stdout, /HEALTHY\s+true/);
    assert.match(statusTable.stdout, /PROXY_ENDPOINT\s+kaze\.example\.invalid:8443/);

    // schema local (zero network call — works with no URL and no token!)
    lastRequest = null;
    const localSchema = await runKaze(['schema']);
    assert.equal(localSchema.code, 0);
    assert.equal(getLastRequest(), null);
    const schemaJson = JSON.parse(localSchema.stdout) as {
      operations: Array<{ id: string }>;
      exit_codes: Record<string, string>;
    };
    assert.equal(schemaJson.operations.length, 4);
    assert.ok(schemaJson.exit_codes['0']);
    assert.ok(schemaJson.exit_codes['5']);
    assert.match(localSchema.stdout, /https:\/\/kaze-api\.example\.invalid/);

    // schema --remote fetches GET /openapi.json (without needing a token)
    const remoteSchema = await runKaze(['schema', '--remote', '--url', baseUrl]);
    assert.equal(remoteSchema.code, 0);
    assert.equal(getLastRequest()?.url, '/openapi.json');
    const openapi = JSON.parse(remoteSchema.stdout) as { openapi: string };
    assert.equal(openapi.openapi, '3.1.0');
  });

  it('maps HTTP statuses & network errors to deterministic exit codes and redacts secrets in errors', async () => {
    const env = { KAZE_API_URL: baseUrl, KAZE_API_TOKEN: SYNTHETIC_TOKEN };

    // 401 -> exit 3 (and scrubs bearer token from server error echo)
    const res401 = await runKaze(['status', '--url', baseUrl], {
      env: { KAZE_API_TOKEN: 'kz_wrong001.secretThatMustNotLeakInStderr0001' },
    });
    assert.equal(res401.code, 3);
    const err401 = JSON.parse(res401.stderr) as { error: { code: string; message: string } };
    assert.equal(err401.error.code, 'unauthorized');
    assert.doesNotMatch(res401.stderr, /secretThatMustNotLeakInStderr0001/);

    // 403 -> exit 3
    forcedStatus = {
      status: 403,
      body: {
        error: {
          code: 'forbidden',
          message: `Denied for ${SYNTHETIC_PROXY_URL}`,
        },
      },
    };
    const res403 = await runKaze(['status'], { env });
    assert.equal(res403.code, 3);
    assert.doesNotMatch(res403.stderr, new RegExp(SYNTHETIC_PROXY_PASS));

    // 404 -> exit 4
    forcedStatus = {
      status: 404,
      body: { error: { code: 'lease_not_found', message: 'Lease not found' } },
    };
    const res404 = await runKaze(['revoke', 'l_missing', '--yes'], { env });
    assert.equal(res404.code, 4);

    // 409 -> exit 5
    forcedStatus = {
      status: 409,
      body: { error: { code: 'max_active_leases', message: 'Too many active leases' } },
    };
    const res409 = await runKaze(['mint'], { env });
    assert.equal(res409.code, 5);

    // 429 -> exit 5
    forcedStatus = {
      status: 429,
      body: { error: { code: 'rate_limited', message: 'Mint rate limit exceeded' } },
    };
    const res429 = await runKaze(['mint'], { env });
    assert.equal(res429.code, 5);

    // 503 -> exit 5 (kill-switch active / upstream unavailable)
    forcedStatus = {
      status: 503,
      body: { error: { code: 'kill_switch_active', message: 'Global kill-switch active' } },
    };
    const res503 = await runKaze(['mint'], { env });
    assert.equal(res503.code, 5);

    // Timeout -> exit 5
    forcedStatus = {
      status: 200,
      body: { healthy: true },
      delayMs: 300,
    };
    const resTimeout = await runKaze(['status', '--timeout-ms', '40'], { env });
    assert.equal(resTimeout.code, 5);
    const errTimeout = JSON.parse(resTimeout.stderr) as { error: { code: string } };
    assert.equal(errTimeout.error.code, 'request_timeout');

    // Connection refused -> exit 5
    const closedServer = http.createServer();
    await new Promise<void>((resolve) => closedServer.listen(0, '127.0.0.1', () => resolve()));
    const closedAddr = closedServer.address();
    assert.ok(closedAddr && typeof closedAddr !== 'string');
    const deadPort = closedAddr.port;
    await new Promise<void>((resolve) => closedServer.close(() => resolve()));

    const resConn = await runKaze(['status', '--url', `http://127.0.0.1:${deadPort}`], {
      env: { KAZE_API_TOKEN: SYNTHETIC_TOKEN },
    });
    assert.equal(resConn.code, 5);
    const errConn = JSON.parse(resConn.stderr) as { error: { code: string } };
    assert.equal(errConn.error.code, 'network_error');
  });
});
