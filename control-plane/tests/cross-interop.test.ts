import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { signLeaseCredential } from '../src/crypto.ts';
import { createWorkerHandler } from '../src/index.ts';
import { createTestEnv } from './helpers.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const AGENT_DIR = path.resolve(__dirname, '../../agent');

function findGoBinary(): string | null {
  const candidates = [process.env['GO_BIN'], 'go'].filter((x): x is string => Boolean(x));
  for (const bin of candidates) {
    try {
      execFileSync(bin, ['version'], { stdio: 'ignore' });
      return bin;
    } catch {
      // try next
    }
  }
  return null;
}

async function waitFor(fn: () => Promise<boolean>, timeoutMs = 8000, intervalMs = 100): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await fn()) return;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for condition`);
}

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = http.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close();
        reject(new Error('Failed to bind ephemeral port'));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

test('cross-runtime Ed25519 interop: TS Worker <-> real compiled Go kaze-agent binary', async (t) => {
  const goBin = findGoBinary();
  if (!goBin) {
    if (process.env['REQUIRE_INTEROP'] === '1') {
      assert.fail('Go binary not found while REQUIRE_INTEROP=1');
    }
    t.skip('Go toolchain not installed on PATH');
    return;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kaze-interop-'));
  const agentBin = path.join(tmpDir, 'kaze-agent');
  const killMarker = path.join(tmpDir, 'kill-switch.triggered');

  // Compile real Go kaze-agent static binary
  execFileSync(goBin, ['build', '-o', agentBin, './cmd/kaze-agent'], {
    cwd: AGENT_DIR,
    env: { ...process.env, CGO_ENABLED: '0' },
    stdio: 'pipe',
  });

  const { env, ed } = await createTestEnv();
  const workerFetch = createWorkerHandler({
    nowSec: () => Math.floor(Date.now() / 1000),
  });

  // Expose real Worker handler over local HTTP so Go kaze-agent can poll /internal/sync
  const workerServer = http.createServer(async (req, res) => {
    try {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk as Buffer);
      const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
      const url = `http://127.0.0.1:${workerPort}${req.url ?? '/'}`;
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers.set(k, v);
        else if (Array.isArray(v)) headers.set(k, v.join(', '));
      }
      const webReq = new Request(url, {
        method: req.method ?? 'GET',
        headers,
        body: req.method === 'GET' || req.method === 'HEAD' ? undefined : body,
      });
      const webResp = await workerFetch(webReq, env);
      res.statusCode = webResp.status;
      webResp.headers.forEach((v, k) => res.setHeader(k, v));
      const outBuf = Buffer.from(await webResp.arrayBuffer());
      res.end(outBuf);
    } catch (err) {
      res.statusCode = 500;
      res.end(String(err));
    }
  });

  const workerPort = await new Promise<number>((resolve, reject) => {
    workerServer.listen(0, '127.0.0.1', () => {
      const addr = workerServer.address();
      if (!addr || typeof addr === 'string') reject(new Error('bad addr'));
      else resolve(addr.port);
    });
  });

  const agentPort = await getFreePort();
  const agentLogs: string[] = [];

  const agentProc = spawn(agentBin, [], {
    env: {
      ...process.env,
      KAZE_LISTEN_ADDR: `127.0.0.1:${agentPort}`,
      KAZE_CONTROL_PLANE_URL: `http://127.0.0.1:${workerPort}`,
      KAZE_NODE_SYNC_SECRET: env.NODE_SYNC_SECRET,
      KAZE_ED25519_PUBKEY_B64: ed.publicKeyRawB64,
      KAZE_SYNC_INTERVAL_SEC: '1',
      KAZE_MAX_STALE_SEC: '30',
      KAZE_KILL_SWITCH_CMD: `touch ${killMarker}`,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  agentProc.stdout.on('data', (d: Buffer) => agentLogs.push(d.toString('utf8')));
  agentProc.stderr.on('data', (d: Buffer) => agentLogs.push(d.toString('utf8')));

  try {
    // Wait until Go kaze-agent has synced with TS Worker
    await waitFor(async () => {
      try {
        const r = await fetch(`http://127.0.0.1:${agentPort}/healthz`);
        if (!r.ok) return false;
        const j = (await r.json()) as { ok: boolean; stale: boolean };
        return j.ok === true && j.stale === false;
      } catch {
        return false;
      }
    });

    const adminHeaders = {
      Authorization: `Bearer ${env.ADMIN_SECRET}`,
      'Content-Type': 'application/json',
    };

    // 1. Create caller on TS Worker
    const createCallerRes = await fetch(`http://127.0.0.1:${workerPort}/internal/admin/callers`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        name: 'interop-caller',
        max_ttl_sec: 1800,
        allow_http_80: false,
        allowed_domains: ['example.com', '*.trusted.example.invalid'],
      }),
    });
    assert.equal(createCallerRes.status, 201);
    const { api_token, caller } = (await createCallerRes.json()) as {
      api_token: string;
      caller: { caller_id: string };
    };

    // 2. Mint real Ed25519 lease on TS Worker
    const mintRes = await fetch(`http://127.0.0.1:${workerPort}/api/v1/leases`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${api_token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        ttl_seconds: 300,
        reason: 'cross-runtime-interop',
        allowed_domains: ['sub.trusted.example.invalid'],
      }),
    });
    assert.equal(mintRes.status, 201);
    const minted = (await mintRes.json()) as { lease_id: string; proxy_url: string };
    const parsedProxyUrl = new URL(minted.proxy_url);

    // 3. Verify Go kaze-agent ACCEPTS the Worker-minted Ed25519 credential!
    const authRes = await fetch(`http://127.0.0.1:${agentPort}/gost/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        service: 'kaze-https-proxy',
        username: parsedProxyUrl.username,
        password: parsedProxyUrl.password,
        client: '192.0.2.50:54321',
      }),
    });
    assert.equal(authRes.status, 200);
    const authJson = (await authRes.json()) as { ok: boolean; id: string };
    assert.equal(authJson.ok, true);
    assert.equal(authJson.id, `${caller.caller_id}:${minted.lease_id}`);

    // 4. Verify Go kaze-agent /gost/bypass enforces port/domain/SSRF with verified polarity (ok:false=ALLOW, ok:true=BLOCK)
    const bypassCheck = async (addr: string) => {
      const r = await fetch(`http://127.0.0.1:${agentPort}/gost/bypass`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          service: 'kaze-https-proxy',
          network: 'tcp',
          addr,
          client: authJson.id,
        }),
      });
      assert.equal(r.status, 200);
      return (await r.json()) as { ok: boolean };
    };

    assert.equal((await bypassCheck('sub.trusted.example.invalid:443')).ok, false, 'allowed domain:443 MUST be allowed (ok:false)');
    assert.equal((await bypassCheck('sub.trusted.example.invalid:80')).ok, true, 'port 80 MUST be blocked when p80=0 (ok:true)');
    assert.equal((await bypassCheck('evil.example.invalid:443')).ok, true, 'unlisted domain MUST be blocked (ok:true)');
    assert.equal((await bypassCheck('192.168.1.1:443')).ok, true, 'RFC1918 literal MUST be blocked (ok:true)');
    assert.equal((await bypassCheck('sub.trusted.example.invalid:587')).ok, true, 'SMTP port 587 MUST be blocked (ok:true)');

    // 5. Verify Go kaze-agent REJECTS an expired Ed25519 credential signed by Worker key
    const nowSec = Math.floor(Date.now() / 1000);
    const expiredCred = await signLeaseCredential(env.ED25519_PRIVATE_KEY_B64, {
      lid: 'expired12345',
      cid: caller.caller_id,
      iat: nowSec - 600,
      exp: nowSec - 10,
      p80: 0,
      dom: [],
    });
    const expAuth = (await (
      await fetch(`http://127.0.0.1:${agentPort}/gost/auth`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          service: 'kaze-https-proxy',
          username: expiredCred.username,
          password: expiredCred.password,
          client: '192.0.2.50:54322',
        }),
      })
    ).json()) as { ok: boolean };
    assert.equal(expAuth.ok, false, 'expired lease MUST be rejected by Go kaze-agent');

    // 6. Revoke lease on TS Worker -> wait for Go kaze-agent sync -> verify rejection
    const revRes = await fetch(`http://127.0.0.1:${workerPort}/api/v1/leases/${minted.lease_id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${api_token}` },
    });
    assert.equal(revRes.status, 200);

    await waitFor(async () => {
      const r = (await (
        await fetch(`http://127.0.0.1:${agentPort}/gost/auth`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            service: 'kaze-https-proxy',
            username: parsedProxyUrl.username,
            password: parsedProxyUrl.password,
            client: '192.0.2.50:54323',
          }),
        })
      ).json()) as { ok: boolean };
      return r.ok === false;
    });

    // 7. Engage global kill-switch on TS Worker -> verify Go kaze-agent runs kill-switch hook
    const ksRes = await fetch(`http://127.0.0.1:${workerPort}/internal/admin/kill-switch`, {
      method: 'PUT',
      headers: adminHeaders,
      body: JSON.stringify({ enabled: true, reason: 'interop-kill-test' }),
    });
    assert.equal(ksRes.status, 200);

    await waitFor(async () => fs.existsSync(killMarker));

    // 8. Verify audit logs emitted by Go kaze-agent NEVER contain the lease password
    const combinedLogs = agentLogs.join('');
    assert.ok(!combinedLogs.includes(parsedProxyUrl.password), 'Lease password MUST NEVER appear in agent logs');
  } finally {
    agentProc.kill('SIGTERM');
    await new Promise<void>((resolve) => {
      agentProc.once('exit', () => resolve());
      setTimeout(() => {
        agentProc.kill('SIGKILL');
        resolve();
      }, 2000);
    });
    await new Promise<void>((resolve) => workerServer.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
