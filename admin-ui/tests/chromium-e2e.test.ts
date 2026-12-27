import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createAdminUiHandler, type AdminUiConfig } from '../src/server.ts';

function findChromiumBinary(): string | null {
  const candidates = [
    process.env['CHROMIUM_PATH'],
    '/usr/local/bin/chromium',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/usr/bin/google-chrome',
  ].filter((p): p is string => Boolean(p));

  for (const p of candidates) {
    try {
      fs.accessSync(p, fs.constants.X_OK);
      return p;
    } catch {
      // continue
    }
  }
  return null;
}

interface CdpMessage {
  id?: number;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: { message?: string };
}

class CdpClient {
  private ws: WebSocket;
  private nextId = 1;
  private pending = new Map<
    number,
    { resolve: (v: Record<string, unknown>) => void; reject: (e: Error) => void }
  >();
  private listeners = new Map<string, Array<(params: Record<string, unknown>) => void>>();

  private constructor(ws: WebSocket) {
    this.ws = ws;
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data)) as CdpMessage;
      if (typeof msg.id === 'number') {
        const p = this.pending.get(msg.id);
        if (p) {
          this.pending.delete(msg.id);
          if (msg.error) {
            p.reject(new Error(msg.error.message || 'CDP error'));
          } else {
            p.resolve(msg.result ?? {});
          }
        }
      } else if (msg.method) {
        for (const fn of this.listeners.get(msg.method) ?? []) {
          fn(msg.params ?? {});
        }
      }
    });
  }

  static async connect(wsUrl: string): Promise<CdpClient> {
    const ws = new WebSocket(wsUrl);
    await new Promise<void>((resolve, reject) => {
      ws.addEventListener('open', () => resolve(), { once: true });
      ws.addEventListener('error', () => reject(new Error(`WebSocket connect failed: ${wsUrl}`)), {
        once: true,
      });
    });
    return new CdpClient(ws);
  }

  on(method: string, fn: (params: Record<string, unknown>) => void): void {
    const arr = this.listeners.get(method) ?? [];
    arr.push(fn);
    this.listeners.set(method, arr);
  }

  send(method: string, params: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalJson<T>(expression: string): Promise<T> {
    const res = await this.send('Runtime.evaluate', {
      expression: `JSON.stringify((() => { ${expression} })())`,
      awaitPromise: true,
      returnByValue: true,
    });
    const ex = res['exceptionDetails'] as { text?: string } | undefined;
    if (ex) {
      throw new Error(`Page eval exception: ${ex.text ?? 'unknown'}`);
    }
    const val = (res['result'] as { value?: string } | undefined)?.value;
    return JSON.parse(val ?? 'null') as T;
  }

  close(): void {
    this.ws.close();
  }
}

async function waitFor<T>(fn: () => Promise<T | null | false>, label: string, timeoutMs = 6000): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const val = await fn();
    if (val) return val;
    await new Promise((r) => setTimeout(r, 60));
  }
  throw new Error(`Timed out waiting for: ${label}`);
}

const CHROMIUM_BIN = findChromiumBinary();

test(
  'headless Chromium E2E: Traffic filtering, Caller/Lease click-through, modal hidden, 0 console/CSP errors',
  { skip: !CHROMIUM_BIN ? 'Headless Chromium binary not found' : false },
  async () => {
    const ownerLogin = 'owner@example.invalid';
    const callers = [
      {
        caller_id: '1111aaaa',
        name: 'alpha-agent',
        enabled: true,
        default_ttl_sec: 900,
        max_ttl_sec: 7200,
        max_active_leases: 3,
        max_mints_per_hour: 20,
        allow_http_80: false,
        allowed_domains: null,
        revoked_at: null,
      },
      {
        caller_id: '2222bbbb',
        name: 'beta-agent',
        enabled: true,
        default_ttl_sec: 900,
        max_ttl_sec: 7200,
        max_active_leases: 3,
        max_mints_per_hour: 20,
        allow_http_80: false,
        allowed_domains: null,
        revoked_at: null,
      },
    ];
    const callerNameMap = new Map(callers.map((c) => [c.caller_id, c.name]));

    const leases = [
      {
        lease_id: 'leaseAlpha001',
        caller_id: '1111aaaa',
        status: 'active',
        created_at: 1766780000,
        expires_at: 1766780900,
        revoked_at: null,
        allow_http_80: false,
        reason: 'alpha-browse',
      },
      {
        lease_id: 'leaseBeta0002',
        caller_id: '2222bbbb',
        status: 'expired',
        created_at: 1766770000,
        expires_at: 1766770900,
        revoked_at: null,
        allow_http_80: false,
        reason: 'beta-check',
      },
    ];

    const allEvents = [
      {
        id: 1,
        ts: 1766780100,
        event: 'allow_connect',
        caller_id: '1111aaaa',
        caller_name: 'alpha-agent',
        lease_id: 'leaseAlpha001',
        target_host: 'api.alpha.example.invalid',
        target_port: 443,
        resolved_ip: '',
        verdict: 'allow',
        bytes_in: 0,
        bytes_out: 0,
        duration_ms: 0,
        detail: 'ok',
      },
      {
        id: 2,
        ts: 1766780105,
        event: 'observer_stats',
        caller_id: '1111aaaa',
        caller_name: 'alpha-agent',
        lease_id: 'leaseAlpha001',
        target_host: '',
        target_port: 0,
        resolved_ip: '',
        verdict: 'allow',
        bytes_in: 2048,
        bytes_out: 8192,
        duration_ms: 0,
        detail: 'kind=handler conns=1 errs=0',
      },
      {
        id: 3,
        ts: 1766780110,
        event: 'deny_ssrf',
        caller_id: '2222bbbb',
        caller_name: 'beta-agent',
        lease_id: 'leaseBeta0002',
        target_host: '192.0.2.9',
        target_port: 443,
        resolved_ip: '192.0.2.9',
        verdict: 'deny',
        bytes_in: 0,
        bytes_out: 0,
        duration_ms: 0,
        detail: 'blocked_ip_literal',
      },
      {
        id: 4,
        ts: 1766780115,
        event: 'allow_connect',
        caller_id: '2222bbbb',
        caller_name: 'beta-agent',
        lease_id: 'leaseBeta0002',
        target_host: 'docs.beta.example.invalid',
        target_port: 443,
        resolved_ip: '',
        verdict: 'allow',
        bytes_in: 0,
        bytes_out: 0,
        duration_ms: 0,
        detail: 'ok',
      },
    ];

    const cfg: AdminUiConfig = {
      authMode: 'tailscale-header',
      listenHost: '127.0.0.1',
      listenPort: 0,
      controlPlaneUrl: 'https://kaze-api.example.invalid',
      adminSecret: 'synthetic-chromium-admin-secret-0123456789abcdef',
      ownerLogin,
      proxyHost: 'kaze.example.invalid',
      proxyPort: 8443,
      fetchImpl: (async (input: string | URL | Request) => {
        const url = new URL(typeof input === 'string' ? input : input.toString());
        if (url.pathname === '/internal/admin/status') {
          return new Response(
            JSON.stringify({
              healthy: true,
              kill_switch_active: false,
              data_plane_sync_age_seconds: 5,
              active_lease_count: 1,
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url.pathname === '/internal/admin/callers') {
          return new Response(JSON.stringify({ callers }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.pathname === '/internal/admin/leases') {
          return new Response(JSON.stringify({ leases }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.pathname === '/internal/admin/audit') {
          return new Response(JSON.stringify({ events: [] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.pathname === '/internal/admin/traffic') {
          const callerId = url.searchParams.get('caller_id') ?? '';
          const leaseId = url.searchParams.get('lease_id') ?? '';
          const verdict = url.searchParams.get('verdict') ?? '';
          const host = (url.searchParams.get('host') ?? '').toLowerCase();
          const limit = Number.parseInt(url.searchParams.get('limit') ?? '100', 10) || 100;

          const filtered = allEvents.filter((ev) => {
            if (callerId && ev.caller_id !== callerId) return false;
            if (leaseId && ev.lease_id !== leaseId) return false;
            if (verdict) {
              if (verdict === 'allow' || verdict === 'deny') {
                if (ev.verdict !== verdict) return false;
              } else if (ev.event !== verdict && ev.verdict !== verdict) {
                return false;
              }
            }
            if (host && !ev.target_host.toLowerCase().includes(host)) return false;
            return true;
          });

          const totalAllows = filtered.filter((e) => e.verdict === 'allow' && e.event !== 'observer_stats').length;
          const totalDenies = filtered.filter((e) => e.verdict === 'deny').length;
          const bytesIn = filtered.reduce((acc, e) => acc + e.bytes_in, 0);
          const bytesOut = filtered.reduce((acc, e) => acc + e.bytes_out, 0);
          const hostMap = new Map<string, { target_host: string; count: number; allows: number; denies: number }>();
          for (const ev of filtered) {
            if (!ev.target_host) continue;
            const cur = hostMap.get(ev.target_host) ?? {
              target_host: ev.target_host,
              count: 0,
              allows: 0,
              denies: 0,
            };
            cur.count++;
            if (ev.verdict === 'allow') cur.allows++;
            if (ev.verdict === 'deny') cur.denies++;
            hostMap.set(ev.target_host, cur);
          }

          return new Response(
            JSON.stringify({
              events: filtered.slice(0, limit).map((e) => ({
                ...e,
                caller_name: callerNameMap.get(e.caller_id) ?? '',
              })),
              summary_24h: {
                total_allows: totalAllows,
                total_denies: totalDenies,
                bytes_in: bytesIn,
                bytes_out: bytesOut,
                top_hosts: [...hostMap.values()],
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        return new Response(JSON.stringify({ error: { code: 'not_found', message: 'Not found' } }), {
          status: 404,
          headers: { 'Content-Type': 'application/json' },
        });
      }) as typeof fetch,
    };

    const srv = http.createServer(createAdminUiHandler(cfg));
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
    const addr = srv.address();
    assert.ok(addr && typeof addr !== 'string');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kaze-chromium-e2e-'));
    const chrome = spawn(
      CHROMIUM_BIN!,
      [
        '--headless=new',
        '--no-sandbox',
        '--disable-setuid-sandbox',
        '--disable-gpu',
        '--disable-dev-shm-usage',
        '--remote-debugging-port=0',
        `--user-data-dir=${userDataDir}`,
        'about:blank',
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );

    let stderrBuf = '';
    chrome.stderr.on('data', (chunk: Buffer) => {
      stderrBuf += chunk.toString('utf8');
    });

    let cdp: CdpClient | null = null;
    try {
      const wsEndpoint = await waitFor(
        async () => {
          const m = /DevTools listening on (ws:\/\/[^\s]+)/.exec(stderrBuf);
          if (m) return m[1]!;
          const portFile = path.join(userDataDir, 'DevToolsActivePort');
          if (fs.existsSync(portFile)) {
            const lines = fs.readFileSync(portFile, 'utf8').trim().split(/\r?\n/);
            if (lines.length >= 2 && lines[0] && lines[1]) {
              return `ws://127.0.0.1:${lines[0].trim()}${lines[1].trim()}`;
            }
          }
          return null;
        },
        'Chromium DevTools WS URL',
        20_000,
      );

      const debugOrigin = new URL(wsEndpoint).origin.replace('ws://', 'http://');
      const targets = (await (await fetch(`${debugOrigin}/json/list`)).json()) as Array<{
        type: string;
        webSocketDebuggerUrl: string;
      }>;
      const pageTarget = targets.find((t) => t.type === 'page');
      assert.ok(pageTarget?.webSocketDebuggerUrl, 'Expected a page target in Chromium');

      cdp = await CdpClient.connect(pageTarget.webSocketDebuggerUrl);

      const consoleErrors: string[] = [];
      const pageExceptions: string[] = [];
      const cspViolations: string[] = [];

      cdp.on('Runtime.consoleAPICalled', (params) => {
        const type = String(params['type'] ?? '');
        if (type === 'error') {
          const args = (params['args'] as Array<{ value?: unknown; description?: string }> | undefined) ?? [];
          const msg = args.map((a) => String(a.value ?? a.description ?? '')).join(' ');
          consoleErrors.push(msg);
          if (/content security policy|csp/i.test(msg)) cspViolations.push(msg);
        }
      });
      cdp.on('Runtime.exceptionThrown', (params) => {
        const details = params['exceptionDetails'] as { text?: string } | undefined;
        pageExceptions.push(details?.text ?? 'unknown exception');
      });
      cdp.on('Log.entryAdded', (params) => {
        const entry = params['entry'] as { level?: string; source?: string; text?: string } | undefined;
        if (!entry) return;
        if (entry.level === 'error') {
          consoleErrors.push(`${entry.source ?? 'log'}: ${entry.text ?? ''}`);
        }
        if (entry.source === 'security' || /content security policy|csp/i.test(entry.text ?? '')) {
          cspViolations.push(entry.text ?? 'csp violation');
        }
      });

      await cdp.send('Page.enable');
      await cdp.send('Runtime.enable');
      await cdp.send('Log.enable');
      await cdp.send('Network.enable');
      await cdp.send('Network.setExtraHTTPHeaders', {
        headers: { 'Tailscale-User-Login': ownerLogin },
      });

      await cdp.send('Page.navigate', { url: `${baseUrl}/` });

      // Wait until initial refreshAll() populates callers & traffic
      await waitFor(async () => {
        const count = await cdp!.evalJson<number>(
          `return document.querySelectorAll('#callersBody tr').length;`,
        );
        return count === 2 ? true : null;
      }, 'initial callers rows rendered');

      // 1. Token modal MUST stay hidden on initial load
      const modalState = await cdp.evalJson<{ display: string; hidden: boolean }>(`
        const m = document.getElementById('tokenModal');
        return { display: getComputedStyle(m).display, hidden: m.hidden };
      `);
      assert.equal(modalState.display, 'none', '#tokenModal must be hidden on initial load');
      assert.equal(modalState.hidden, true, '#tokenModal.hidden must be true on initial load');

      // 2. Caller dropdown populates dynamically with human-readable names + IDs
      const callerOpts = await cdp.evalJson<Array<{ value: string; text: string }>>(`
        return Array.from(document.getElementById('filterCaller').options).map((o) => ({
          value: o.value,
          text: o.textContent,
        }));
      `);
      assert.deepEqual(callerOpts, [
        { value: '', text: 'All callers' },
        { value: '1111aaaa', text: 'alpha-agent (1111aaaa)' },
        { value: '2222bbbb', text: 'beta-agent (2222bbbb)' },
      ]);

      // 3. Click "Traffic" on Caller row (alpha-agent / f1628b15) -> switches to Traffic tab pre-filtered
      await cdp.evalJson<boolean>(`
        const btn = document.querySelector('button[data-action="caller-traffic"][data-caller-id="1111aaaa"]');
        if (!btn) throw new Error('Caller Traffic button missing');
        btn.click();
        return true;
      `);

      await waitFor(async () => {
        const rows = await cdp!.evalJson<number>(`return document.querySelectorAll('#trafficBody tr').length;`);
        return rows === 2 ? true : null;
      }, 'caller-filtered traffic rows (alpha-agent)');

      const callerTrafficState = await cdp.evalJson<{
        trafficTabVisible: boolean;
        selectedCaller: string;
        rowTexts: string[];
        summaryText: string;
      }>(`
        const sec = document.getElementById('tab-traffic');
        return {
          trafficTabVisible: !sec.hidden && getComputedStyle(sec).display !== 'none',
          selectedCaller: document.getElementById('filterCaller').value,
          rowTexts: Array.from(document.querySelectorAll('#trafficBody tr')).map((r) => r.textContent),
          summaryText: document.getElementById('trafficSummaryBar').textContent,
        };
      `);
      assert.equal(callerTrafficState.trafficTabVisible, true);
      assert.equal(callerTrafficState.selectedCaller, '1111aaaa');
      assert.equal(callerTrafficState.rowTexts.length, 2);
      assert.ok(callerTrafficState.rowTexts.every((t) => t.includes('alpha-agent')));
      assert.ok(callerTrafficState.summaryText.includes('1 allows'));
      assert.ok(callerTrafficState.summaryText.includes('0 denies'));
      assert.ok(callerTrafficState.summaryText.includes('2.0 KiB in / 8.0 KiB out'));

      // 4. Switch to Leases tab and click "Traffic" on beta lease (leaseBeta0002)
      await cdp.evalJson<boolean>(`
        document.querySelector('button.tab[data-tab="leases"]').click();
        const btn = document.querySelector('button[data-action="lease-traffic"][data-lease-id="leaseBeta0002"]');
        if (!btn) throw new Error('Lease Traffic button missing');
        btn.click();
        return true;
      `);

      await waitFor(async () => {
        const val = await cdp!.evalJson<string>(`return document.getElementById('filterLease').value;`);
        const rows = await cdp!.evalJson<string[]>(
          `return Array.from(document.querySelectorAll('#trafficBody tr')).map((r) => r.textContent);`,
        );
        return val === 'leaseBeta0002' && rows.length === 2 && rows.every((t) => t.includes('beta-agent'))
          ? true
          : null;
      }, 'lease-filtered traffic rows (leaseBeta0002)');

      // 5. Verdict filter (deny) while lease filter active -> 1 deny_ssrf row with resolved IP 192.0.2.9
      await cdp.evalJson<boolean>(`
        const v = document.getElementById('filterVerdict');
        v.value = 'deny';
        v.dispatchEvent(new Event('change'));
        return true;
      `);

      await waitFor(async () => {
        const rows = await cdp!.evalJson<string[]>(
          `return Array.from(document.querySelectorAll('#trafficBody tr')).map((r) => r.textContent);`,
        );
        return rows.length === 1 && rows[0]!.includes('deny_ssrf') && rows[0]!.includes('192.0.2.9')
          ? true
          : null;
      }, 'verdict=deny filtered row');

      // 6. Clear filters -> restores all 4 rows, then host search ("DOCS.BETA") -> 1 matching row
      await cdp.evalJson<boolean>(`
        document.getElementById('clearTrafficFiltersBtn').click();
        return true;
      `);

      await waitFor(async () => {
        const count = await cdp!.evalJson<number>(
          `return document.querySelectorAll('#trafficBody tr').length;`,
        );
        return count === 4 ? true : null;
      }, 'all 4 rows restored after Clear filters');

      await cdp.evalJson<boolean>(`
        document.getElementById('filterHost').value = 'DOCS.BETA';
        document.getElementById('applyTrafficFilterBtn').click();
        return true;
      `);

      await waitFor(async () => {
        const rows = await cdp!.evalJson<string[]>(
          `return Array.from(document.querySelectorAll('#trafficBody tr')).map((r) => r.textContent);`,
        );
        return rows.length === 1 && rows[0]!.includes('docs.beta.example.invalid') ? true : null;
      }, 'host substring filter row');

      // 7. Click Lease ID link directly inside the traffic table -> sets #filterLease and filters
      await cdp.evalJson<boolean>(`
        const leaseLink = document.querySelector('#trafficBody button[data-filter-lease="leaseBeta0002"]');
        if (!leaseLink) throw new Error('Clickable Lease ID button missing in Traffic table');
        leaseLink.click();
        return true;
      `);

      await waitFor(async () => {
        const leaseVal = await cdp!.evalJson<string>(`return document.getElementById('filterLease').value;`);
        const count = await cdp!.evalJson<number>(
          `return document.querySelectorAll('#trafficBody tr').length;`,
        );
        return leaseVal === 'leaseBeta0002' && count === 2 ? true : null;
      }, 'clickable Lease ID in table filters traffic');

      // 8. Pick a recent lease from #filterLeaseSelect -> syncs #filterLease and filters to alpha lease
      await cdp.evalJson<boolean>(`
        const picker = document.getElementById('filterLeaseSelect');
        picker.value = 'leaseAlpha001';
        picker.dispatchEvent(new Event('change'));
        return true;
      `);

      await waitFor(async () => {
        const leaseVal = await cdp!.evalJson<string>(`return document.getElementById('filterLease').value;`);
        const rows = await cdp!.evalJson<string[]>(
          `return Array.from(document.querySelectorAll('#trafficBody tr')).map((r) => r.textContent);`,
        );
        return leaseVal === 'leaseAlpha001' && rows.length === 2 && rows.every((t) => t.includes('alpha-agent'))
          ? true
          : null;
      }, 'recent lease selector filters traffic to leaseAlpha001');

      assert.deepEqual(consoleErrors, [], `Expected 0 console errors, got: ${consoleErrors.join('; ')}`);
      assert.deepEqual(pageExceptions, [], `Expected 0 uncaught exceptions, got: ${pageExceptions.join('; ')}`);
      assert.deepEqual(cspViolations, [], `Expected 0 CSP violations, got: ${cspViolations.join('; ')}`);
    } finally {
      cdp?.close();
      chrome.kill('SIGKILL');
      await new Promise<void>((resolve) => srv.close(() => resolve()));
      fs.rmSync(userDataDir, { recursive: true, force: true });
    }
  },
);
