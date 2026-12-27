#!/usr/bin/env node
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import {
  DEFAULT_TIMEOUT_MS,
  EXAMPLE_API_URL,
  KazeApiClient,
  KazeClientError,
  redactString,
  reserveSecretFileExclusive,
  sanitizeErrorMessage,
} from './client.ts';

export interface LeaseMintResponse {
  lease_id: string;
  proxy_url?: string;
  proxy_url_written_to?: string;
  host?: string;
  port?: number;
  scheme?: string;
  expires_at?: string;
  ttl_seconds?: number;
  allowed_ports?: number[];
  allowed_domains?: string[];
  dry_run?: boolean;
  note?: string;
  [key: string]: unknown;
}

export interface LeaseRevokeResponse {
  lease_id?: string;
  revoked?: boolean;
  revoked_at?: string;
  propagation_max_seconds?: number;
  dry_run?: boolean;
  [key: string]: unknown;
}

export interface LeaseSummary {
  lease_id: string;
  status?: string;
  expires_at?: string;
  created_at?: string;
  revoked_at?: string | null;
  reason?: string | null;
  [key: string]: unknown;
}

export interface LeaseListResponse {
  leases: LeaseSummary[];
  [key: string]: unknown;
}

export interface ProxyStatusResponse {
  healthy?: boolean;
  kill_switch_active?: boolean;
  data_plane_sync_age_seconds?: number | null;
  proxy_host?: string;
  proxy_port?: number;
  active_lease_count?: number;
  max_active_leases?: number;
  [key: string]: unknown;
}

export const LOCAL_SCHEMA_DOCUMENT = {
  schema_version: '1.0.0',
  cli: 'kaze',
  cli_version: '0.1.0',
  example_api_url: EXAMPLE_API_URL,
  auth: {
    header: 'Authorization: Bearer <kz_token>',
    resolution_order: [
      '--token-file <path> (owner-only 0600/0400)',
      '--token-stdin',
      'KAZE_API_TOKEN',
      'KAZE_TOKEN_FILE (owner-only 0600/0400)',
      '~/.config/kaze/config.json tokenFile',
    ],
    forbidden_flags: ['--token'],
  },
  exit_codes: {
    '0': 'Success',
    '1': 'Unexpected internal error',
    '2': 'Usage / argument validation / missing --yes / forbidden --token / insecure token file perms',
    '3': 'Authentication or authorization failure (HTTP 401 / 403)',
    '4': 'Resource not found (HTTP 404)',
    '5': 'Conflict / rate-limit / kill-switch / upstream unavailable / network timeout (HTTP 409, 429, 502, 503, 504)',
  },
  operations: [
    {
      id: 'lease.mint',
      mcp_tool: 'mint_proxy_lease',
      cli: 'kaze mint [--ttl <seconds>] [--reason <text>] [--allow-http-80] [--domain <host>]... [--out-file <path>] [--dry-run]',
      method: 'POST',
      path: '/api/v1/leases',
      mutating: true,
      destructive: false,
      supports_dry_run: true,
      input_schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          ttl_seconds: { type: 'integer', minimum: 60, maximum: 7200 },
          reason: { type: 'string', maxLength: 120 },
          allow_http_80: { type: 'boolean' },
          allowed_domains: { type: 'array', items: { type: 'string' } },
          dry_run: { type: 'boolean' },
        },
      },
    },
    {
      id: 'lease.revoke',
      mcp_tool: 'revoke_proxy_lease',
      cli: 'kaze revoke <lease-id> [--yes|-y] [--dry-run]',
      description: 'Revokes new proxy connections within <=10s; existing open tunnels drain at idle timeout (120s).',
      method: 'DELETE',
      path: '/api/v1/leases/:leaseId',
      mutating: true,
      destructive: true,
      supports_dry_run: true,
      input_schema: {
        type: 'object',
        additionalProperties: false,
        required: ['lease_id'],
        properties: {
          lease_id: { type: 'string' },
          dry_run: { type: 'boolean' },
        },
      },
    },
    {
      id: 'lease.list',
      mcp_tool: 'list_my_leases',
      cli: 'kaze list [--include-expired]',
      method: 'GET',
      path: '/api/v1/leases',
      mutating: false,
      destructive: false,
      supports_dry_run: false,
      input_schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          include_expired: { type: 'boolean' },
        },
      },
    },
    {
      id: 'proxy.status',
      mcp_tool: 'get_proxy_status',
      cli: 'kaze status',
      method: 'GET',
      path: '/api/v1/status',
      mutating: false,
      destructive: false,
      supports_dry_run: false,
      input_schema: {
        type: 'object',
        additionalProperties: false,
        properties: {},
      },
    },
  ],
} as const;

function readStdinAll(): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    process.stdin.on('data', (c: Buffer) => chunks.push(c));
    process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    process.stdin.on('error', reject);
  });
}

function formatTable(headers: readonly string[], rows: ReadonlyArray<readonly string[]>): string {
  const widths = headers.map((h, i) =>
    Math.max(h.length, ...rows.map((r) => (r[i] ?? '').length)),
  );
  const sep = widths.map((w) => '-'.repeat(w)).join('  ');
  const fmtRow = (cells: readonly string[]) =>
    cells.map((c, i) => c.padEnd(widths[i] ?? 0)).join('  ');
  return [fmtRow(headers), sep, ...rows.map(fmtRow)].join('\n');
}

function printHelp(): void {
  process.stdout.write(`kaze — Self-Hosted On-Demand HTTPS Egress Proxy CLI

Usage:
  kaze <command> [options]

Global Flags:
  --url <url>                 Control-plane API URL (or KAZE_API_URL, ~/.config/kaze/config.json)
                              Example: ${EXAMPLE_API_URL}
  --token-file <path>         Path to 0600/0400 caller token file (or KAZE_TOKEN_FILE)
  --token-stdin               Read caller Bearer token from stdin
  --allow-insecure-perms      Skip 0600/0400 permission check on token file
  --timeout-ms <ms>           HTTP request timeout in ms (default: ${DEFAULT_TIMEOUT_MS})
  --json                      Force JSON output (default when stdout is not a TTY)
  --table                     Force human-readable table output
  --quiet, -q                 Print bare primary value(s) only
  --help, -h                  Show this help and exit 0

Commands:
  mint [options]              Mint a short-lived HTTPS egress proxy lease
    --ttl <seconds>           Requested lease TTL in seconds
    --reason <text>           Short reason for audit trail
    --allow-http-80           Request HTTP port 80 in addition to 443
    --domain <host>           Restrict destination domain (repeatable)
    --out-file <path>         Write proxy_url atomically (0600, O_EXCL) and omit from stdout
    --dry-run                 Validate request without minting a lease

  revoke <lease-id> [options] Revoke a proxy lease (blocks new connections <=10s; existing tunnels drain at 120s idle)
    --yes, -y                 Confirm revocation (required unless --dry-run)
    --dry-run                 Preview revocation without mutating state

  list [--include-expired]    List caller's proxy leases
  status                      Show control-plane and data-plane status
  schema [--remote]           Print local CLI/API schema JSON (or remote /openapi.json)
  help                        Show this help

Auth Priority:
  1. --token-file <path>   2. --token-stdin   3. KAZE_API_TOKEN   4. KAZE_TOKEN_FILE
  (Passing --token on argv is strictly forbidden to prevent process-list leaks.)

Exit Codes:
  0  Success
  1  Unexpected internal error
  2  Usage / validation / missing --yes / forbidden --token / insecure file perms
  3  Authentication or authorization failure (HTTP 401 / 403)
  4  Resource not found (HTTP 404)
  5  Conflict / rate-limit / kill-switch / upstream unavailable / network timeout
`);
}

function asString(v: unknown): string | undefined {
  if (typeof v === 'string' && v.trim() !== '') return v.trim();
  if (Array.isArray(v)) {
    const last = v[v.length - 1];
    if (typeof last === 'string' && last.trim() !== '') return last.trim();
  }
  return undefined;
}

function asStringList(v: unknown): string[] {
  if (typeof v === 'string') return v.trim() ? [v.trim()] : [];
  if (Array.isArray(v)) {
    return v
      .filter((x): x is string => typeof x === 'string')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return [];
}

function asPositiveInt(v: unknown, flagName: string): number | undefined {
  const s = asString(v);
  if (s === undefined) return undefined;
  if (!/^\d+$/.test(s)) {
    throw new KazeClientError('invalid_argument', `--${flagName} must be a positive integer`, 2);
  }
  const n = Number.parseInt(s, 10);
  if (!Number.isSafeInteger(n) || n <= 0) {
    throw new KazeClientError('invalid_argument', `--${flagName} must be a positive integer`, 2);
  }
  return n;
}

interface OutputOptions {
  json: boolean;
  table: boolean;
  quiet: boolean;
  isTty?: boolean;
  quietValues?: string[];
  tableLines?: string;
}

function outputResult(data: unknown, opts: OutputOptions): void {
  if (opts.quiet) {
    if (opts.quietValues && opts.quietValues.length > 0) {
      process.stdout.write(`${opts.quietValues.join('\n')}\n`);
    }
    return;
  }
  const isTty = opts.isTty ?? Boolean(process.stdout.isTTY);
  const useJson = opts.json || (!opts.table && !isTty);
  if (useJson || !opts.tableLines) {
    process.stdout.write(`${JSON.stringify(data)}\n`);
    return;
  }
  process.stdout.write(`${opts.tableLines}\n`);
}

export interface RunCliOptions {
  env?: Record<string, string | undefined>;
  isTty?: boolean;
  readStdin?: () => Promise<string>;
}

export async function runCli(argv: string[], opts: RunCliOptions = {}): Promise<number> {
  // HARD SECURITY GUARD: immediately reject raw `--token` or `--token=...` anywhere in argv.
  for (const arg of argv) {
    if (arg === '--token' || arg.startsWith('--token=')) {
      throw new KazeClientError(
        'secret_on_argv_forbidden',
        'Passing raw tokens via --token on argv is forbidden (leaks in ps). Use --token-file (0600), --token-stdin, KAZE_API_TOKEN, or KAZE_TOKEN_FILE.',
        2,
      );
    }
  }

  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
    printHelp();
    return 0;
  }

  let parsed: ReturnType<typeof parseArgs>;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        url: { type: 'string' },
        'token-file': { type: 'string' },
        'token-stdin': { type: 'boolean' },
        'allow-insecure-perms': { type: 'boolean' },
        'timeout-ms': { type: 'string' },
        json: { type: 'boolean' },
        table: { type: 'boolean' },
        quiet: { type: 'boolean', short: 'q' },
        help: { type: 'boolean', short: 'h' },

        // mint flags
        ttl: { type: 'string' },
        reason: { type: 'string' },
        'allow-http-80': { type: 'boolean' },
        domain: { type: 'string', multiple: true },
        'out-file': { type: 'string' },
        'dry-run': { type: 'boolean' },

        // revoke flags
        yes: { type: 'boolean', short: 'y' },

        // list flags
        'include-expired': { type: 'boolean' },

        // schema flags
        remote: { type: 'boolean' },
      },
    });
  } catch (err) {
    throw new KazeClientError(
      'invalid_argument',
      err instanceof Error ? err.message : 'Invalid CLI arguments',
      2,
    );
  }

  const v = parsed.values;
  const pos = parsed.positionals;

  if (v['help'] === true || pos.length === 0 || pos[0] === 'help') {
    printHelp();
    return 0;
  }

  const cmd = pos[0]!;
  const outOpts = {
    json: v['json'] === true,
    table: v['table'] === true,
    quiet: v['quiet'] === true,
    isTty: opts.isTty,
  };

  // `kaze schema` (local) runs with zero network call and needs neither URL nor token.
  if (cmd === 'schema' && v['remote'] !== true) {
    outputResult(LOCAL_SCHEMA_DOCUMENT, {
      ...outOpts,
      quietValues: LOCAL_SCHEMA_DOCUMENT.operations.map((op) => op.id),
      tableLines: formatTable(
        ['OPERATION', 'METHOD', 'PATH', 'MCP_TOOL'],
        LOCAL_SCHEMA_DOCUMENT.operations.map((op) => [op.id, op.method, op.path, op.mcp_tool]),
      ),
    });
    return 0;
  }

  const timeoutMs = asPositiveInt(v['timeout-ms'], 'timeout-ms');

  let tokenFromStdin: string | undefined;
  if (v['token-stdin'] === true) {
    tokenFromStdin = await (opts.readStdin ?? readStdinAll)();
  }

  const client = KazeApiClient.fromOptions({
    url: asString(v['url']),
    tokenFile: asString(v['token-file']),
    tokenFromStdin,
    allowInsecurePerms: v['allow-insecure-perms'] === true,
    timeoutMs,
    env: opts.env,
  });

  if (cmd === 'schema') {
    const openapi = await client.request<Record<string, unknown>>({
      method: 'GET',
      path: '/openapi.json',
      omitAuth: !client.bearerToken,
    });
    outputResult(openapi, outOpts);
    return 0;
  }

  if (cmd === 'mint') {
    const ttlSeconds = asPositiveInt(v['ttl'], 'ttl');
    const reason = asString(v['reason']);
    const allowHttp80 = v['allow-http-80'] === true;
    const allowedDomains = asStringList(v['domain']);
    const outFile = asString(v['out-file']);
    const dryRun = v['dry-run'] === true;

    const body: Record<string, unknown> = {
      ...(ttlSeconds !== undefined ? { ttl_seconds: ttlSeconds } : {}),
      ...(reason !== undefined ? { reason } : {}),
      ...(allowHttp80 ? { allow_http_80: true } : {}),
      ...(allowedDomains.length > 0 ? { allowed_domains: allowedDomains } : {}),
      ...(dryRun ? { dry_run: true } : {}),
    };

    const reserved = outFile && !dryRun ? reserveSecretFileExclusive(outFile) : null;
    let res: LeaseMintResponse;
    try {
      res = await client.request<LeaseMintResponse>({
        method: 'POST',
        path: '/api/v1/leases',
        body,
      });
    } catch (err) {
      reserved?.abortAndCleanup();
      throw err;
    }

    let outputPayload: LeaseMintResponse = res;
    if (reserved) {
      if (typeof res.proxy_url !== 'string' || !res.proxy_url.trim()) {
        reserved.abortAndCleanup();
        throw new KazeClientError(
          'invalid_mint_response',
          'Control plane did not return proxy_url for --out-file',
          5,
        );
      }
      try {
        reserved.writeAndClose(res.proxy_url);
      } catch (err) {
        reserved.abortAndCleanup();
        throw new KazeClientError(
          'out_file_write_failed',
          `Failed to write proxy_url to ${reserved.filePath}: ${sanitizeErrorMessage(err)}`,
          2,
        );
      }
      const { proxy_url: _omitted, ...rest } = res;
      outputPayload = {
        ...rest,
        proxy_url_written_to: reserved.filePath,
      };
    }

    const endpoint =
      outputPayload.scheme && outputPayload.host && outputPayload.port !== undefined
        ? `${outputPayload.scheme}://${outputPayload.host}:${outputPayload.port}`
        : outputPayload.host && outputPayload.port !== undefined
          ? `${outputPayload.host}:${outputPayload.port}`
          : '';

    const tableRows: Array<[string, string]> = [
      ['LEASE_ID', String(outputPayload.lease_id ?? '')],
    ];
    if (reserved) {
      tableRows.push(['PROXY_URL_WRITTEN_TO', reserved.filePath]);
    } else if (outputPayload.proxy_url) {
      tableRows.push(['PROXY_URL', outputPayload.proxy_url]);
    }
    if (endpoint) tableRows.push(['ENDPOINT', endpoint]);
    if (outputPayload.expires_at) tableRows.push(['EXPIRES_AT', String(outputPayload.expires_at)]);
    if (outputPayload.ttl_seconds !== undefined) {
      tableRows.push(['TTL_SECONDS', String(outputPayload.ttl_seconds)]);
    }
    if (Array.isArray(outputPayload.allowed_ports)) {
      tableRows.push(['ALLOWED_PORTS', outputPayload.allowed_ports.join(',')]);
    }
    if (Array.isArray(outputPayload.allowed_domains) && outputPayload.allowed_domains.length > 0) {
      tableRows.push(['ALLOWED_DOMAINS', outputPayload.allowed_domains.join(',')]);
    }
    if (outputPayload.dry_run) tableRows.push(['DRY_RUN', 'true']);
    if (outputPayload.note) tableRows.push(['NOTE', String(outputPayload.note)]);

    const quietValue =
      reserved || dryRun
        ? String(outputPayload.lease_id ?? 'dry-run')
        : String(outputPayload.proxy_url ?? outputPayload.lease_id ?? '');

    outputResult(outputPayload, {
      ...outOpts,
      quietValues: quietValue ? [quietValue] : [],
      tableLines: formatTable(['FIELD', 'VALUE'], tableRows),
    });
    return 0;
  }

  if (cmd === 'revoke') {
    const leaseId = pos[1];
    if (!leaseId) {
      throw new KazeClientError(
        'missing_argument',
        'Usage: kaze revoke <lease-id> [--yes|-y] [--dry-run]',
        2,
      );
    }
    const dryRun = v['dry-run'] === true;
    const yes = v['yes'] === true;
    if (!dryRun && !yes) {
      throw new KazeClientError(
        'confirmation_required',
        `Refusing destructive operation (revoke lease ${leaseId}) without --yes (or pass --dry-run to preview)`,
        2,
      );
    }

    const res = await client.request<LeaseRevokeResponse>({
      method: 'DELETE',
      path: `/api/v1/leases/${encodeURIComponent(leaseId)}`,
      query: dryRun ? { dry_run: true } : undefined,
    });

    const resolvedId = String(res.lease_id ?? leaseId);
    const tableRows: Array<[string, string]> = [
      ['LEASE_ID', resolvedId],
      ['REVOKED', String(res.revoked ?? !dryRun)],
    ];
    if (res.revoked_at) tableRows.push(['REVOKED_AT', String(res.revoked_at)]);
    if (res.propagation_max_seconds !== undefined) {
      tableRows.push(['PROPAGATION_MAX_S', String(res.propagation_max_seconds)]);
    }
    if (res.dry_run || dryRun) tableRows.push(['DRY_RUN', 'true']);

    outputResult(res, {
      ...outOpts,
      quietValues: [resolvedId],
      tableLines: formatTable(['FIELD', 'VALUE'], tableRows),
    });
    return 0;
  }

  if (cmd === 'list') {
    const includeExpired = v['include-expired'] === true;
    const res = await client.request<LeaseListResponse | LeaseSummary[]>({
      method: 'GET',
      path: '/api/v1/leases',
      query: includeExpired ? { include_expired: true } : undefined,
    });

    const leases = Array.isArray(res) ? res : Array.isArray(res.leases) ? res.leases : [];
    const payload = Array.isArray(res) ? { leases } : res;

    outputResult(payload, {
      ...outOpts,
      quietValues: leases.map((l) => String(l.lease_id)),
      tableLines: formatTable(
        ['LEASE_ID', 'STATUS', 'EXPIRES_AT', 'REASON'],
        leases.map((l) => [
          String(l.lease_id ?? ''),
          String(l.status ?? ''),
          String(l.expires_at ?? ''),
          String(l.reason ?? '-'),
        ]),
      ),
    });
    return 0;
  }

  if (cmd === 'status') {
    const res = await client.request<ProxyStatusResponse>({
      method: 'GET',
      path: '/api/v1/status',
    });

    const proxyEndpoint =
      res.proxy_host && res.proxy_port !== undefined
        ? `${res.proxy_host}:${res.proxy_port}`
        : String(res.proxy_host ?? '-');
    const syncAge =
      res.data_plane_sync_age_seconds === null || res.data_plane_sync_age_seconds === undefined
        ? 'unknown'
        : `${res.data_plane_sync_age_seconds}s`;
    const activeLeases =
      res.active_lease_count !== undefined && res.max_active_leases !== undefined
        ? `${res.active_lease_count}/${res.max_active_leases}`
        : String(res.active_lease_count ?? '-');

    outputResult(res, {
      ...outOpts,
      quietValues: [res.healthy ? 'healthy' : 'unhealthy'],
      tableLines: formatTable(
        ['FIELD', 'VALUE'],
        [
          ['HEALTHY', String(res.healthy ?? false)],
          ['KILL_SWITCH_ACTIVE', String(res.kill_switch_active ?? false)],
          ['SYNC_AGE', syncAge],
          ['PROXY_ENDPOINT', proxyEndpoint],
          ['ACTIVE_LEASES', activeLeases],
        ],
      ),
    });
    return 0;
  }

  throw new KazeClientError(
    'unknown_command',
    `Unknown command "${cmd}". Run "kaze --help" for usage.`,
    2,
  );
}

export async function main(argv: string[]): Promise<void> {
  const forceJson = argv.includes('--json');
  try {
    const code = await runCli(argv);
    process.exitCode = code;
  } catch (err) {
    const exitCode = err instanceof KazeClientError ? err.exitCode : 1;
    const errorCode = err instanceof KazeClientError ? err.errorCode : 'internal_error';
    const message = redactString(
      err instanceof Error ? err.message : sanitizeErrorMessage(err),
    );
    if (forceJson || !process.stdout.isTTY) {
      process.stderr.write(`${JSON.stringify({ error: { code: errorCode, message } })}\n`);
    } else {
      process.stderr.write(`Error [${errorCode}]: ${message}\n`);
    }
    process.exitCode = exitCode;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  await main(process.argv.slice(2));
}
