import {
  constantTimeEqualSha256,
  parseCallerToken,
  verifyCallerSecret,
} from './crypto.ts';
import {
  getCallerById,
  getSyncSnapshot,
  getSystemState,
  insertTrafficEventsBatch,
  recordNodeHeartbeat,
} from './db.ts';
import { handleMcpRequest } from './mcp.ts';
import { buildLlmsTxt, buildOpenApiDocument } from './ops/catalog.ts';
import { executeOperation, getProxyEndpoint } from './ops/handlers.ts';
import {
  AppError,
  type Actor,
  type Env,
  type TrafficEventInput,
  type WorkerRuntimeOptions,
} from './types.ts';

const HSTS_HEADER = 'max-age=31536000; includeSubDomains';
const MAX_TRAFFIC_BATCH = 100;

function securityHeaders(extra?: Record<string, string>): Record<string, string> {
  return {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Strict-Transport-Security': HSTS_HEADER,
    ...(extra ?? {}),
  };
}

function jsonResponse(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...securityHeaders(extraHeaders),
    },
  });
}

function notFoundResponse(): Response {
  return jsonResponse(
    {
      error: {
        code: 'not_found',
        message: 'Not found',
      },
    },
    404,
  );
}

function errorResponse(err: unknown): Response {
  if (err instanceof AppError && err.statusCode === 404 && err.code === 'not_found') {
    return notFoundResponse();
  }
  const appErr =
    err instanceof AppError
      ? err
      : new AppError('INTERNAL', 'internal_error', 'Internal server error', 500);
  return jsonResponse(
    {
      error: {
        code: appErr.code,
        message: appErr.message,
      },
    },
    appErr.statusCode,
  );
}

/**
 * Explicit path normalization guard (F-11):
 * Decodes percent-encoding once, collapses duplicate slashes, rejects encoded slashes/traversal,
 * and rejects any non-canonical spelling or retired public admin path with uniform 404.
 */
function normalizeAndCheckPath(rawPathname: string): string | null {
  if (/%2f|%5c|%00/i.test(rawPathname)) {
    return null;
  }
  let decoded: string;
  try {
    decoded = decodeURIComponent(rawPathname);
  } catch {
    return null;
  }
  if (decoded.includes('\\') || /(^|\/)\.\.?(\/|$)/.test(decoded)) {
    return null;
  }
  const collapsed = decoded.replace(/\/{2,}/g, '/');
  if (collapsed !== rawPathname) {
    return null;
  }
  const lower = collapsed.toLowerCase();
  if (
    lower === '/admin' ||
    lower.startsWith('/admin/') ||
    lower === '/api/v1/admin' ||
    lower.startsWith('/api/v1/admin/') ||
    lower.startsWith('/.well-known/cloudflare-access')
  ) {
    return null;
  }
  return collapsed;
}

function assertJsonContentType(req: Request): void {
  const ct = (req.headers.get('Content-Type') ?? '').trim().toLowerCase();
  if (ct !== 'application/json' && !ct.startsWith('application/json;')) {
    throw new AppError(
      'VALIDATION',
      'unsupported_media_type',
      'Content-Type must be application/json',
      415,
    );
  }
}

async function readJsonBody(req: Request): Promise<Record<string, unknown>> {
  assertJsonContentType(req);
  const text = await req.text();
  if (!text.trim()) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new AppError('VALIDATION', 'invalid_json', 'Request body must be valid JSON', 400);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new AppError('VALIDATION', 'invalid_json', 'Request body must be a JSON object', 400);
  }
  return parsed as Record<string, unknown>;
}

function invalidCredentialsError(): AppError {
  return new AppError('UNAUTHORIZED', 'invalid_credentials', 'Authentication failed', 401);
}

/**
 * Authenticates caller Bearer tokens, collapsing ALL unauthenticated/invalid/disabled/expired
 * failures into a single uniform 401 invalid_credentials response (F-12).
 */
async function authenticateCallerBearer(req: Request, env: Env, nowSec: number): Promise<Actor> {
  const authHeader = req.headers.get('Authorization') ?? '';
  if (!authHeader.startsWith('Bearer ')) {
    throw invalidCredentialsError();
  }
  const rawToken = authHeader.slice('Bearer '.length).trim();
  const parsed = parseCallerToken(rawToken);
  if (!parsed) {
    throw invalidCredentialsError();
  }
  const caller = await getCallerById(env.DB, parsed.callerId);
  if (!caller) {
    throw invalidCredentialsError();
  }
  const ok = await verifyCallerSecret(env.MASTER_PEPPER, parsed.callerId, parsed.secret, caller.token_hash);
  if (!ok) {
    throw invalidCredentialsError();
  }
  if (caller.enabled !== 1 || caller.revoked_at !== null) {
    throw invalidCredentialsError();
  }
  if (caller.expires_at !== null && nowSec >= caller.expires_at) {
    throw invalidCredentialsError();
  }
  return {
    kind: 'caller',
    id: caller.caller_id,
    caller,
  };
}

/**
 * Authenticates /internal/sync, /internal/heartbeat, and /internal/events using
 * SHA-256 constant-time comparison against NODE_SYNC_SECRET.
 * Returns uniform 404 on missing/invalid auth so internal routes are non-discoverable.
 */
async function authenticateNodeSync(req: Request, env: Env): Promise<void> {
  const secret = env.NODE_SYNC_SECRET?.trim() ?? '';
  if (!secret || secret.length < 16) {
    throw new AppError('NOT_FOUND', 'not_found', 'Not found', 404);
  }
  const authHeader = req.headers.get('Authorization') ?? '';
  if (!authHeader.startsWith('Bearer ')) {
    throw new AppError('NOT_FOUND', 'not_found', 'Not found', 404);
  }
  const provided = authHeader.slice('Bearer '.length).trim();
  if (!provided || provided.startsWith('kz_')) {
    throw new AppError('NOT_FOUND', 'not_found', 'Not found', 404);
  }
  const match = await constantTimeEqualSha256(provided, secret);
  if (!match) {
    throw new AppError('NOT_FOUND', 'not_found', 'Not found', 404);
  }
}

/**
 * Authenticates /internal/admin/* using SHA-256 constant-time comparison against dedicated ADMIN_SECRET.
 * NEVER accepts kz_ caller tokens and returns uniform 404 on missing/invalid auth (F-02, F-12).
 */
async function authenticateAdminSecret(req: Request, env: Env): Promise<Actor> {
  const secret = env.ADMIN_SECRET?.trim() ?? '';
  if (!secret || secret.length < 16) {
    throw new AppError('NOT_FOUND', 'not_found', 'Not found', 404);
  }
  const authHeader = req.headers.get('Authorization') ?? '';
  if (!authHeader.startsWith('Bearer ')) {
    throw new AppError('NOT_FOUND', 'not_found', 'Not found', 404);
  }
  const provided = authHeader.slice('Bearer '.length).trim();
  if (!provided || provided.startsWith('kz_')) {
    throw new AppError('NOT_FOUND', 'not_found', 'Not found', 404);
  }
  const match = await constantTimeEqualSha256(provided, secret);
  if (!match) {
    throw new AppError('NOT_FOUND', 'not_found', 'Not found', 404);
  }
  const actorLabel = (req.headers.get('X-Kaze-Admin-Actor') ?? 'admin-ui')
    .replace(/[^A-Za-z0-9@._-]/g, '')
    .slice(0, 64) || 'admin-ui';
  return {
    kind: 'admin',
    id: actorLabel,
    email: actorLabel,
  };
}

function scrubSecretStrings(input: string): string {
  return input
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, '[REDACTED]')
    .replace(/Basic\s+[A-Za-z0-9+/=]+/gi, '[REDACTED]')
    .replace(/(https?:\/\/)([^:@/\s]+):([^@/\s]+)@/gi, '$1[REDACTED]@')
    .replace(/\bkz_[A-Za-z0-9._-]{4,}\b/g, '[REDACTED]')
    .replace(/\bv1\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b/g, '[REDACTED]');
}

function sanitizeEventString(value: unknown, maxLen: number): string {
  if (typeof value !== 'string') return '';
  return scrubSecretStrings(value.trim()).slice(0, maxLen);
}

function sanitizeNonNegInt(value: unknown, maxVal: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return 0;
  const n = Math.trunc(value);
  if (n < 0) return 0;
  return Math.min(n, maxVal);
}

function sanitizeTrafficEventsPayload(raw: Record<string, unknown>, nowSec: number): TrafficEventInput[] {
  const list = raw['events'];
  if (!Array.isArray(list)) {
    throw new AppError('VALIDATION', 'invalid_payload', 'events must be an array', 400);
  }
  if (list.length > MAX_TRAFFIC_BATCH) {
    throw new AppError(
      'VALIDATION',
      'batch_too_large',
      `events batch exceeds maximum size (${MAX_TRAFFIC_BATCH})`,
      400,
    );
  }

  const out: TrafficEventInput[] = [];
  for (const item of list) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new AppError('VALIDATION', 'invalid_payload', 'Each event must be an object', 400);
    }
    const obj = item as Record<string, unknown>;
    const eventName = sanitizeEventString(obj['event'], 64);
    if (!eventName) {
      throw new AppError('VALIDATION', 'invalid_payload', 'Each event must include a non-empty event name', 400);
    }
    const rawTs = typeof obj['ts'] === 'number' && Number.isFinite(obj['ts'])
      ? Math.trunc(obj['ts'])
      : nowSec;
    // Clamp absurd timestamps to within +/- 24h of server clock
    const clampedTs = Math.abs(rawTs - nowSec) > 86400 ? nowSec : rawTs;

    out.push({
      ts: clampedTs,
      event: eventName,
      caller_id: sanitizeEventString(obj['caller_id'], 64),
      lease_id: sanitizeEventString(obj['lease_id'], 64),
      target_host: sanitizeEventString(obj['target_host'], 253),
      target_port: sanitizeNonNegInt(obj['target_port'], 65535),
      resolved_ip: sanitizeEventString(obj['resolved_ip'], 64),
      verdict: sanitizeEventString(obj['verdict'], 32),
      bytes_in: sanitizeNonNegInt(obj['bytes_in'], Number.MAX_SAFE_INTEGER),
      bytes_out: sanitizeNonNegInt(obj['bytes_out'], Number.MAX_SAFE_INTEGER),
      duration_ms: sanitizeNonNegInt(obj['duration_ms'], 86_400_000),
      detail: sanitizeEventString(obj['detail'], 200),
    });
  }
  return out;
}

export function createWorkerHandler(opts?: WorkerRuntimeOptions) {
  return async function handleFetch(req: Request, env: Env): Promise<Response> {
    const nowSec = (opts?.nowSec ?? (() => Math.floor(Date.now() / 1000)))();
    const url = new URL(req.url);
    const method = req.method.toUpperCase();

    const path = normalizeAndCheckPath(url.pathname);
    if (path === null) {
      return notFoundResponse();
    }

    const { host: proxyHost, port: proxyPort, httpPort: proxyHttpPort } = getProxyEndpoint(env);
    const controlPlaneUrl = (env.CONTROL_PLANE_URL || url.origin).replace(/\/+$/, '');

    try {
      // Minimal health probe (F-13)
      if (method === 'GET' && path === '/healthz') {
        return jsonResponse({ ok: true });
      }

      // Caller-authenticated discovery endpoints (F-01: unauthenticated -> uniform 404)
      if (method === 'GET' && path === '/openapi.json') {
        try {
          await authenticateCallerBearer(req, env, nowSec);
        } catch {
          return notFoundResponse();
        }
        return jsonResponse(
          buildOpenApiDocument(controlPlaneUrl, proxyHost, proxyPort, proxyHttpPort),
        );
      }

      if (method === 'GET' && path === '/llms.txt') {
        try {
          await authenticateCallerBearer(req, env, nowSec);
        } catch {
          return notFoundResponse();
        }
        return new Response(buildLlmsTxt(controlPlaneUrl, proxyHost, proxyPort, proxyHttpPort), {
          status: 200,
          headers: {
            'Content-Type': 'text/plain; charset=utf-8',
            ...securityHeaders({ 'Cache-Control': 'private, no-store' }),
          },
        });
      }

      // Internal data-plane sync, heartbeat & traffic telemetry (NODE_SYNC_SECRET Bearer; miss -> 404)
      if (method === 'GET' && path === '/internal/sync') {
        await authenticateNodeSync(req, env);
        const sinceRaw = url.searchParams.get('since_version');
        const sinceVersion = sinceRaw !== null ? Number.parseInt(sinceRaw, 10) : NaN;
        const state = await getSystemState(env.DB);
        await recordNodeHeartbeat(env.DB, nowSec, state.sync_version, false);

        if (Number.isFinite(sinceVersion) && sinceVersion === state.sync_version) {
          return new Response(null, {
            status: 304,
            headers: securityHeaders({
              'X-Kaze-Sync-Version': String(state.sync_version),
            }),
          });
        }
        const snapshot = await getSyncSnapshot(env.DB, nowSec);
        return jsonResponse(snapshot, 200, {
          'X-Kaze-Sync-Version': String(snapshot.sync_version),
        });
      }

      if (method === 'POST' && path === '/internal/heartbeat') {
        await authenticateNodeSync(req, env);
        const state = await getSystemState(env.DB);
        await recordNodeHeartbeat(env.DB, nowSec, state.sync_version, true);
        return jsonResponse({ ok: true, sync_version: state.sync_version, server_time: nowSec });
      }

      if (method === 'POST' && path === '/internal/events') {
        await authenticateNodeSync(req, env);
        const body = await readJsonBody(req);
        const events = sanitizeTrafficEventsPayload(body, nowSec);
        const accepted = await insertTrafficEventsBatch(env.DB, events, nowSec);
        return jsonResponse({ ok: true, accepted });
      }

      // Internal Admin API (/internal/admin/* — dedicated ADMIN_SECRET only; miss -> uniform 404)
      if (path.startsWith('/internal/admin/')) {
        const admin = await authenticateAdminSecret(req, env);

        if (method === 'GET' && path === '/internal/admin/status') {
          const res = await executeOperation('proxy.status', admin, {}, env, nowSec);
          return jsonResponse(res);
        }

        if (method === 'POST' && path === '/internal/admin/callers') {
          const body = await readJsonBody(req);
          const res = await executeOperation('admin.caller.create', admin, body, env, nowSec);
          return jsonResponse(res, body['dry_run'] === true ? 200 : 201);
        }

        if (method === 'GET' && path === '/internal/admin/callers') {
          const res = await executeOperation('admin.caller.list', admin, {}, env, nowSec);
          return jsonResponse(res);
        }

        const callerMatch = /^\/internal\/admin\/callers\/([^/]+)$/.exec(path);
        if (callerMatch) {
          const callerId = callerMatch[1]!;
          if (method === 'PATCH') {
            const body = await readJsonBody(req);
            const res = await executeOperation(
              'admin.caller.update',
              admin,
              { ...body, caller_id: callerId },
              env,
              nowSec,
            );
            return jsonResponse(res);
          }
          if (method === 'DELETE') {
            const dryRun = url.searchParams.get('dry_run') === 'true';
            const res = await executeOperation(
              'admin.caller.revoke',
              admin,
              { caller_id: callerId, ...(dryRun ? { dry_run: true } : {}) },
              env,
              nowSec,
            );
            return jsonResponse(res);
          }
        }

        if (method === 'GET' && path === '/internal/admin/leases') {
          const includeExpired = url.searchParams.get('include_expired') === 'true';
          const res = await executeOperation('lease.list', admin, { include_expired: includeExpired }, env, nowSec);
          return jsonResponse(res);
        }

        const adminLeaseActivityMatch = /^\/internal\/admin\/leases\/([^/]+)\/activity$/.exec(path);
        if (method === 'GET' && adminLeaseActivityMatch) {
          const input: Record<string, unknown> = { lease_id: adminLeaseActivityMatch[1]! };
          const limitRaw = url.searchParams.get('limit');
          if (limitRaw !== null) {
            const parsed = Number.parseInt(limitRaw, 10);
            if (!Number.isFinite(parsed)) {
              throw new AppError('VALIDATION', 'invalid_limit', 'limit must be an integer', 400);
            }
            input['limit'] = parsed;
          }
          const verdict = url.searchParams.get('verdict');
          if (verdict !== null && verdict.trim() !== '') {
            input['verdict'] = verdict.trim();
          }
          const res = await executeOperation('lease.activity', admin, input, env, nowSec);
          return jsonResponse(res);
        }

        const adminLeaseMatch = /^\/internal\/admin\/leases\/([^/]+)$/.exec(path);
        if (method === 'DELETE' && adminLeaseMatch) {
          const leaseId = adminLeaseMatch[1]!;
          const dryRun = url.searchParams.get('dry_run') === 'true';
          const res = await executeOperation(
            'lease.revoke',
            admin,
            { lease_id: leaseId, ...(dryRun ? { dry_run: true } : {}) },
            env,
            nowSec,
          );
          return jsonResponse(res);
        }

        if (method === 'PUT' && path === '/internal/admin/kill-switch') {
          const body = await readJsonBody(req);
          const res = await executeOperation('admin.kill_switch.set', admin, body, env, nowSec);
          return jsonResponse(res);
        }

        if (method === 'GET' && path === '/internal/admin/audit') {
          const limitRaw = url.searchParams.get('limit');
          const input: Record<string, unknown> = {};
          if (limitRaw !== null) {
            const parsed = Number.parseInt(limitRaw, 10);
            if (!Number.isFinite(parsed)) {
              throw new AppError('VALIDATION', 'invalid_limit', 'limit must be an integer', 400);
            }
            input['limit'] = parsed;
          }
          const res = await executeOperation('admin.audit.list', admin, input, env, nowSec);
          return jsonResponse(res);
        }

        if (method === 'GET' && path === '/internal/admin/traffic') {
          const input: Record<string, unknown> = {};
          const limitRaw = url.searchParams.get('limit');
          if (limitRaw !== null) {
            const parsed = Number.parseInt(limitRaw, 10);
            if (!Number.isFinite(parsed)) {
              throw new AppError('VALIDATION', 'invalid_limit', 'limit must be an integer', 400);
            }
            input['limit'] = parsed;
          }
          const callerId = url.searchParams.get('caller_id');
          if (callerId !== null && callerId.trim() !== '') {
            input['caller_id'] = callerId.trim();
          }
          const leaseId = url.searchParams.get('lease_id');
          if (leaseId !== null && leaseId.trim() !== '') {
            input['lease_id'] = leaseId.trim();
          }
          const verdict = url.searchParams.get('verdict');
          if (verdict !== null && verdict.trim() !== '') {
            input['verdict'] = verdict.trim();
          }
          const host = url.searchParams.get('host');
          if (host !== null && host.trim() !== '') {
            input['host'] = host.trim();
          }
          const res = await executeOperation('admin.traffic.list', admin, input, env, nowSec);
          return jsonResponse(res);
        }

        return notFoundResponse();
      }

      // Remote MCP (Streamable HTTP JSON-RPC 2.0, caller Bearer only)
      if (method === 'POST' && path === '/mcp') {
        const caller = await authenticateCallerBearer(req, env, nowSec);
        assertJsonContentType(req);
        return await handleMcpRequest(req, caller, env, nowSec);
      }

      // Caller REST API (/api/v1/*)
      if (method === 'POST' && path === '/api/v1/leases') {
        const caller = await authenticateCallerBearer(req, env, nowSec);
        const body = await readJsonBody(req);
        const res = await executeOperation('lease.mint', caller, body, env, nowSec);
        return jsonResponse(res, body['dry_run'] === true ? 200 : 201);
      }

      if (method === 'GET' && path === '/api/v1/leases') {
        const caller = await authenticateCallerBearer(req, env, nowSec);
        const includeExpired = url.searchParams.get('include_expired') === 'true';
        const res = await executeOperation('lease.list', caller, { include_expired: includeExpired }, env, nowSec);
        return jsonResponse(res);
      }

      const leaseActivityMatch = /^\/api\/v1\/leases\/([^/]+)\/activity$/.exec(path);
      if (method === 'GET' && leaseActivityMatch) {
        const caller = await authenticateCallerBearer(req, env, nowSec);
        const input: Record<string, unknown> = { lease_id: leaseActivityMatch[1]! };
        const limitRaw = url.searchParams.get('limit');
        if (limitRaw !== null) {
          const parsed = Number.parseInt(limitRaw, 10);
          if (!Number.isFinite(parsed)) {
            throw new AppError('VALIDATION', 'invalid_limit', 'limit must be an integer', 400);
          }
          input['limit'] = parsed;
        }
        const verdict = url.searchParams.get('verdict');
        if (verdict !== null && verdict.trim() !== '') {
          input['verdict'] = verdict.trim();
        }
        const res = await executeOperation('lease.activity', caller, input, env, nowSec);
        return jsonResponse(res);
      }

      const leaseMatch = /^\/api\/v1\/leases\/([^/]+)$/.exec(path);
      if (method === 'DELETE' && leaseMatch) {
        const caller = await authenticateCallerBearer(req, env, nowSec);
        const leaseId = leaseMatch[1]!;
        const dryRun = url.searchParams.get('dry_run') === 'true';
        const res = await executeOperation(
          'lease.revoke',
          caller,
          { lease_id: leaseId, ...(dryRun ? { dry_run: true } : {}) },
          env,
          nowSec,
        );
        return jsonResponse(res);
      }

      if (method === 'GET' && path === '/api/v1/status') {
        const caller = await authenticateCallerBearer(req, env, nowSec);
        const res = await executeOperation('proxy.status', caller, {}, env, nowSec);
        return jsonResponse(res);
      }

      return notFoundResponse();
    } catch (err) {
      return errorResponse(err);
    }
  };
}

const defaultHandler = createWorkerHandler();

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return defaultHandler(request, env);
  },
};
