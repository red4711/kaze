import {
  generateCallerToken,
  generateLeaseId,
  hashCallerSecret,
  signLeaseCredential,
} from '../crypto.ts';
import {
  appendAuditEvent,
  bumpSyncVersion,
  countActiveLeasesForCaller,
  countAllActiveLeases,
  countRecentMintsForCaller,
  getCallerById,
  getCallerByName,
  getLeaseById,
  getSystemState,
  insertCaller,
  insertLeaseAtomic,
  listAuditEvents,
  listCallers,
  listLeases,
  queryLeaseActivity,
  queryTrafficEvents,
  revokeCallerAndLeases,
  revokeLease,
  setKillSwitch,
  updateCaller,
} from '../db.ts';
import {
  AppError,
  GLOBAL_DEFAULT_TTL_SEC,
  GLOBAL_MAX_TTL_SEC,
  SYNC_MAX_PROPAGATION_SEC,
  SYNC_STALE_THRESHOLD_SEC,
  type Actor,
  type CallerRecord,
  type Env,
  type LeaseRecord,
} from '../types.ts';
import { OPERATIONS_BY_ID, validateOperationInput } from './catalog.ts';

function normalizeDomainPattern(d: string): string {
  return d.trim().toLowerCase().replace(/\.$/, '');
}

function parseDomainsJson(raw: string | null): string[] | null {
  if (!raw) return null;
  try {
    const arr = JSON.parse(raw);
    if (!Array.isArray(arr) || arr.length === 0) return null;
    return arr.map((x) => normalizeDomainPattern(String(x)));
  } catch {
    return null;
  }
}

function domainPatternCoveredBy(requested: string, policyList: readonly string[]): boolean {
  const req = normalizeDomainPattern(requested);
  for (const rawRule of policyList) {
    const rule = normalizeDomainPattern(rawRule);
    if (req === rule) return true;
    if (rule.startsWith('*.')) {
      const suffix = rule.slice(1); // ".example.com"
      if (req.startsWith('*.')) {
        const reqSuffix = req.slice(1);
        if (reqSuffix === suffix || reqSuffix.endsWith(suffix)) return true;
      } else if (req.endsWith(suffix) && req.length > suffix.length) {
        return true;
      }
    }
  }
  return false;
}

function serializeCaller(c: CallerRecord) {
  return {
    caller_id: c.caller_id,
    name: c.name,
    enabled: c.enabled === 1,
    default_ttl_sec: c.default_ttl_sec,
    max_ttl_sec: c.max_ttl_sec,
    max_active_leases: c.max_active_leases,
    max_mints_per_hour: c.max_mints_per_hour,
    allow_http_80: c.allow_http_80 === 1,
    allowed_domains: parseDomainsJson(c.allowed_domains_json),
    created_at: c.created_at,
    updated_at: c.updated_at,
    expires_at: c.expires_at,
    revoked_at: c.revoked_at,
  };
}

function serializeLease(l: LeaseRecord, nowSec: number) {
  const status =
    l.revoked_at !== null
      ? 'revoked'
      : nowSec >= l.expires_at
        ? 'expired'
        : 'active';
  return {
    lease_id: l.lease_id,
    caller_id: l.caller_id,
    created_at: l.created_at,
    expires_at: l.expires_at,
    revoked_at: l.revoked_at,
    allow_http_80: l.allow_http_80 === 1,
    allowed_domains: parseDomainsJson(l.allowed_domains_json) ?? [],
    reason: l.reason,
    status,
  };
}

export function getProxyEndpoint(env: Env): {
  host: string;
  port: number;
  httpPort: number | null;
} {
  const host = (env.PROXY_HOST || 'kaze.example.invalid').trim();
  const port = Number.parseInt(env.PROXY_PORT || '8443', 10) || 8443;
  const rawHttp = (env.PROXY_HTTP_PORT ?? '').trim();
  const parsedHttp = rawHttp ? Number.parseInt(rawHttp, 10) : NaN;
  const httpPort =
    Number.isInteger(parsedHttp) && parsedHttp >= 1 && parsedHttp <= 65535 ? parsedHttp : null;
  return { host, port, httpPort };
}

export async function executeOperation(
  opId: string,
  actor: Actor,
  rawInput: unknown,
  env: Env,
  nowSec: number,
): Promise<Record<string, unknown>> {
  const descriptor = OPERATIONS_BY_ID.get(opId);
  if (!descriptor) {
    throw new AppError('NOT_FOUND', 'unknown_operation', `Unknown operation "${opId}"`, 404);
  }

  // Enforce strict caller vs admin privilege boundary
  if (descriptor.auth === 'admin' && actor.kind !== 'admin') {
    throw new AppError(
      'FORBIDDEN',
      'admin_required',
      `Operation "${opId}" requires admin authentication`,
      403,
    );
  }
  if (descriptor.auth === 'caller' && actor.kind !== 'caller') {
    throw new AppError(
      'FORBIDDEN',
      'caller_token_required',
      `Operation "${opId}" requires a caller API token`,
      403,
    );
  }

  const input = validateOperationInput(descriptor, rawInput);
  const dryRun = input['dry_run'] === true;

  switch (opId) {
    case 'lease.mint':
      return handleLeaseMint(actor, input, env, nowSec, dryRun);
    case 'lease.revoke':
      return handleLeaseRevoke(actor, input, env, nowSec, dryRun);
    case 'lease.list':
      return handleLeaseList(actor, input, env, nowSec);
    case 'lease.activity':
      return handleLeaseActivity(actor, input, env, nowSec);
    case 'proxy.status':
      return handleProxyStatus(actor, env, nowSec);
    case 'admin.caller.create':
      return handleAdminCallerCreate(actor, input, env, nowSec, dryRun);
    case 'admin.caller.list':
      return handleAdminCallerList(env);
    case 'admin.caller.update':
      return handleAdminCallerUpdate(actor, input, env, nowSec, dryRun);
    case 'admin.caller.revoke':
      return handleAdminCallerRevoke(actor, input, env, nowSec, dryRun);
    case 'admin.kill_switch.set':
      return handleAdminKillSwitchSet(actor, input, env, nowSec, dryRun);
    case 'admin.audit.list':
      return handleAdminAuditList(input, env);
    case 'admin.traffic.list':
      return handleAdminTrafficList(input, env, nowSec);
    default:
      throw new AppError('NOT_FOUND', 'unknown_operation', `Unhandled operation "${opId}"`, 404);
  }
}

async function handleLeaseMint(
  actor: Actor,
  input: Record<string, unknown>,
  env: Env,
  nowSec: number,
  dryRun: boolean,
): Promise<Record<string, unknown>> {
  const caller = actor.caller;
  if (!caller) {
    throw new AppError('UNAUTHORIZED', 'caller_missing', 'Caller context missing', 401);
  }

  if (caller.enabled !== 1 || caller.revoked_at !== null) {
    throw new AppError('FORBIDDEN', 'caller_disabled', 'Caller token is disabled or revoked', 403);
  }
  if (caller.expires_at !== null && nowSec >= caller.expires_at) {
    throw new AppError('FORBIDDEN', 'caller_expired', 'Caller token has expired', 403);
  }

  const state = await getSystemState(env.DB);
  if (state.kill_switch === 1) {
    throw new AppError(
      'SERVICE_UNAVAILABLE',
      'kill_switch_active',
      'Proxy kill-switch is currently active; new leases are blocked',
      503,
    );
  }

  const requestedTtl =
    typeof input['ttl_seconds'] === 'number' ? input['ttl_seconds'] : caller.default_ttl_sec;
  const effectiveMaxTtl = Math.min(caller.max_ttl_sec, GLOBAL_MAX_TTL_SEC);
  if (requestedTtl > effectiveMaxTtl) {
    throw new AppError(
      'FORBIDDEN',
      'ttl_exceeds_policy',
      `Requested ttl_seconds (${requestedTtl}) exceeds caller ceiling (${effectiveMaxTtl})`,
      403,
    );
  }

  const allowHttp80 = input['allow_http_80'] === true;
  if (allowHttp80 && caller.allow_http_80 !== 1) {
    throw new AppError(
      'FORBIDDEN',
      'http_80_not_permitted',
      'Caller policy does not allow destination port 80',
      403,
    );
  }

  // Domain policy enforcement: if caller has a domain allowlist, requested domains MUST be a subset
  // (and omitting allowed_domains inherits the caller's allowlist so callers cannot bypass restrictions).
  const callerDomains = parseDomainsJson(caller.allowed_domains_json);
  const requestedDomainsRaw = Array.isArray(input['allowed_domains'])
    ? (input['allowed_domains'] as string[]).map(normalizeDomainPattern)
    : null;
  let effectiveDomains: string[] = [];

  if (callerDomains && callerDomains.length > 0) {
    if (!requestedDomainsRaw || requestedDomainsRaw.length === 0) {
      effectiveDomains = [...callerDomains];
    } else {
      for (const dom of requestedDomainsRaw) {
        if (!domainPatternCoveredBy(dom, callerDomains)) {
          throw new AppError(
            'FORBIDDEN',
            'domain_not_permitted',
            `Requested domain "${dom}" is outside caller allowed_domains policy`,
            403,
          );
        }
      }
      effectiveDomains = [...new Set(requestedDomainsRaw)];
    }
  } else if (requestedDomainsRaw && requestedDomainsRaw.length > 0) {
    effectiveDomains = [...new Set(requestedDomainsRaw)];
  }

  const reason = typeof input['reason'] === 'string' ? input['reason'].trim() : '';
  const { host, port, httpPort } = getProxyEndpoint(env);
  const expiresAt = nowSec + requestedTtl;
  const allowedPorts = allowHttp80 ? [443, 80] : [443];

  if (dryRun) {
    const activeCount = await countActiveLeasesForCaller(env.DB, caller.caller_id, nowSec);
    if (activeCount >= caller.max_active_leases) {
      throw new AppError(
        'CONFLICT',
        'max_active_leases_reached',
        `Active lease limit (${caller.max_active_leases}) reached; revoke an existing lease first`,
        409,
      );
    }
    const recentMints = await countRecentMintsForCaller(env.DB, caller.caller_id, nowSec - 3600);
    if (recentMints >= caller.max_mints_per_hour) {
      throw new AppError(
        'RATE_LIMITED',
        'hourly_mint_limit_reached',
        `Hourly mint limit (${caller.max_mints_per_hour}/hr) reached`,
        429,
      );
    }
    return {
      dry_run: true,
      caller_id: caller.caller_id,
      host,
      port,
      ...(httpPort !== null ? { http_port: httpPort } : {}),
      scheme: 'https',
      schemes: httpPort !== null ? ['https', 'http'] : ['https'],
      ttl_seconds: requestedTtl,
      expires_at: expiresAt,
      allowed_ports: allowedPorts,
      allowed_domains: effectiveDomains,
      reason,
      active_lease_count: activeCount,
      max_active_leases: caller.max_active_leases,
    };
  }

  const leaseId = generateLeaseId();
  const { username, password } = await signLeaseCredential(env.ED25519_PRIVATE_KEY_B64, {
    lid: leaseId,
    cid: caller.caller_id,
    iat: nowSec,
    exp: expiresAt,
    p80: allowHttp80 ? 1 : 0,
    dom: effectiveDomains,
  });

  // Atomic check-and-insert in D1 so concurrent mints can never exceed policy ceilings.
  const inserted = await insertLeaseAtomic(
    env.DB,
    {
      lease_id: leaseId,
      caller_id: caller.caller_id,
      created_at: nowSec,
      expires_at: expiresAt,
      revoked_at: null,
      allow_http_80: allowHttp80 ? 1 : 0,
      allowed_domains_json: effectiveDomains.length > 0 ? JSON.stringify(effectiveDomains) : null,
      reason,
    },
    {
      nowSec,
      maxActiveLeases: caller.max_active_leases,
      maxMintsPerHour: caller.max_mints_per_hour,
    },
  );

  if (!inserted) {
    const activeCount = await countActiveLeasesForCaller(env.DB, caller.caller_id, nowSec);
    if (activeCount >= caller.max_active_leases) {
      throw new AppError(
        'CONFLICT',
        'max_active_leases_reached',
        `Active lease limit (${caller.max_active_leases}) reached; revoke an existing lease first`,
        409,
      );
    }
    throw new AppError(
      'RATE_LIMITED',
      'hourly_mint_limit_reached',
      `Hourly mint limit (${caller.max_mints_per_hour}/hr) reached`,
      429,
    );
  }

  await appendAuditEvent(env.DB, {
    ts: nowSec,
    actor_kind: 'caller',
    actor_id: caller.caller_id,
    action: 'lease.mint',
    target_id: leaseId,
    outcome: 'ok',
    detail: `ttl=${requestedTtl} p80=${allowHttp80 ? 1 : 0} dom_count=${effectiveDomains.length}`,
  });

  const proxyUrl = `https://${username}:${password}@${host}:${port}`;
  const proxyObj = {
    host,
    port,
    scheme: 'https' as const,
    username,
    password,
  };
  const httpFields =
    httpPort !== null
      ? {
          proxy_url_http: `http://${username}:${password}@${host}:${httpPort}`,
          http_port: httpPort,
          proxy_http: {
            host,
            port: httpPort,
            scheme: 'http' as const,
            username,
            password,
          },
        }
      : {};

  return {
    lease_id: leaseId,
    proxy_url: proxyUrl,
    ...httpFields,
    host,
    port,
    scheme: 'https',
    proxy: proxyObj,
    expires_at: expiresAt,
    ttl_seconds: requestedTtl,
    allowed_ports: allowedPorts,
    allowed_domains: effectiveDomains,
    note:
      httpPort !== null
        ? 'Treat proxy_url, proxy_url_http, and password fields as secrets; never log them. Prefer proxy_url (HTTPS) for clients supporting TLS-to-proxy; use proxy_url_http / proxy_http (plain HTTP CONNECT) only for clients that cannot speak TLS-to-proxy. Revokes new connections within <=10s; existing tunnels drain at idle timeout (120s).'
        : 'Treat proxy_url and password fields as secrets; never log them. Revokes new connections within <=10s; existing tunnels drain at idle timeout (120s).',
  };
}

async function handleLeaseRevoke(
  actor: Actor,
  input: Record<string, unknown>,
  env: Env,
  nowSec: number,
  dryRun: boolean,
): Promise<Record<string, unknown>> {
  const leaseId = String(input['lease_id']);
  const lease = await getLeaseById(env.DB, leaseId);
  if (!lease) {
    throw new AppError('NOT_FOUND', 'lease_not_found', `Lease "${leaseId}" not found`, 404);
  }
  if (actor.kind === 'caller' && lease.caller_id !== actor.id) {
    throw new AppError('FORBIDDEN', 'lease_not_owned', 'Callers may revoke only their own leases', 403);
  }

  if (dryRun) {
    return {
      dry_run: true,
      lease_id: lease.lease_id,
      caller_id: lease.caller_id,
      already_revoked: lease.revoked_at !== null,
      propagation_max_seconds: SYNC_MAX_PROPAGATION_SEC,
    };
  }

  const { revokedAt, syncVersion } = await revokeLease(env.DB, leaseId, nowSec);
  await appendAuditEvent(env.DB, {
    ts: nowSec,
    actor_kind: actor.kind,
    actor_id: actor.id,
    action: 'lease.revoke',
    target_id: leaseId,
    outcome: 'ok',
    detail: `sync_version=${syncVersion}`,
  });

  return {
    lease_id: leaseId,
    revoked: true,
    revoked_at: revokedAt,
    sync_version: syncVersion,
    propagation_max_seconds: SYNC_MAX_PROPAGATION_SEC,
  };
}

async function handleLeaseList(
  actor: Actor,
  input: Record<string, unknown>,
  env: Env,
  nowSec: number,
): Promise<Record<string, unknown>> {
  const includeExpired = input['include_expired'] === true;
  const rows = await listLeases(env.DB, {
    callerId: actor.kind === 'caller' ? actor.id : undefined,
    includeExpired,
    nowSec,
  });
  return {
    leases: rows.map((r) => serializeLease(r, nowSec)),
  };
}

async function handleLeaseActivity(
  actor: Actor,
  input: Record<string, unknown>,
  env: Env,
  nowSec: number,
): Promise<Record<string, unknown>> {
  const leaseId = String(input['lease_id']);
  const lease = await getLeaseById(env.DB, leaseId);
  // Strict 404 on unknown lease OR another caller's lease (zero existence oracle).
  if (!lease || (actor.kind === 'caller' && lease.caller_id !== actor.id)) {
    throw new AppError('NOT_FOUND', 'lease_not_found', `Lease "${leaseId}" not found`, 404);
  }

  const limit = typeof input['limit'] === 'number' ? input['limit'] : 50;
  const verdict = typeof input['verdict'] === 'string' ? input['verdict'].trim() : undefined;
  const { events, summary } = await queryLeaseActivity(env.DB, {
    leaseId: lease.lease_id,
    callerId: lease.caller_id,
    limit,
    verdict,
  });

  const status =
    lease.revoked_at !== null
      ? 'revoked'
      : nowSec >= lease.expires_at
        ? 'expired'
        : 'active';

  return {
    lease_id: lease.lease_id,
    status,
    created_at: lease.created_at,
    expires_at: lease.expires_at,
    revoked_at: lease.revoked_at,
    summary,
    events: events.map((r) => ({
      ts: r.ts,
      ts_iso: new Date(r.ts * 1000).toISOString(),
      event: r.event,
      target_host: r.target_host,
      target_port: r.target_port,
      ...(r.resolved_ip ? { resolved_ip: r.resolved_ip } : {}),
      verdict: r.verdict,
      bytes_in: r.bytes_in,
      bytes_out: r.bytes_out,
      detail: r.detail,
    })),
    telemetry_note:
      'allow_connect and deny_* rows record per-connection decisions; observer_stats rows carry 10s incremental byte/connection deltas. source_ip is not captured by the data-plane plugin (raw TCP relay without PROXY protocol v2).',
  };
}

async function handleProxyStatus(
  actor: Actor,
  env: Env,
  nowSec: number,
): Promise<Record<string, unknown>> {
  const state = await getSystemState(env.DB);
  const { host, port, httpPort } = getProxyEndpoint(env);
  const syncAge =
    state.last_node_sync_at !== null ? Math.max(0, nowSec - state.last_node_sync_at) : null;
  const syncFresh = syncAge !== null && syncAge <= SYNC_STALE_THRESHOLD_SEC;
  const killSwitchActive = state.kill_switch === 1;

  if (actor.kind === 'caller' && actor.caller) {
    const activeCount = await countActiveLeasesForCaller(env.DB, actor.caller.caller_id, nowSec);
    return {
      healthy: !killSwitchActive && syncFresh,
      kill_switch_active: killSwitchActive,
      data_plane_sync_age_seconds: syncAge,
      proxy_host: host,
      proxy_port: port,
      ...(httpPort !== null ? { proxy_http_port: httpPort } : {}),
      active_lease_count: activeCount,
      max_active_leases: actor.caller.max_active_leases,
    };
  }

  const totalActive = await countAllActiveLeases(env.DB, nowSec);
  return {
    healthy: !killSwitchActive && syncFresh,
    kill_switch_active: killSwitchActive,
    kill_switch_reason: state.kill_switch_reason,
    sync_version: state.sync_version,
    data_plane_sync_age_seconds: syncAge,
    proxy_host: host,
    proxy_port: port,
    ...(httpPort !== null ? { proxy_http_port: httpPort } : {}),
    active_lease_count: totalActive,
  };
}

async function handleAdminCallerCreate(
  actor: Actor,
  input: Record<string, unknown>,
  env: Env,
  nowSec: number,
  dryRun: boolean,
): Promise<Record<string, unknown>> {
  const name = String(input['name']).trim();
  const existing = await getCallerByName(env.DB, name);
  if (existing) {
    throw new AppError('CONFLICT', 'caller_exists', `Caller "${name}" already exists`, 409);
  }

  const maxTtl =
    typeof input['max_ttl_sec'] === 'number' ? input['max_ttl_sec'] : GLOBAL_MAX_TTL_SEC;
  const defaultTtl =
    typeof input['default_ttl_sec'] === 'number'
      ? input['default_ttl_sec']
      : Math.min(GLOBAL_DEFAULT_TTL_SEC, maxTtl);
  if (defaultTtl > maxTtl) {
    throw new AppError('VALIDATION', 'invalid_ttl_bounds', 'default_ttl_sec cannot exceed max_ttl_sec', 400);
  }

  const maxActive = typeof input['max_active_leases'] === 'number' ? input['max_active_leases'] : 3;
  const maxMintsPerHour =
    typeof input['max_mints_per_hour'] === 'number' ? input['max_mints_per_hour'] : 20;
  const allowHttp80 = input['allow_http_80'] === true;
  const allowedDomains = Array.isArray(input['allowed_domains'])
    ? [...new Set((input['allowed_domains'] as string[]).map(normalizeDomainPattern))]
    : null;
  const expiresAt = typeof input['expires_at'] === 'number' ? input['expires_at'] : null;

  if (dryRun) {
    return {
      dry_run: true,
      name,
      default_ttl_sec: defaultTtl,
      max_ttl_sec: maxTtl,
      max_active_leases: maxActive,
      max_mints_per_hour: maxMintsPerHour,
      allow_http_80: allowHttp80,
      allowed_domains: allowedDomains,
      expires_at: expiresAt,
    };
  }

  const { callerId, secret, token } = generateCallerToken();
  const tokenHash = await hashCallerSecret(env.MASTER_PEPPER, callerId, secret);
  const record: CallerRecord = {
    caller_id: callerId,
    name,
    token_hash: tokenHash,
    enabled: 1,
    default_ttl_sec: defaultTtl,
    max_ttl_sec: maxTtl,
    max_active_leases: maxActive,
    max_mints_per_hour: maxMintsPerHour,
    allow_http_80: allowHttp80 ? 1 : 0,
    allowed_domains_json: allowedDomains && allowedDomains.length > 0 ? JSON.stringify(allowedDomains) : null,
    created_at: nowSec,
    updated_at: nowSec,
    expires_at: expiresAt,
    revoked_at: null,
  };

  await insertCaller(env.DB, record);
  await appendAuditEvent(env.DB, {
    ts: nowSec,
    actor_kind: 'admin',
    actor_id: actor.id,
    action: 'admin.caller.create',
    target_id: callerId,
    outcome: 'ok',
    detail: `name=${name}`,
  });

  return {
    caller: serializeCaller(record),
    api_token: token,
    note: 'Store api_token securely now; it will never be shown again.',
  };
}

async function handleAdminCallerList(env: Env): Promise<Record<string, unknown>> {
  const callers = await listCallers(env.DB);
  return {
    callers: callers.map(serializeCaller),
  };
}

async function handleAdminCallerUpdate(
  actor: Actor,
  input: Record<string, unknown>,
  env: Env,
  nowSec: number,
  dryRun: boolean,
): Promise<Record<string, unknown>> {
  const callerId = String(input['caller_id']);
  const existing = await getCallerById(env.DB, callerId);
  if (!existing) {
    throw new AppError('NOT_FOUND', 'caller_not_found', `Caller "${callerId}" not found`, 404);
  }
  if (existing.revoked_at !== null && input['enabled'] === true) {
    throw new AppError(
      'CONFLICT',
      'caller_revoked',
      'Revoked callers cannot be re-enabled; create a new caller token instead',
      409,
    );
  }

  const nextMaxTtl =
    typeof input['max_ttl_sec'] === 'number' ? input['max_ttl_sec'] : existing.max_ttl_sec;
  const nextDefaultTtl =
    typeof input['default_ttl_sec'] === 'number'
      ? input['default_ttl_sec']
      : Math.min(existing.default_ttl_sec, nextMaxTtl);
  if (nextDefaultTtl > nextMaxTtl) {
    throw new AppError('VALIDATION', 'invalid_ttl_bounds', 'default_ttl_sec cannot exceed max_ttl_sec', 400);
  }

  const nextEnabled =
    typeof input['enabled'] === 'boolean' ? (input['enabled'] ? 1 : 0) : existing.enabled;
  const nextMaxActive =
    typeof input['max_active_leases'] === 'number'
      ? input['max_active_leases']
      : existing.max_active_leases;
  const nextMaxMints =
    typeof input['max_mints_per_hour'] === 'number'
      ? input['max_mints_per_hour']
      : existing.max_mints_per_hour;
  const nextAllow80 =
    typeof input['allow_http_80'] === 'boolean'
      ? input['allow_http_80']
        ? 1
        : 0
      : existing.allow_http_80;
  let nextDomainsJson = existing.allowed_domains_json;
  if (input['allowed_domains'] === null) {
    nextDomainsJson = null;
  } else if (Array.isArray(input['allowed_domains'])) {
    const cleaned = [...new Set((input['allowed_domains'] as string[]).map(normalizeDomainPattern))];
    nextDomainsJson = cleaned.length > 0 ? JSON.stringify(cleaned) : null;
  }
  const nextExpiresAt =
    input['expires_at'] === null
      ? null
      : typeof input['expires_at'] === 'number'
        ? input['expires_at']
        : existing.expires_at;

  const updated: CallerRecord = {
    ...existing,
    enabled: nextEnabled,
    default_ttl_sec: nextDefaultTtl,
    max_ttl_sec: nextMaxTtl,
    max_active_leases: nextMaxActive,
    max_mints_per_hour: nextMaxMints,
    allow_http_80: nextAllow80,
    allowed_domains_json: nextDomainsJson,
    expires_at: nextExpiresAt,
    updated_at: nowSec,
  };

  if (dryRun) {
    return {
      dry_run: true,
      caller: serializeCaller(updated),
    };
  }

  await updateCaller(env.DB, callerId, updated);
  if (nextEnabled !== existing.enabled) {
    await bumpSyncVersion(env.DB);
  }
  await appendAuditEvent(env.DB, {
    ts: nowSec,
    actor_kind: 'admin',
    actor_id: actor.id,
    action: 'admin.caller.update',
    target_id: callerId,
    outcome: 'ok',
    detail: `enabled=${nextEnabled} max_ttl=${nextMaxTtl} p80=${nextAllow80}`,
  });

  return {
    caller: serializeCaller(updated),
  };
}

async function handleAdminCallerRevoke(
  actor: Actor,
  input: Record<string, unknown>,
  env: Env,
  nowSec: number,
  dryRun: boolean,
): Promise<Record<string, unknown>> {
  const callerId = String(input['caller_id']);
  const existing = await getCallerById(env.DB, callerId);
  if (!existing) {
    throw new AppError('NOT_FOUND', 'caller_not_found', `Caller "${callerId}" not found`, 404);
  }

  if (dryRun) {
    return {
      dry_run: true,
      caller_id: callerId,
      name: existing.name,
      already_revoked: existing.revoked_at !== null,
    };
  }

  const { syncVersion } = await revokeCallerAndLeases(env.DB, callerId, nowSec);
  await appendAuditEvent(env.DB, {
    ts: nowSec,
    actor_kind: 'admin',
    actor_id: actor.id,
    action: 'admin.caller.revoke',
    target_id: callerId,
    outcome: 'ok',
    detail: `name=${existing.name} sync_version=${syncVersion}`,
  });

  return {
    caller_id: callerId,
    revoked: true,
    revoked_at: nowSec,
    sync_version: syncVersion,
    propagation_max_seconds: SYNC_MAX_PROPAGATION_SEC,
  };
}

async function handleAdminKillSwitchSet(
  actor: Actor,
  input: Record<string, unknown>,
  env: Env,
  nowSec: number,
  dryRun: boolean,
): Promise<Record<string, unknown>> {
  const enabled = input['enabled'] === true;
  const reason = typeof input['reason'] === 'string' ? input['reason'].trim() : '';

  if (dryRun) {
    return {
      dry_run: true,
      kill_switch: enabled,
      reason,
    };
  }

  const state = await setKillSwitch(env.DB, enabled, reason, actor.email ?? actor.id, nowSec);
  await appendAuditEvent(env.DB, {
    ts: nowSec,
    actor_kind: 'admin',
    actor_id: actor.id,
    action: 'admin.kill_switch.set',
    target_id: 'global',
    outcome: 'ok',
    detail: `enabled=${enabled ? 1 : 0} sync_version=${state.sync_version}`,
  });

  return {
    kill_switch_active: state.kill_switch === 1,
    reason: state.kill_switch_reason,
    sync_version: state.sync_version,
    updated_at: state.kill_switch_updated_at,
    propagation_max_seconds: SYNC_MAX_PROPAGATION_SEC,
  };
}

async function handleAdminAuditList(
  input: Record<string, unknown>,
  env: Env,
): Promise<Record<string, unknown>> {
  const limit = typeof input['limit'] === 'number' ? input['limit'] : 50;
  const events = await listAuditEvents(env.DB, limit);
  return { events };
}

async function handleAdminTrafficList(
  input: Record<string, unknown>,
  env: Env,
  nowSec: number,
): Promise<Record<string, unknown>> {
  const limit = typeof input['limit'] === 'number' ? input['limit'] : 100;
  const callerId = typeof input['caller_id'] === 'string' ? input['caller_id'].trim() : undefined;
  const leaseId = typeof input['lease_id'] === 'string' ? input['lease_id'].trim() : undefined;
  const verdict = typeof input['verdict'] === 'string' ? input['verdict'].trim() : undefined;
  const host = typeof input['host'] === 'string' ? input['host'].trim() : undefined;
  const res = await queryTrafficEvents(env.DB, {
    limit,
    callerId,
    leaseId,
    verdict,
    host,
    nowSec,
  });
  return {
    events: res.events,
    summary_24h: res.summary_24h,
    filters: {
      limit,
      caller_id: callerId ?? null,
      lease_id: leaseId ?? null,
      verdict: verdict ?? null,
      host: host ?? null,
    },
  };
}
