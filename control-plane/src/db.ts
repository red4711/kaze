import type {
  AuditEventRecord,
  CallerRecord,
  LeaseRecord,
  SystemStateRecord,
  TrafficEventInput,
  TrafficEventRecord,
} from './types.ts';

export async function getSystemState(db: D1Database): Promise<SystemStateRecord> {
  const row = await db
    .prepare(
      `SELECT id, sync_version, kill_switch, kill_switch_reason, kill_switch_updated_at,
              kill_switch_updated_by, last_node_sync_at, last_node_sync_version
       FROM system_state WHERE id = 1`,
    )
    .first<SystemStateRecord>();

  if (!row) {
    await db
      .prepare('INSERT OR IGNORE INTO system_state (id, sync_version, kill_switch) VALUES (1, 1, 0)')
      .run();
    return {
      id: 1,
      sync_version: 1,
      kill_switch: 0,
      kill_switch_reason: '',
      kill_switch_updated_at: null,
      kill_switch_updated_by: null,
      last_node_sync_at: null,
      last_node_sync_version: 0,
    };
  }
  return row;
}

export async function bumpSyncVersion(db: D1Database): Promise<number> {
  await db
    .prepare('UPDATE system_state SET sync_version = sync_version + 1 WHERE id = 1')
    .run();
  const state = await getSystemState(db);
  return state.sync_version;
}

export async function setKillSwitch(
  db: D1Database,
  enabled: boolean,
  reason: string,
  updatedBy: string,
  nowSec: number,
): Promise<SystemStateRecord> {
  await db
    .prepare(
      `UPDATE system_state
       SET kill_switch = ?, kill_switch_reason = ?, kill_switch_updated_at = ?,
           kill_switch_updated_by = ?, sync_version = sync_version + 1
       WHERE id = 1`,
    )
    .bind(enabled ? 1 : 0, reason, nowSec, updatedBy)
    .run();
  return getSystemState(db);
}

export async function recordNodeHeartbeat(
  db: D1Database,
  nowSec: number,
  syncVersion: number,
  force = false,
): Promise<void> {
  if (!force) {
    const state = await getSystemState(db);
    // Throttle heartbeat writes to at most once every 60s to keep D1 Free-tier writes minimal
    if (
      state.last_node_sync_at !== null &&
      nowSec - state.last_node_sync_at < 60 &&
      state.last_node_sync_version === syncVersion
    ) {
      return;
    }
  }
  await db
    .prepare(
      'UPDATE system_state SET last_node_sync_at = ?, last_node_sync_version = ? WHERE id = 1',
    )
    .bind(nowSec, syncVersion)
    .run();
}

export async function getCallerById(db: D1Database, callerId: string): Promise<CallerRecord | null> {
  const row = await db
    .prepare('SELECT * FROM callers WHERE caller_id = ?')
    .bind(callerId)
    .first<CallerRecord>();
  return row ?? null;
}

export async function getCallerByName(db: D1Database, name: string): Promise<CallerRecord | null> {
  const row = await db
    .prepare('SELECT * FROM callers WHERE name = ?')
    .bind(name)
    .first<CallerRecord>();
  return row ?? null;
}

export async function listCallers(db: D1Database): Promise<CallerRecord[]> {
  const res = await db
    .prepare('SELECT * FROM callers ORDER BY created_at DESC')
    .all<CallerRecord>();
  return res.results ?? [];
}

export async function insertCaller(db: D1Database, caller: CallerRecord): Promise<void> {
  await db
    .prepare(
      `INSERT INTO callers (
         caller_id, name, token_hash, enabled, default_ttl_sec, max_ttl_sec,
         max_active_leases, max_mints_per_hour, allow_http_80, allowed_domains_json,
         created_at, updated_at, expires_at, revoked_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      caller.caller_id,
      caller.name,
      caller.token_hash,
      caller.enabled,
      caller.default_ttl_sec,
      caller.max_ttl_sec,
      caller.max_active_leases,
      caller.max_mints_per_hour,
      caller.allow_http_80,
      caller.allowed_domains_json,
      caller.created_at,
      caller.updated_at,
      caller.expires_at,
      caller.revoked_at,
    )
    .run();
}

export async function updateCaller(
  db: D1Database,
  callerId: string,
  updates: {
    enabled: number;
    default_ttl_sec: number;
    max_ttl_sec: number;
    max_active_leases: number;
    max_mints_per_hour: number;
    allow_http_80: number;
    allowed_domains_json: string | null;
    expires_at: number | null;
    updated_at: number;
  },
): Promise<void> {
  await db
    .prepare(
      `UPDATE callers
       SET enabled = ?, default_ttl_sec = ?, max_ttl_sec = ?, max_active_leases = ?,
           max_mints_per_hour = ?, allow_http_80 = ?, allowed_domains_json = ?,
           expires_at = ?, updated_at = ?
       WHERE caller_id = ?`,
    )
    .bind(
      updates.enabled,
      updates.default_ttl_sec,
      updates.max_ttl_sec,
      updates.max_active_leases,
      updates.max_mints_per_hour,
      updates.allow_http_80,
      updates.allowed_domains_json,
      updates.expires_at,
      updates.updated_at,
      callerId,
    )
    .run();
}

export async function revokeCallerAndLeases(
  db: D1Database,
  callerId: string,
  nowSec: number,
): Promise<{ syncVersion: number }> {
  await db
    .prepare(
      `UPDATE callers SET enabled = 0, revoked_at = COALESCE(revoked_at, ?), updated_at = ? WHERE caller_id = ?`,
    )
    .bind(nowSec, nowSec, callerId)
    .run();
  await db
    .prepare(
      `UPDATE leases SET revoked_at = COALESCE(revoked_at, ?) WHERE caller_id = ? AND revoked_at IS NULL`,
    )
    .bind(nowSec, callerId)
    .run();
  const syncVersion = await bumpSyncVersion(db);
  return { syncVersion };
}

export async function countActiveLeasesForCaller(
  db: D1Database,
  callerId: string,
  nowSec: number,
): Promise<number> {
  const row = await db
    .prepare(
      'SELECT COUNT(*) AS cnt FROM leases WHERE caller_id = ? AND revoked_at IS NULL AND expires_at > ?',
    )
    .bind(callerId, nowSec)
    .first<{ cnt: number }>();
  return Number(row?.cnt ?? 0);
}

export async function countAllActiveLeases(db: D1Database, nowSec: number): Promise<number> {
  const row = await db
    .prepare('SELECT COUNT(*) AS cnt FROM leases WHERE revoked_at IS NULL AND expires_at > ?')
    .bind(nowSec)
    .first<{ cnt: number }>();
  return Number(row?.cnt ?? 0);
}

export async function countRecentMintsForCaller(
  db: D1Database,
  callerId: string,
  sinceSec: number,
): Promise<number> {
  const row = await db
    .prepare('SELECT COUNT(*) AS cnt FROM leases WHERE caller_id = ? AND created_at >= ?')
    .bind(callerId, sinceSec)
    .first<{ cnt: number }>();
  return Number(row?.cnt ?? 0);
}

export async function insertLease(db: D1Database, lease: LeaseRecord): Promise<void> {
  await db
    .prepare(
      `INSERT INTO leases (
         lease_id, caller_id, created_at, expires_at, revoked_at,
         allow_http_80, allowed_domains_json, reason
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      lease.lease_id,
      lease.caller_id,
      lease.created_at,
      lease.expires_at,
      lease.revoked_at,
      lease.allow_http_80,
      lease.allowed_domains_json,
      lease.reason,
    )
    .run();
}

export async function insertLeaseAtomic(
  db: D1Database,
  lease: LeaseRecord,
  opts: { nowSec: number; maxActiveLeases: number; maxMintsPerHour: number },
): Promise<boolean> {
  const res = await db
    .prepare(
      `INSERT INTO leases (
         lease_id, caller_id, created_at, expires_at, revoked_at,
         allow_http_80, allowed_domains_json, reason
       )
       SELECT ?, ?, ?, ?, ?, ?, ?, ?
       WHERE (SELECT COUNT(*) FROM leases WHERE caller_id = ? AND revoked_at IS NULL AND expires_at > ?) < ?
         AND (SELECT COUNT(*) FROM leases WHERE caller_id = ? AND created_at >= ?) < ?`,
    )
    .bind(
      lease.lease_id,
      lease.caller_id,
      lease.created_at,
      lease.expires_at,
      lease.revoked_at,
      lease.allow_http_80,
      lease.allowed_domains_json,
      lease.reason,
      lease.caller_id,
      opts.nowSec,
      opts.maxActiveLeases,
      lease.caller_id,
      opts.nowSec - 3600,
      opts.maxMintsPerHour,
    )
    .run();
  return Number(res.meta?.changes ?? 0) === 1;
}

export async function getLeaseById(db: D1Database, leaseId: string): Promise<LeaseRecord | null> {
  const row = await db
    .prepare('SELECT * FROM leases WHERE lease_id = ?')
    .bind(leaseId)
    .first<LeaseRecord>();
  return row ?? null;
}

export async function revokeLease(
  db: D1Database,
  leaseId: string,
  nowSec: number,
): Promise<{ revokedAt: number; syncVersion: number }> {
  const existing = await getLeaseById(db, leaseId);
  if (existing?.revoked_at) {
    const state = await getSystemState(db);
    return { revokedAt: existing.revoked_at, syncVersion: state.sync_version };
  }
  await db
    .prepare('UPDATE leases SET revoked_at = ? WHERE lease_id = ? AND revoked_at IS NULL')
    .bind(nowSec, leaseId)
    .run();
  const syncVersion = await bumpSyncVersion(db);
  return { revokedAt: nowSec, syncVersion };
}

export async function listLeases(
  db: D1Database,
  opts: { callerId?: string; includeExpired: boolean; nowSec: number; limit?: number },
): Promise<LeaseRecord[]> {
  const limit = opts.limit ?? 100;
  if (opts.callerId) {
    if (opts.includeExpired) {
      const res = await db
        .prepare('SELECT * FROM leases WHERE caller_id = ? ORDER BY created_at DESC LIMIT ?')
        .bind(opts.callerId, limit)
        .all<LeaseRecord>();
      return res.results ?? [];
    }
    const res = await db
      .prepare(
        'SELECT * FROM leases WHERE caller_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY created_at DESC LIMIT ?',
      )
      .bind(opts.callerId, opts.nowSec, limit)
      .all<LeaseRecord>();
    return res.results ?? [];
  }
  if (opts.includeExpired) {
    const res = await db
      .prepare('SELECT * FROM leases ORDER BY created_at DESC LIMIT ?')
      .bind(limit)
      .all<LeaseRecord>();
    return res.results ?? [];
  }
  const res = await db
    .prepare('SELECT * FROM leases WHERE revoked_at IS NULL AND expires_at > ? ORDER BY created_at DESC LIMIT ?')
    .bind(opts.nowSec, limit)
    .all<LeaseRecord>();
  return res.results ?? [];
}

export async function getSyncSnapshot(
  db: D1Database,
  nowSec: number,
): Promise<{
  sync_version: number;
  server_time: number;
  kill_switch: boolean;
  revoked_leases: string[];
  revoked_callers: string[];
}> {
  const state = await getSystemState(db);
  // Keep revoked leases that have not yet expired (plus 60s clock skew buffer)
  const leasesRes = await db
    .prepare('SELECT lease_id FROM leases WHERE revoked_at IS NOT NULL AND expires_at > ?')
    .bind(nowSec - 60)
    .all<{ lease_id: string }>();
  const callersRes = await db
    .prepare('SELECT caller_id FROM callers WHERE revoked_at IS NOT NULL OR enabled = 0')
    .all<{ caller_id: string }>();

  return {
    sync_version: state.sync_version,
    server_time: nowSec,
    kill_switch: state.kill_switch === 1,
    revoked_leases: (leasesRes.results ?? []).map((r) => r.lease_id),
    revoked_callers: (callersRes.results ?? []).map((r) => r.caller_id),
  };
}

export async function appendAuditEvent(
  db: D1Database,
  ev: {
    ts: number;
    actor_kind: string;
    actor_id: string;
    action: string;
    target_id?: string | null;
    outcome: string;
    detail?: string;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO audit_events (ts, actor_kind, actor_id, action, target_id, outcome, detail)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      ev.ts,
      ev.actor_kind,
      ev.actor_id,
      ev.action,
      ev.target_id ?? null,
      ev.outcome,
      ev.detail ?? '',
    )
    .run();
}

export async function listAuditEvents(db: D1Database, limit = 50): Promise<AuditEventRecord[]> {
  const res = await db
    .prepare('SELECT * FROM audit_events ORDER BY id DESC LIMIT ?')
    .bind(limit)
    .all<AuditEventRecord>();
  return res.results ?? [];
}

const TRAFFIC_RETENTION_SEC = 7 * 86400;
const TRAFFIC_MAX_ROWS = 5000;

export async function insertTrafficEventsBatch(
  db: D1Database,
  events: readonly TrafficEventInput[],
  nowSec: number,
): Promise<number> {
  if (events.length === 0) return 0;

  const insertStmt = db.prepare(
    `INSERT INTO traffic_events (
       ts, event, caller_id, lease_id, target_host, target_port,
       resolved_ip, verdict, bytes_in, bytes_out, duration_ms, detail
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );

  const stmts = events.map((ev) =>
    insertStmt.bind(
      ev.ts,
      ev.event,
      ev.caller_id,
      ev.lease_id,
      ev.target_host,
      ev.target_port,
      ev.resolved_ip,
      ev.verdict,
      ev.bytes_in,
      ev.bytes_out,
      ev.duration_ms,
      ev.detail,
    ),
  );

  // Opportunistically prune rows older than 7 days and cap table at 5,000 rows
  stmts.push(
    db.prepare('DELETE FROM traffic_events WHERE ts < ?').bind(nowSec - TRAFFIC_RETENTION_SEC),
  );
  stmts.push(
    db
      .prepare(
        `DELETE FROM traffic_events
         WHERE id <= COALESCE(
           (SELECT id FROM traffic_events ORDER BY id DESC LIMIT 1 OFFSET ?),
           -1
         )`,
      )
      .bind(TRAFFIC_MAX_ROWS),
  );

  await db.batch(stmts);
  return events.length;
}

export interface TrafficSummary24h {
  total_allows: number;
  total_denies: number;
  bytes_in: number;
  bytes_out: number;
  top_hosts: Array<{ target_host: string; count: number; allows: number; denies: number }>;
}

function escapeLikePattern(s: string): string {
  return s.replace(/[\\%_]/g, '\\$&');
}

export async function queryTrafficEvents(
  db: D1Database,
  opts: {
    limit: number;
    callerId?: string;
    leaseId?: string;
    verdict?: string;
    host?: string;
    nowSec: number;
  },
): Promise<{ events: TrafficEventRecord[]; summary_24h: TrafficSummary24h }> {
  const filterClauses: string[] = [];
  const filterParams: Array<string | number> = [];

  if (opts.callerId) {
    filterClauses.push('te.caller_id = ?');
    filterParams.push(opts.callerId);
  }
  if (opts.leaseId) {
    filterClauses.push('te.lease_id = ?');
    filterParams.push(opts.leaseId);
  }
  if (opts.verdict) {
    if (opts.verdict === 'allow' || opts.verdict === 'deny') {
      filterClauses.push('te.verdict = ?');
      filterParams.push(opts.verdict);
    } else {
      filterClauses.push('(te.event = ? OR te.verdict = ?)');
      filterParams.push(opts.verdict, opts.verdict);
    }
  }
  if (opts.host) {
    filterClauses.push("LOWER(te.target_host) LIKE ? ESCAPE '\\'");
    filterParams.push(`%${escapeLikePattern(opts.host.toLowerCase())}%`);
  }

  const eventsWhereSql = filterClauses.length > 0 ? `WHERE ${filterClauses.join(' AND ')}` : '';
  const eventsRes = await db
    .prepare(
      `SELECT
         te.id, te.ts, te.event, te.caller_id, COALESCE(c.name, '') AS caller_name,
         te.lease_id, te.target_host, te.target_port, te.resolved_ip, te.verdict,
         te.bytes_in, te.bytes_out, te.duration_ms, te.detail
       FROM traffic_events te
       LEFT JOIN callers c ON c.caller_id = te.caller_id
       ${eventsWhereSql}
       ORDER BY te.ts DESC, te.id DESC
       LIMIT ?`,
    )
    .bind(...filterParams, opts.limit)
    .all<TrafficEventRecord>();

  const since24h = opts.nowSec - 86400;
  const aggWhereParts = ['te.ts >= ?', ...filterClauses];
  const aggParams: Array<string | number> = [since24h, ...filterParams];
  const aggWhereSql = `WHERE ${aggWhereParts.join(' AND ')}`;

  const aggRow = await db
    .prepare(
      `SELECT
         COALESCE(SUM(CASE WHEN te.verdict = 'allow' AND te.event != 'observer_stats' THEN 1 ELSE 0 END), 0) AS total_allows,
         COALESCE(SUM(CASE WHEN te.verdict = 'deny' THEN 1 ELSE 0 END), 0) AS total_denies,
         COALESCE(SUM(te.bytes_in), 0) AS bytes_in,
         COALESCE(SUM(te.bytes_out), 0) AS bytes_out
       FROM traffic_events te
       ${aggWhereSql}`,
    )
    .bind(...aggParams)
    .first<{
      total_allows: number;
      total_denies: number;
      bytes_in: number;
      bytes_out: number;
    }>();

  const topHostsWhereSql = `WHERE ${[...aggWhereParts, "te.target_host != ''"].join(' AND ')}`;
  const topHostsRes = await db
    .prepare(
      `SELECT
         te.target_host,
         COUNT(*) AS count,
         SUM(CASE WHEN te.verdict = 'allow' THEN 1 ELSE 0 END) AS allows,
         SUM(CASE WHEN te.verdict = 'deny' THEN 1 ELSE 0 END) AS denies
       FROM traffic_events te
       ${topHostsWhereSql}
       GROUP BY te.target_host
       ORDER BY count DESC, te.target_host ASC
       LIMIT 10`,
    )
    .bind(...aggParams)
    .all<{ target_host: string; count: number; allows: number; denies: number }>();

  return {
    events: eventsRes.results ?? [],
    summary_24h: {
      total_allows: Number(aggRow?.total_allows ?? 0),
      total_denies: Number(aggRow?.total_denies ?? 0),
      bytes_in: Number(aggRow?.bytes_in ?? 0),
      bytes_out: Number(aggRow?.bytes_out ?? 0),
      top_hosts: (topHostsRes.results ?? []).map((r) => ({
        target_host: r.target_host,
        count: Number(r.count),
        allows: Number(r.allows),
        denies: Number(r.denies),
      })),
    },
  };
}

export interface LeaseActivityRow {
  id: number;
  ts: number;
  event: string;
  target_host: string;
  target_port: number;
  resolved_ip: string;
  verdict: string;
  bytes_in: number;
  bytes_out: number;
  duration_ms: number;
  detail: string;
}

export interface LeaseActivitySummary {
  total_allows: number;
  total_denies: number;
  bytes_in: number;
  bytes_out: number;
}

export async function queryLeaseActivity(
  db: D1Database,
  opts: {
    leaseId: string;
    callerId: string;
    limit: number;
    verdict?: string;
  },
): Promise<{ events: LeaseActivityRow[]; summary: LeaseActivitySummary }> {
  const baseClauses = ['lease_id = ?', 'caller_id = ?'];
  const baseParams: Array<string | number> = [opts.leaseId, opts.callerId];

  const eventClauses = [...baseClauses];
  const eventParams = [...baseParams];
  if (opts.verdict) {
    if (opts.verdict === 'allow' || opts.verdict === 'deny') {
      eventClauses.push('verdict = ?');
      eventParams.push(opts.verdict);
    } else {
      eventClauses.push('(event = ? OR verdict = ?)');
      eventParams.push(opts.verdict, opts.verdict);
    }
  }

  const eventsRes = await db
    .prepare(
      `SELECT id, ts, event, target_host, target_port, resolved_ip, verdict,
              bytes_in, bytes_out, duration_ms, detail
       FROM traffic_events
       WHERE ${eventClauses.join(' AND ')}
       ORDER BY ts DESC, id DESC
       LIMIT ?`,
    )
    .bind(...eventParams, opts.limit)
    .all<LeaseActivityRow>();

  const aggRow = await db
    .prepare(
      `SELECT
         COALESCE(SUM(CASE WHEN verdict = 'allow' AND event != 'observer_stats' THEN 1 ELSE 0 END), 0) AS total_allows,
         COALESCE(SUM(CASE WHEN verdict = 'deny' THEN 1 ELSE 0 END), 0) AS total_denies,
         COALESCE(SUM(bytes_in), 0) AS bytes_in,
         COALESCE(SUM(bytes_out), 0) AS bytes_out
       FROM traffic_events
       WHERE ${baseClauses.join(' AND ')}`,
    )
    .bind(...baseParams)
    .first<LeaseActivitySummary>();

  return {
    events: eventsRes.results ?? [],
    summary: {
      total_allows: Number(aggRow?.total_allows ?? 0),
      total_denies: Number(aggRow?.total_denies ?? 0),
      bytes_in: Number(aggRow?.bytes_in ?? 0),
      bytes_out: Number(aggRow?.bytes_out ?? 0),
    },
  };
}
