export interface Env {
  DB: D1Database;
  // Public config vars (synthetic defaults in wrangler.toml, real values in deploy env)
  PROXY_HOST: string;
  PROXY_PORT: string;
  PROXY_HTTP_PORT?: string;
  CONTROL_PLANE_URL?: string;
  // Secrets (Cloudflare Worker Secrets only — never committed)
  ED25519_PRIVATE_KEY_B64: string;
  MASTER_PEPPER: string;
  NODE_SYNC_SECRET: string;
  ADMIN_SECRET: string;
}

export type ActorKind = 'caller' | 'admin';

export interface CallerRecord {
  caller_id: string;
  name: string;
  token_hash: string;
  enabled: number;
  default_ttl_sec: number;
  max_ttl_sec: number;
  max_active_leases: number;
  max_mints_per_hour: number;
  allow_http_80: number;
  allowed_domains_json: string | null;
  created_at: number;
  updated_at: number;
  expires_at: number | null;
  revoked_at: number | null;
}

export interface LeaseRecord {
  lease_id: string;
  caller_id: string;
  created_at: number;
  expires_at: number;
  revoked_at: number | null;
  allow_http_80: number;
  allowed_domains_json: string | null;
  reason: string;
}

export interface SystemStateRecord {
  id: number;
  sync_version: number;
  kill_switch: number;
  kill_switch_reason: string;
  kill_switch_updated_at: number | null;
  kill_switch_updated_by: string | null;
  last_node_sync_at: number | null;
  last_node_sync_version: number;
}

export interface AuditEventRecord {
  id: number;
  ts: number;
  actor_kind: string;
  actor_id: string;
  action: string;
  target_id: string | null;
  outcome: string;
  detail: string;
}

export interface TrafficEventRecord {
  id: number;
  ts: number;
  event: string;
  caller_id: string;
  caller_name: string;
  lease_id: string;
  target_host: string;
  target_port: number;
  resolved_ip: string;
  verdict: string;
  bytes_in: number;
  bytes_out: number;
  duration_ms: number;
  detail: string;
}

export interface TrafficEventInput {
  ts: number;
  event: string;
  caller_id: string;
  lease_id: string;
  target_host: string;
  target_port: number;
  resolved_ip: string;
  verdict: string;
  bytes_in: number;
  bytes_out: number;
  duration_ms: number;
  detail: string;
}

export interface Actor {
  kind: ActorKind;
  id: string;
  email?: string;
  caller?: CallerRecord;
}

export type CoreErrorCode =
  | 'VALIDATION'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'RATE_LIMITED'
  | 'SERVICE_UNAVAILABLE'
  | 'INTERNAL';

const CORE_ERROR_HTTP_STATUS: Readonly<Record<CoreErrorCode, number>> = {
  VALIDATION: 400,
  UNAUTHORIZED: 401,
  FORBIDDEN: 403,
  NOT_FOUND: 404,
  CONFLICT: 409,
  RATE_LIMITED: 429,
  SERVICE_UNAVAILABLE: 503,
  INTERNAL: 500,
};

export class AppError extends Error {
  public readonly coreCode: CoreErrorCode;
  public readonly code: string;
  public readonly statusCode: number;

  constructor(coreCode: CoreErrorCode, code: string, message: string, statusCode?: number) {
    super(message);
    this.name = 'AppError';
    this.coreCode = coreCode;
    this.code = code;
    this.statusCode = statusCode ?? CORE_ERROR_HTTP_STATUS[coreCode];
  }
}

export interface LeasePayload {
  lid: string;
  cid: string;
  iat: number;
  exp: number;
  p80: 0 | 1;
  dom: string[];
}

export interface WorkerRuntimeOptions {
  nowSec?: () => number;
}

export const GLOBAL_MIN_TTL_SEC = 60;
export const GLOBAL_DEFAULT_TTL_SEC = 900;
export const GLOBAL_MAX_TTL_SEC = 7200;
export const SYNC_MAX_PROPAGATION_SEC = 10;
export const SYNC_STALE_THRESHOLD_SEC = 300;
