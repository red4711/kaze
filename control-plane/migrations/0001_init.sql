-- Migration 0001: Initial kaze control-plane schema (D1 / SQLite)
-- Zero home WAN IP or plaintext credential columns exist anywhere in this schema.

CREATE TABLE IF NOT EXISTS system_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  sync_version INTEGER NOT NULL DEFAULT 1,
  kill_switch INTEGER NOT NULL DEFAULT 0,
  kill_switch_reason TEXT NOT NULL DEFAULT '',
  kill_switch_updated_at INTEGER,
  kill_switch_updated_by TEXT,
  last_node_sync_at INTEGER,
  last_node_sync_version INTEGER NOT NULL DEFAULT 0
);

INSERT OR IGNORE INTO system_state (id, sync_version, kill_switch)
VALUES (1, 1, 0);

CREATE TABLE IF NOT EXISTS callers (
  caller_id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  token_hash TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  default_ttl_sec INTEGER NOT NULL DEFAULT 900,
  max_ttl_sec INTEGER NOT NULL DEFAULT 7200,
  max_active_leases INTEGER NOT NULL DEFAULT 3,
  max_mints_per_hour INTEGER NOT NULL DEFAULT 20,
  allow_http_80 INTEGER NOT NULL DEFAULT 0,
  allowed_domains_json TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  expires_at INTEGER,
  revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS leases (
  lease_id TEXT PRIMARY KEY,
  caller_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  allow_http_80 INTEGER NOT NULL DEFAULT 0,
  allowed_domains_json TEXT,
  reason TEXT NOT NULL DEFAULT '',
  FOREIGN KEY (caller_id) REFERENCES callers(caller_id)
);

CREATE INDEX IF NOT EXISTS idx_leases_caller_created ON leases(caller_id, created_at);
CREATE INDEX IF NOT EXISTS idx_leases_expires ON leases(expires_at);
CREATE INDEX IF NOT EXISTS idx_leases_revoked ON leases(revoked_at);

CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  actor_kind TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target_id TEXT,
  outcome TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts DESC);
