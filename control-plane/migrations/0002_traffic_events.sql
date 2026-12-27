-- Migration 0002: Traffic & deny telemetry events from kaze-agent (D1 / SQLite)
-- Zero credentials, tokens, Proxy-Authorization headers, or home WAN IPs are stored here.

CREATE TABLE IF NOT EXISTS traffic_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  event TEXT NOT NULL,
  caller_id TEXT NOT NULL DEFAULT '',
  lease_id TEXT NOT NULL DEFAULT '',
  target_host TEXT NOT NULL DEFAULT '',
  target_port INTEGER NOT NULL DEFAULT 0,
  resolved_ip TEXT NOT NULL DEFAULT '',
  verdict TEXT NOT NULL DEFAULT '',
  bytes_in INTEGER NOT NULL DEFAULT 0,
  bytes_out INTEGER NOT NULL DEFAULT 0,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  detail TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_traffic_ts ON traffic_events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_traffic_caller_ts ON traffic_events(caller_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_traffic_verdict_ts ON traffic_events(verdict, ts DESC);
