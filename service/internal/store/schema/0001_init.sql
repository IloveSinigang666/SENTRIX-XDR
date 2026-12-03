-- Aegis EDR local control plane — consolidated SQLite schema.
-- Replaces the Postgres migrations 0001-0010 for the standalone Windows app.
--
-- Conventions:
--   * ids are UUIDv4 strings generated in Go
--   * timestamps are ISO-8601 UTC text, fixed millisecond precision
--     ("2006-01-02T15:04:05.000Z") so lexicographic order == chronological
--   * JSON columns are TEXT and queried with json_extract()

CREATE TABLE IF NOT EXISTS users (
    id             TEXT PRIMARY KEY,
    email          TEXT NOT NULL UNIQUE,
    name           TEXT NOT NULL,
    role           TEXT NOT NULL DEFAULT 'admin' CHECK (role IN ('admin', 'analyst', 'viewer')),
    status         TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    password_hash  TEXT NOT NULL DEFAULT '',
    last_active_at TEXT,
    created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoints (
    id                TEXT PRIMARY KEY,
    hostname          TEXT NOT NULL UNIQUE,
    ip                TEXT,
    os                TEXT NOT NULL DEFAULT 'windows',
    os_version        TEXT,
    os_build          TEXT,
    arch              TEXT,
    install_id        TEXT,
    agent_version     TEXT NOT NULL DEFAULT '0.1.0',
    group_name        TEXT NOT NULL DEFAULT 'this-pc',
    status            TEXT NOT NULL DEFAULT 'offline' CHECK (status IN ('online', 'offline')),
    health            TEXT NOT NULL DEFAULT 'good' CHECK (health IN ('good', 'fair', 'degraded', 'critical')),
    risk              INTEGER NOT NULL DEFAULT 0 CHECK (risk BETWEEN 0 AND 100),
    telemetry_mode    TEXT NOT NULL DEFAULT 'full' CHECK (telemetry_mode IN ('full', 'reduced')),
    isolated          INTEGER NOT NULL DEFAULT 0,
    agent_token_hash  TEXT NOT NULL DEFAULT '',
    enrolled_at       TEXT NOT NULL,
    last_heartbeat_at TEXT,
    uptime_seconds    INTEGER NOT NULL DEFAULT 0,
    cpu_pct           REAL,
    mem_pct           REAL,
    disk_pct          REAL
);
CREATE INDEX IF NOT EXISTS idx_endpoints_status ON endpoints (status);

CREATE TABLE IF NOT EXISTS enrollment_codes (
    code                 TEXT PRIMARY KEY,
    created_by           TEXT REFERENCES users (id),
    created_at           TEXT NOT NULL,
    expires_at           TEXT NOT NULL,
    status               TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'used', 'revoked', 'expired')),
    redeemed_endpoint_id TEXT REFERENCES endpoints (id),
    redeemed_at          TEXT
);

CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint_id  TEXT NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    ts           TEXT NOT NULL,
    type         TEXT NOT NULL,
    label        TEXT NOT NULL DEFAULT '',
    payload      TEXT NOT NULL DEFAULT '{}',
    is_synthetic INTEGER NOT NULL DEFAULT 0,
    ingested_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts            ON events (ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_ep_ts         ON events (endpoint_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_type          ON events (type);
CREATE INDEX IF NOT EXISTS idx_events_type_ts       ON events (type, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_ep_type_ts    ON events (endpoint_id, type, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_ingested_at   ON events (ingested_at);

-- process-graph placeholder lookups (expression indexes, partial on process_create)
CREATE INDEX IF NOT EXISTS idx_events_proc_pid
    ON events (endpoint_id, json_extract(payload, '$.Pid'), ts DESC)
    WHERE type = 'process_create';
CREATE INDEX IF NOT EXISTS idx_events_proc_newpid
    ON events (endpoint_id, lower(json_extract(payload, '$.NewProcessId')), ts DESC)
    WHERE type = 'process_create';
CREATE INDEX IF NOT EXISTS idx_events_proc_procid
    ON events (endpoint_id, lower(json_extract(payload, '$.ProcessId')), ts DESC)
    WHERE type = 'process_create';

CREATE TABLE IF NOT EXISTS rules (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    format     TEXT NOT NULL DEFAULT 'sigma' CHECK (format IN ('sigma', 'yara', 'behavioral')),
    enabled    INTEGER NOT NULL DEFAULT 0,
    severity   TEXT NOT NULL DEFAULT 'medium' CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    mitre      TEXT NOT NULL DEFAULT 'none',
    spec       TEXT NOT NULL DEFAULT '{}',
    content    TEXT NOT NULL DEFAULT '',
    version    INTEGER NOT NULL DEFAULT 1,
    hits_7d    INTEGER NOT NULL DEFAULT 0,
    last_hit   TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS iocs (
    id         TEXT PRIMARY KEY,
    type       TEXT NOT NULL CHECK (type IN ('ip', 'domain', 'url', 'sha256')),
    value      TEXT NOT NULL UNIQUE,
    verdict    TEXT NOT NULL DEFAULT 'suspicious' CHECK (verdict IN ('malicious', 'suspicious', 'clean')),
    confidence INTEGER NOT NULL DEFAULT 50 CHECK (confidence BETWEEN 0 AND 100),
    source     TEXT NOT NULL DEFAULT 'internal',
    context    TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS detections (
    id          TEXT PRIMARY KEY,
    rule_id     TEXT REFERENCES rules (id),
    endpoint_id TEXT NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    sev         TEXT NOT NULL CHECK (sev IN ('low', 'medium', 'high', 'critical')),
    confidence  INTEGER NOT NULL DEFAULT 70,
    status      TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'in_progress', 'contained', 'resolved', 'false_positive')),
    title       TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    evidence    TEXT NOT NULL DEFAULT '[]',
    notes       TEXT NOT NULL DEFAULT '[]',
    mitre       TEXT NOT NULL DEFAULT 'none',
    ts          TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_detections_status   ON detections (status);
CREATE INDEX IF NOT EXISTS idx_detections_endpoint ON detections (endpoint_id, ts DESC);

CREATE TABLE IF NOT EXISTS incidents (
    id            TEXT PRIMARY KEY,
    title         TEXT NOT NULL,
    sev           TEXT NOT NULL CHECK (sev IN ('low', 'medium', 'high', 'critical')),
    status        TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'investigating', 'contained', 'closed')),
    endpoint_ids  TEXT NOT NULL DEFAULT '[]',
    detection_ids TEXT NOT NULL DEFAULT '[]',
    summary       TEXT NOT NULL DEFAULT '',
    timeline      TEXT NOT NULL DEFAULT '[]',
    notes         TEXT NOT NULL DEFAULT '[]',
    opened_at     TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    type       TEXT NOT NULL CHECK (type IN ('posture', 'detections', 'incidents', 'endpoints')),
    status     TEXT NOT NULL DEFAULT 'ready' CHECK (status IN ('queued', 'ready', 'failed')),
    body       TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS response_actions (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('isolate', 'quarantine', 'killproc', 'disableacct')),
    endpoint_id TEXT NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    title       TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'executing', 'completed', 'rejected', 'failed')),
    steps       TEXT NOT NULL DEFAULT '[]',
    step_idx    INTEGER NOT NULL DEFAULT 0,
    proposed_by TEXT NOT NULL DEFAULT '',
    decided_by  TEXT,
    decided_at  TEXT,
    error       TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhooks (
    id         TEXT PRIMARY KEY,
    url        TEXT NOT NULL,
    secret     TEXT NOT NULL DEFAULT '',
    kind       TEXT NOT NULL DEFAULT 'detections',
    active     INTEGER NOT NULL DEFAULT 1,
    last_fire  TEXT,
    last_code  INTEGER,
    fire_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_entries (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    actor_id   TEXT REFERENCES users (id) ON DELETE SET NULL,
    actor_name TEXT NOT NULL DEFAULT 'system',
    action     TEXT NOT NULL,
    target     TEXT NOT NULL DEFAULT '',
    result     TEXT NOT NULL DEFAULT 'success' CHECK (result IN ('success', 'warning', 'failure')),
    ip         TEXT NOT NULL DEFAULT '',
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts     ON audit_entries (ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_result ON audit_entries (result);

-- local-only operational state ------------------------------------------------

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS collector_state (
    channel    TEXT PRIMARY KEY,
    bookmark   TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quarantine (
    id            TEXT PRIMARY KEY,
    original_path TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    size          INTEGER NOT NULL DEFAULT 0,
    vault_path    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    created_by    TEXT NOT NULL DEFAULT 'system',
    restored_at   TEXT
);

CREATE TABLE IF NOT EXISTS isolation (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    active     INTEGER NOT NULL DEFAULT 0,
    since      TEXT,
    expires_at TEXT,
    rule_tag   TEXT NOT NULL DEFAULT 'AegisEDR Isolate'
);

-- Seed detection content (mirrors the lab's 0002_detection.sql) --------------

INSERT OR IGNORE INTO rules (id, name, format, enabled, severity, mitre, spec, content, created_at, updated_at)
VALUES
('rule-7045-service-install', 'New service installed', 'sigma', 1, 'medium', 'T1543.003',
 '{"match":{"type":"system_event","field":"eventId","op":"eq","value":"7045"}}',
 'title: New service installed
id: aegis-7045-service-install
status: experimental
description: A service was installed on the endpoint (Service Control Manager 7045).
logsource:
    product: windows
    service: system
detection:
    selection:
        EventID: 7045
    condition: selection
tags:
    - attack.persistence
    - attack.t1543.003
level: medium', strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('rule-app-error-spike', 'Application error spike', 'behavioral', 1, 'low', 'none',
 '{"match":{"type":"app_event","field":"provider","op":"eq","value":"Application Error"},"threshold":{"count":5,"windowMinutes":30,"groupBy":"endpoint_id"}}',
 'rule:
  id: behavioral-app-error-spike
  version: 1
  signal: app_event
  provider: Application Error
  window: 30m
  threshold: 5
  mitre: [none]', strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('rule-event-burst', 'Event burst from endpoint', 'behavioral', 1, 'high', 'T1070.001',
 '{"threshold":{"count":300,"windowMinutes":5,"groupBy":"endpoint_id"}}',
 'rule:
  id: behavioral-event-burst
  version: 1
  signal: any
  window: 5m
  threshold: 300
  note: abnormal event volume may indicate log noise, flooding or tampering
  mitre: [T1070.001]', strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('rule-ioc-net-connect', 'Connection to listed IOC address', 'sigma', 1, 'critical', 'T1071.001',
 '{"match":{"type":"net_connect","field":"DestinationIp","op":"in_iocs","value":"ip"}}',
 'title: Connection to listed IOC address
id: aegis-ioc-net-connect
status: experimental
description: Outbound connection resolved to an address on the IOC list.
detection:
    selection:
        EventID: 3
        DestinationIp|in_iocs: ip
    condition: selection
tags:
    - attack.command_and_control
    - attack.t1071.001
level: critical', strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('rule-1102-audit-clear', 'Log audit cleared', 'sigma', 1, 'high', 'T1070.002',
 '{"match":{"type":"security_event","field":"eventId","op":"eq","value":"1102"}}',
 'title: Security audit log was cleared
id: aegis-1102-audit-clear
status: experimental
description: The Security audit log was cleared.
detection:
    selection:
        EventID: 1102
    condition: selection
tags:
    - attack.defense_evasion
    - attack.t1070.002
level: high', strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'));

INSERT OR IGNORE INTO iocs (id, type, value, verdict, confidence, source, context, first_seen, last_seen) VALUES
('ioc-lab-ip-1',        'ip',     '185.220.101.47', 'malicious', 92, 'lab-feed', 'Simulated lab C2 (Tor exit node)', strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),
('ioc-lab-domain-1',    'domain', 'cdn-updates-service.net', 'malicious', 88, 'lab-feed', 'Simulated malware distribution domain', strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),
('ioc-lab-sha256-1',    'sha256', '8c12c9f4da1a9b2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e', 'malicious', 85, 'lab-feed', 'Simulated rsash.exe payload hash', strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'));

INSERT OR IGNORE INTO isolation (id, active) VALUES (1, 0);
