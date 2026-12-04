-- Phase 1 foundation schema: users (RBAC), endpoints (inventory + heartbeat),
-- enrollment codes, and the raw event stream. Detections/incidents arrive in
-- Phases 3-4 and will reference this baseline.

CREATE TABLE users (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email          TEXT NOT NULL UNIQUE,
    name           TEXT NOT NULL,
    password_hash  TEXT NOT NULL,
    role           TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    status         TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    last_active_at TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE endpoints (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hostname          TEXT NOT NULL UNIQUE,
    ip                TEXT,
    os                TEXT NOT NULL DEFAULT 'windows',
    os_version        TEXT,
    agent_version     TEXT NOT NULL DEFAULT '0.0.0',
    group_name        TEXT NOT NULL DEFAULT 'default',
    status            TEXT NOT NULL DEFAULT 'offline' CHECK (status IN ('online', 'offline')),
    health            TEXT NOT NULL DEFAULT 'good' CHECK (health IN ('good', 'fair', 'degraded', 'critical')),
    risk              INTEGER NOT NULL DEFAULT 0 CHECK (risk BETWEEN 0 AND 100),
    telemetry_mode    TEXT NOT NULL DEFAULT 'full' CHECK (telemetry_mode IN ('full', 'reduced')),
    isolated          BOOLEAN NOT NULL DEFAULT FALSE,
    agent_token_hash  TEXT NOT NULL UNIQUE,
    enrolled_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_heartbeat_at TIMESTAMPTZ,
    uptime_seconds    BIGINT NOT NULL DEFAULT 0,
    cpu_pct           REAL,
    mem_pct           REAL,
    disk_pct          REAL
);

CREATE INDEX idx_endpoints_status ON endpoints (status);
CREATE INDEX idx_endpoints_group  ON endpoints (group_name);

CREATE TABLE enrollment_codes (
    code                 TEXT PRIMARY KEY,
    created_by           UUID REFERENCES users (id),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at           TIMESTAMPTZ NOT NULL,
    status               TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'used', 'revoked', 'expired')),
    redeemed_endpoint_id UUID REFERENCES endpoints (id),
    redeemed_at          TIMESTAMPTZ
);

CREATE TABLE events (
    id           BIGSERIAL PRIMARY KEY,
    endpoint_id  UUID NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    ts           TIMESTAMPTZ NOT NULL DEFAULT now(),
    type         TEXT NOT NULL,
    label        TEXT NOT NULL DEFAULT '',
    payload      JSONB NOT NULL DEFAULT '{}',
    -- Locked decision: synthetic eventgen data is flagged and never mixed
    -- with real telemetry.
    is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
    ingested_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_events_ts           ON events (ts DESC);
CREATE INDEX idx_events_endpoint_ts  ON events (endpoint_id, ts DESC);
CREATE INDEX idx_events_type         ON events (type);
