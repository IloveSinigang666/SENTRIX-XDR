-- Phase 6: tamper-evident audit ledger + analyst notes on detections.

ALTER TABLE detections
    ADD COLUMN IF NOT EXISTS notes JSONB NOT NULL DEFAULT '[]';

CREATE TABLE IF NOT EXISTS audit_entries (
    id         BIGSERIAL PRIMARY KEY,
    ts         TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_id   UUID REFERENCES users (id) ON DELETE SET NULL,
    actor_name TEXT NOT NULL DEFAULT 'system',
    action     TEXT NOT NULL,
    target     TEXT NOT NULL DEFAULT '',
    result     TEXT NOT NULL DEFAULT 'success' CHECK (result IN ('success', 'warning', 'failure')),
    ip         TEXT NOT NULL DEFAULT '',
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_entries (ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_result ON audit_entries (result);
