-- Phase 4: incidents (correlated detections) + generated investigation reports.

CREATE TABLE incidents (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title        TEXT NOT NULL,
    sev          TEXT NOT NULL CHECK (sev IN ('low', 'medium', 'high', 'critical')),
    status       TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'investigating', 'contained', 'closed')),
    endpoint_ids JSONB NOT NULL DEFAULT '[]',
    detection_ids JSONB NOT NULL DEFAULT '[]',
    summary      TEXT NOT NULL DEFAULT '',
    timeline     JSONB NOT NULL DEFAULT '[]',
    notes        JSONB NOT NULL DEFAULT '[]',
    opened_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE reports (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT NOT NULL,
    type       TEXT NOT NULL CHECK (type IN ('posture', 'detections', 'incidents', 'endpoints')),
    status     TEXT NOT NULL DEFAULT 'ready' CHECK (status IN ('queued', 'ready', 'failed')),
    body       TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
