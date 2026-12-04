-- Process exclusions (allowlist): known-benign tools that the behavioral
-- detectors must not flag. Matched by image basename, path prefix or SHA-256.
CREATE TABLE IF NOT EXISTS exclusions (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind       TEXT NOT NULL CHECK (kind IN ('image', 'path', 'hash')),
    value      TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_exclusions_kind ON exclusions (kind, value);
