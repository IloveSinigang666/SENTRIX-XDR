-- Process exclusions (allowlist): known-benign tools that the behavioral
-- detectors must not flag (e.g. unsigned open-source utilities in
-- user-writable paths). Matched by image basename, path prefix or SHA-256.
CREATE TABLE IF NOT EXISTS exclusions (
    id         TEXT PRIMARY KEY,
    kind       TEXT NOT NULL CHECK (kind IN ('image', 'path', 'hash')),
    value      TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_exclusions_kind ON exclusions (kind, value);
