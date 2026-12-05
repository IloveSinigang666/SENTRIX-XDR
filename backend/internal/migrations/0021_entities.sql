-- Entity model (Phase 1 XDR foundation): users, IPs and domains as
-- first-class graph nodes. Hosts are already first-class (endpoints table).
-- events.entity_keys links every event to the entities it touches.

CREATE TABLE IF NOT EXISTS entities (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  type       TEXT NOT NULL CHECK (type IN ('user','ip','domain')),
  key        TEXT NOT NULL UNIQUE,
  first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
  risk       INTEGER NOT NULL DEFAULT 0,
  attrs      JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_entities_type_last ON entities (type, last_seen DESC);

ALTER TABLE events ADD COLUMN IF NOT EXISTS entity_keys JSONB NOT NULL DEFAULT '[]';
CREATE INDEX IF NOT EXISTS idx_events_entity ON events USING gin (entity_keys);
