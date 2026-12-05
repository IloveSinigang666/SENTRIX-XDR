-- Entity model (Phase 1 XDR foundation): users, IPs and domains as
-- first-class graph nodes. Hosts are already first-class (endpoints table).
-- events.entity_keys links every event to the entities it touches.

CREATE TABLE IF NOT EXISTS entities (
  id         TEXT PRIMARY KEY,
  type       TEXT NOT NULL CHECK (type IN ('user','ip','domain')),
  key        TEXT NOT NULL UNIQUE,
  first_seen TEXT NOT NULL,
  last_seen  TEXT NOT NULL,
  risk       INTEGER NOT NULL DEFAULT 0,
  attrs      TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_entities_type_last ON entities (type, last_seen DESC);

ALTER TABLE events ADD COLUMN entity_keys TEXT NOT NULL DEFAULT '[]';
CREATE INDEX IF NOT EXISTS idx_events_entity ON events (entity_keys);
