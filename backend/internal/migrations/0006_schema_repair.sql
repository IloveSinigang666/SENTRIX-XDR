-- Schema repair. An out-of-band database restore (during the SIEM/EDR database
-- separation) left the cluster without primary keys on 9 tables, every foreign
-- key, and all secondary indexes from migrations 0001-0005; the events id
-- sequence also reissued 519 ids that already existed, so those duplicates
-- must be renumbered before a PK can be enforced. Idempotent: brings any
-- drifted cluster back to exactly the schema the migrations define.

-- 0) normalize the migration bookkeeping table: the restored one carried a
--    legacy NOT NULL version column the current runner never writes, which
--    would fail this very insert.
ALTER TABLE schema_migrations DROP COLUMN IF EXISTS version;

-- 1) events: reassign duplicate ids to fresh sequence values. The earliest
--    ingested row per id keeps it (no other table references event ids).
SELECT setval('events_id_seq', GREATEST((SELECT COALESCE(max(id), 1) FROM events), 1));
WITH d AS (
    SELECT ctid, row_number() OVER (PARTITION BY id ORDER BY ingested_at, ctid) AS rn
    FROM events
    WHERE id IN (SELECT id FROM events GROUP BY id HAVING count(*) > 1)
)
UPDATE events e SET id = nextval('events_id_seq')
FROM d WHERE e.ctid = d.ctid AND d.rn > 1;

-- 2) primary keys
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'events_pkey') THEN
        ALTER TABLE events ADD CONSTRAINT events_pkey PRIMARY KEY (id);
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'users_pkey') THEN
        ALTER TABLE users ADD CONSTRAINT users_pkey PRIMARY KEY (id);
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'rules_pkey') THEN
        ALTER TABLE rules ADD CONSTRAINT rules_pkey PRIMARY KEY (id);
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'iocs_pkey') THEN
        ALTER TABLE iocs ADD CONSTRAINT iocs_pkey PRIMARY KEY (id);
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'incidents_pkey') THEN
        ALTER TABLE incidents ADD CONSTRAINT incidents_pkey PRIMARY KEY (id);
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'reports_pkey') THEN
        ALTER TABLE reports ADD CONSTRAINT reports_pkey PRIMARY KEY (id);
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'response_actions_pkey') THEN
        ALTER TABLE response_actions ADD CONSTRAINT response_actions_pkey PRIMARY KEY (id);
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'webhooks_pkey') THEN
        ALTER TABLE webhooks ADD CONSTRAINT webhooks_pkey PRIMARY KEY (id);
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'schema_migrations_pkey') THEN
        ALTER TABLE schema_migrations ADD CONSTRAINT schema_migrations_pkey PRIMARY KEY (name);
    END IF;
END $$;

-- 3) unique constraints
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'users_email_key') THEN
        ALTER TABLE users ADD CONSTRAINT users_email_key UNIQUE (email);
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'iocs_value_key') THEN
        ALTER TABLE iocs ADD CONSTRAINT iocs_value_key UNIQUE (value);
    END IF;
END $$;

-- 4) foreign keys (data verified orphan-free at authoring time)
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'enrollment_codes_created_by_fkey') THEN
        ALTER TABLE enrollment_codes ADD CONSTRAINT enrollment_codes_created_by_fkey
            FOREIGN KEY (created_by) REFERENCES users (id);
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'enrollment_codes_redeemed_endpoint_id_fkey') THEN
        ALTER TABLE enrollment_codes ADD CONSTRAINT enrollment_codes_redeemed_endpoint_id_fkey
            FOREIGN KEY (redeemed_endpoint_id) REFERENCES endpoints (id);
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'events_endpoint_id_fkey') THEN
        ALTER TABLE events ADD CONSTRAINT events_endpoint_id_fkey
            FOREIGN KEY (endpoint_id) REFERENCES endpoints (id) ON DELETE CASCADE;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'detections_rule_id_fkey') THEN
        ALTER TABLE detections ADD CONSTRAINT detections_rule_id_fkey
            FOREIGN KEY (rule_id) REFERENCES rules (id);
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'detections_endpoint_id_fkey') THEN
        ALTER TABLE detections ADD CONSTRAINT detections_endpoint_id_fkey
            FOREIGN KEY (endpoint_id) REFERENCES endpoints (id) ON DELETE CASCADE;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'response_actions_endpoint_id_fkey') THEN
        ALTER TABLE response_actions ADD CONSTRAINT response_actions_endpoint_id_fkey
            FOREIGN KEY (endpoint_id) REFERENCES endpoints (id) ON DELETE CASCADE;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'audit_entries_actor_id_fkey') THEN
        ALTER TABLE audit_entries ADD CONSTRAINT audit_entries_actor_id_fkey
            FOREIGN KEY (actor_id) REFERENCES users (id) ON DELETE SET NULL;
    END IF;
END $$;

-- 5) secondary indexes (query paths: explorers, graph, detection engine)
CREATE INDEX IF NOT EXISTS idx_endpoints_status    ON endpoints (status);
CREATE INDEX IF NOT EXISTS idx_endpoints_group     ON endpoints (group_name);
CREATE INDEX IF NOT EXISTS idx_events_ts           ON events (ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_endpoint_ts  ON events (endpoint_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_type         ON events (type);
CREATE INDEX IF NOT EXISTS idx_detections_status   ON detections (status);
CREATE INDEX IF NOT EXISTS idx_detections_endpoint ON detections (endpoint_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_ts            ON audit_entries (ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_result        ON audit_entries (result);

ANALYZE;
