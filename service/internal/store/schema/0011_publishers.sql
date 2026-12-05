-- Publisher trust (Phase 0 detection quality): the agent extracts the
-- embedded Authenticode signer of every signed image; this table learns
-- which publishers are established on this machine (>= 3 distinct signed
-- images) so the user-path/unsigned detectors stop flagging everyday
-- software. Trust never gates IOC matches or kernel-signal detections.

CREATE TABLE IF NOT EXISTS known_publishers (
  publisher    TEXT PRIMARY KEY,
  images       TEXT NOT NULL DEFAULT '[]',
  first_seen   TEXT NOT NULL,
  last_seen    TEXT NOT NULL,
  sample_image TEXT NOT NULL DEFAULT ''
);

-- user-path execution alone is context, not an alert
UPDATE rules SET severity = 'medium' WHERE id = '00000000-0000-0000-0000-00000000a002';
