-- Instance-scoped dedup for behavioral detections: subject carries the
-- specific process instance (pid) so a NEW attack instance opens a new
-- detection even while an older one is still open.
ALTER TABLE detections ADD COLUMN IF NOT EXISTS subject TEXT NOT NULL DEFAULT '';
