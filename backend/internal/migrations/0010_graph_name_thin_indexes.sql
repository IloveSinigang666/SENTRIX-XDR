-- Placeholder-name lookup, final shape. A placeholder PID that names a hot
-- creator (e.g. the service host) matches tens of thousands of child events;
-- bitmap scans over those matches — with or without INCLUDE (payload) index
-- tuples — read megabytes to extract one name. store.fillPlaceholderNames now
-- issues one correlated index seek per (PID, field) instead, so these indexes
-- must be thin: (endpoint_id, pid-expression, ts DESC), no payload payload.
DROP INDEX IF EXISTS idx_events_proc_pid;
DROP INDEX IF EXISTS idx_events_proc_newpid;
DROP INDEX IF EXISTS idx_events_proc_procid;

CREATE INDEX IF NOT EXISTS idx_events_proc_pid
    ON events (endpoint_id, (payload->>'Pid'), ts DESC)
    WHERE type = 'process_create';
CREATE INDEX IF NOT EXISTS idx_events_proc_newpid
    ON events (endpoint_id, (lower(payload->>'NewProcessId')), ts DESC)
    WHERE type = 'process_create';
CREATE INDEX IF NOT EXISTS idx_events_proc_procid
    ON events (endpoint_id, (lower(payload->>'ProcessId')), ts DESC)
    WHERE type = 'process_create';

ANALYZE events;
