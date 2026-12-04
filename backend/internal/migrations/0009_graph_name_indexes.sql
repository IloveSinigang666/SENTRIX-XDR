-- Placeholder-name lookup indexes, take two. The plain expression indexes
-- still drove a bitmap heap scan: a placeholder set containing one busy
-- creator PID matches thousands of scattered rows, and every match cost a
-- random heap read before the LIMIT could apply (~8s of IO on the graph
-- endpoint). Recreating them with INCLUDE (payload) lets each lookup arm run
-- as an ordered index-only scan that stops at its LIMIT (paired with the
-- UNION ALL rewrite in store.ProcessGraph's fillPlaceholderNames).
DROP INDEX IF EXISTS idx_events_proc_pid;
DROP INDEX IF EXISTS idx_events_proc_newpid;
DROP INDEX IF EXISTS idx_events_proc_procid;

CREATE INDEX IF NOT EXISTS idx_events_proc_pid
    ON events (endpoint_id, (payload->>'Pid'), ts DESC) INCLUDE (payload)
    WHERE type = 'process_create';
CREATE INDEX IF NOT EXISTS idx_events_proc_newpid
    ON events (endpoint_id, (lower(payload->>'NewProcessId')), ts DESC) INCLUDE (payload)
    WHERE type = 'process_create';
CREATE INDEX IF NOT EXISTS idx_events_proc_procid
    ON events (endpoint_id, (lower(payload->>'ProcessId')), ts DESC) INCLUDE (payload)
    WHERE type = 'process_create';

ANALYZE events;
