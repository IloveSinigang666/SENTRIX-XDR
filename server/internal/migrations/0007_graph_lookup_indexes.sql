-- Process-graph query paths. The agent streams ~80k events/hour and the graph
-- endpoint is polled by the dashboard, so per-endpoint-per-type reads must be
-- index seeks, not filtered walks.
--
-- idx_events_endpoint_type_ts serves attachNetwork (newest net_connect per
-- endpoint), the graph window query, and every explorer filter that narrows
-- by endpoint + type before ordering by time.
CREATE INDEX IF NOT EXISTS idx_events_endpoint_type_ts
    ON events (endpoint_id, type, ts DESC);

-- fillPlaceholderNames resolves imageless pid-keyed nodes by matching payload
-- Pid / NewProcessId / ProcessId against process_create history. Those JSONB
-- extractions cannot use a plain btree, so each lookup pattern gets a partial
-- expression index (partial: only process_create rows carry these fields).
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
