-- Detection-engine query paths. The engine ticks every 15s inside the API;
-- without these indexes each threshold-rule evaluation seq-scanned the whole
-- events table (~350k rows and growing ~80k/hour) two to three times per
-- cycle, starving every other query (graph endpoint, explorers, ingest).
--
-- Threshold rules ("Event burst from endpoint", "Application error spike")
-- key on ingest time: a large backfill dump in a short window IS the anomaly.
CREATE INDEX IF NOT EXISTS idx_events_ingested_at ON events (ingested_at);

-- Event-match rules narrow by type then recency (ts > watermark).
CREATE INDEX IF NOT EXISTS idx_events_type_ts ON events (type, ts DESC);

ANALYZE events;
