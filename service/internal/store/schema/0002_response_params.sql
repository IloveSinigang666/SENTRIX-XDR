-- Phase 5: structured targets for real response actions (the base schema
-- already carries the error column for failure reasons).
ALTER TABLE response_actions ADD COLUMN params TEXT NOT NULL DEFAULT '{}';
