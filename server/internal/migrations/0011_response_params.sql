-- Structured targets for response actions (Phase 5): the desktop engine
-- executes real actions, so a proposal must carry machine-readable params —
-- killproc {pid, image, createdAt}, quarantine {path, sha256},
-- disableacct {username}. Simulated lab execution ignores it.
ALTER TABLE response_actions ADD COLUMN IF NOT EXISTS params JSONB NOT NULL DEFAULT '{}';
ALTER TABLE response_actions ADD COLUMN IF NOT EXISTS error TEXT NOT NULL DEFAULT '';
