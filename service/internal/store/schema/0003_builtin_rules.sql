-- Built-in behavioral detectors (reverse-shell catch): the engine evaluates
-- these in Go code (cross-event correlation the rule language cannot express);
-- the rows exist so the rules are visible/toggleable in the Rules page and
-- detections can reference them. Specs are empty on purpose - the evaluator
-- skips them in the generic match path and runs the Go detectors instead.

INSERT OR IGNORE INTO rules (id, name, format, enabled, severity, mitre, spec, content, version, created_at, updated_at) VALUES
('00000000-0000-0000-0000-00000000a001', 'Unsigned process made an outbound connection', 'behavioral', 1, 'critical', 'T1071',
 '{}',
 'Built-in behavioral detector: an executable without a valid signature established an outbound network connection. Typical of reverse shells, downloaders and dropped payloads calling home.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a002', 'Executable ran from a user-writable path', 'behavioral', 1, 'high', 'T1059',
 '{}',
 'Built-in behavioral detector: a process was launched from TEMP / Downloads / AppData / Public - the classic dropper and stager location.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a003', 'Suspicious command line detected', 'behavioral', 1, 'high', 'T1059.001',
 '{}',
 'Built-in behavioral detector: a command line matched a known malicious pattern (encoded PowerShell, Invoke-Expression, DownloadString, certutil/bitsadmin downloads, shadow-copy deletion, SAM registry dumps).',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'));
