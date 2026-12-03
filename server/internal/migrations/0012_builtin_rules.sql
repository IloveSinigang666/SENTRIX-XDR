-- Built-in behavioral detectors (reverse-shell catch): the engine evaluates
-- these in Go code (cross-event correlation the rule language cannot express);
-- the rows exist so the rules are visible/toggleable in the Rules page and
-- detections can reference them. Specs are empty on purpose - the evaluator
-- skips them in the generic match path and runs the Go detectors instead.

INSERT INTO rules (id, name, format, enabled, severity, mitre, spec, content)
VALUES
('builtin-unsigned-net', 'Unsigned process made an outbound connection', 'behavioral', TRUE, 'critical', 'T1071',
 '{}',
 'Built-in behavioral detector: an executable without a valid signature established an outbound network connection. Typical of reverse shells, downloaders and dropped payloads calling home.'),

('builtin-userpath-exec', 'Executable ran from a user-writable path', 'behavioral', TRUE, 'high', 'T1059',
 '{}',
 'Built-in behavioral detector: a process was launched from TEMP / Downloads / AppData / Public - the classic dropper and stager location.'),

('builtin-suspicious-cmdline', 'Suspicious command line detected', 'behavioral', TRUE, 'high', 'T1059.001',
 '{}',
 'Built-in behavioral detector: a command line matched a known malicious pattern (encoded PowerShell, Invoke-Expression, DownloadString, certutil/bitsadmin downloads, shadow-copy deletion, SAM registry dumps).')
ON CONFLICT (id) DO NOTHING;
