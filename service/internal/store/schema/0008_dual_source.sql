-- Dual-source process enumeration detector: the agent compares Toolhelp32
-- against NtQuerySystemInformation; a pid visible to one API but missing from
-- the other for two consecutive scans is hiding from user-mode inspection.
-- Logic in detect/behavioral.go; spec empty so the generic match path skips it.

INSERT OR IGNORE INTO rules (id, name, format, enabled, severity, mitre, spec, content, version, created_at, updated_at) VALUES
('00000000-0000-0000-0000-00000000a010', 'Process hidden from a system enumeration API', 'behavioral', 1, 'critical', 'T1014',
 '{}',
 'Built-in behavioral detector: a process is visible to one system process enumeration API but missing from another for two consecutive scans - it is hiding from user-mode inspection (rootkit/evasion). Consider an offline scan.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'));
