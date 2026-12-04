-- Anti-evasion detectors (hidden resource consumer, Task-Manager evasion,
-- watchdog respawn loop, resource hog). Logic in detect/behavioral.go;
-- specs empty so the generic match path skips them.

INSERT INTO rules (id, name, format, enabled, severity, mitre, spec, content)
VALUES
('00000000-0000-0000-0000-00000000a00c', 'Hidden process consuming resources', 'behavioral', TRUE, 'critical', 'T1014',
 '{}',
 'Built-in behavioral detector: total machine CPU is high while the visible process table explains little of it - a hidden process (rootkit/evasion). Consider an offline scan.'),

('00000000-0000-0000-0000-00000000a00d', 'Process hides when Task Manager opens', 'behavioral', TRUE, 'critical', 'T1562.001',
 '{}',
 'Built-in behavioral detector: an unsigned/user-path process exits right after Task Manager or a process explorer starts and respawns afterward - self-defense evasion.'),

('00000000-0000-0000-0000-00000000a00e', 'Watchdog respawn loop detected', 'behavioral', TRUE, 'high', 'T1059',
 '{}',
 'Built-in behavioral detector: the same unsigned/user-path executable relaunched 3+ times within 30 minutes with fresh PIDs - a watchdog keeps it alive.'),

('00000000-0000-0000-0000-00000000a00f', 'Suspicious process consuming excessive resources', 'behavioral', TRUE, 'medium', 'T1499',
 '{}',
 'Built-in behavioral detector: an unsigned or user-path process sustains high CPU or a very large working set - crypto-miner or runaway payload.')
ON CONFLICT (id) DO NOTHING;
