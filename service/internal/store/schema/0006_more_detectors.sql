-- Behavioral detector expansion (round: malware behavior coverage).
-- Logic lives in the Go engine (detect/behavioral.go); specs are empty on
-- purpose so the generic match path skips them.

INSERT OR IGNORE INTO rules (id, name, format, enabled, severity, mitre, spec, content, version, created_at, updated_at) VALUES
('00000000-0000-0000-0000-00000000a004', 'Masquerading system process', 'behavioral', 1, 'critical', 'T1036',
 '{}',
 'Built-in behavioral detector: a process using a critical system name (svchost, csrss, lsass, services, winlogon, smss) is running from outside System32 - classic masquerading.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a005', 'Office or browser spawned a script or shell', 'behavioral', 1, 'high', 'T1566.001',
 '{}',
 'Built-in behavioral detector: winword/excel/powerpnt or a browser spawned cmd/powershell/wscript/cscript/mshta - the macro-malware and drive-by pattern.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a006', 'Lateral movement connection', 'behavioral', 1, 'high', 'T1021',
 '{}',
 'Built-in behavioral detector: an unsigned or user-path process connected to SMB/RDP/SSH/WinRM - remote-execution and pass-the-hash behavior.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a007', 'Port scan from this device', 'behavioral', 1, 'medium', 'T1046',
 '{}',
 'Built-in behavioral detector: one process contacted 15+ distinct destinations within 5 minutes - scanning or worm behavior.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a008', 'Logon brute force attempt', 'behavioral', 1, 'high', 'T1110',
 '{}',
 'Built-in behavioral detector: 10+ failed logons for the same account within 10 minutes.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a009', 'Service installed from user-writable path', 'behavioral', 1, 'high', 'T1543.003',
 '{}',
 'Built-in behavioral detector: a service binary registered from TEMP/AppData/Downloads/Public - service-based persistence.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a00a', 'Double-extension executable', 'behavioral', 1, 'medium', 'T1036.007',
 '{}',
 'Built-in behavioral detector: an executable name ends with a second extension (.jpg.exe, .pdf.scr) - social-engineering disguise.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a00b', 'Dropped executable phoned home immediately', 'behavioral', 1, 'high', 'T1105',
 '{}',
 'Built-in behavioral detector: a user-path process made its first outbound connection within 60 seconds of starting - dropped-payload callout.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'));
