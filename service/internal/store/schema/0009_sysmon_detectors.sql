-- Sysmon-backed detectors (F1-F5): remote thread, cross-process memory
-- access, system-process DLL side-load, Run-key persistence, file-write
-- canary. These consume event types only Sysmon produces (EID 8/10/7/13/11);
-- without Sysmon installed they simply never fire. DNS-to-IOC (F6) is an
-- IOC match like the outbound-connection sweep and uses no rule row.

INSERT OR IGNORE INTO rules (id, name, format, enabled, severity, mitre, spec, content, version, created_at, updated_at) VALUES
('00000000-0000-0000-0000-00000000a011', 'Remote thread created in another process', 'behavioral', 1, 'critical', 'T1055',
 '{}',
 'Built-in behavioral detector: a process started a thread inside another process - the classic DLL/code injection technique. User-path sources and system-critical victims always alert.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a012', 'Cross-process memory access', 'behavioral', 1, 'critical', 'T1003',
 '{}',
 'Built-in behavioral detector: a process opened another process with VM_READ/VM_WRITE/CREATE_THREAD rights - how credentials are dumped and code is injected.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a013', 'System process loaded a DLL from a user-writable path', 'behavioral', 1, 'high', 'T1055.001',
 '{}',
 'Built-in behavioral detector: a system-critical process loaded a DLL from a user-writable folder - DLL side-loading runs attacker code with system privileges.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a014', 'Registry Run-key persistence', 'behavioral', 1, 'high', 'T1547.001',
 '{}',
 'Built-in behavioral detector: a user-path process wrote a CurrentVersion Run or RunOnce registry value - the payload relaunches at every sign-in.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a015', 'Mass file writes (ransomware canary)', 'behavioral', 1, 'high', 'T1486',
 '{}',
 'Built-in behavioral detector: one process wrote 50+ files under user folders within 60 seconds - mass encryption or a dropper staging payloads.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'));
