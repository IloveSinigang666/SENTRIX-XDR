-- Self-protection detectors (G2-G5): telemetry silence, security-service
-- tampering, Sysmon stop/reconfig, audit-log clearing. Someone trying to
-- blind the EDR is itself a detection. The telemetry-gap event comes from
-- the service's own watchdog; the rest consume event types the collector
-- already ingests (Security 1102/SCM 7031/7034/Sysmon EID 4/16).

INSERT OR IGNORE INTO rules (id, name, format, enabled, severity, mitre, spec, content, version, created_at, updated_at) VALUES
('00000000-0000-0000-0000-00000000a017', 'Security telemetry stopped flowing', 'behavioral', 1, 'high', 'T1562.001',
 '{}',
 'Built-in behavioral detector: the collector went quiet while it was flowing before - the agent was paused, crashed or blinded. Silence is itself a detection.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a018', 'Security service was stopped or crashed', 'behavioral', 1, 'high', 'T1562.001',
 '{}',
 'Built-in behavioral detector: the Service Control Manager reported a security service (EDR or Sysmon) terminating unexpectedly or crashing - kill attempts and tampering.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a019', 'Sysmon was stopped or reconfigured', 'behavioral', 1, 'high', 'T1562.001',
 '{}',
 'Built-in behavioral detector: Sysmon service state changed or its config was rewritten - the kernel telemetry behind the injection and persistence detectors goes dark with it.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a01a', 'Security log was cleared', 'behavioral', 1, 'high', 'T1070.001',
 '{}',
 'Built-in behavioral detector: the Windows Security audit log was cleared (event 1102) - anti-forensics. Correlate everything in the minutes before the clear.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'));
