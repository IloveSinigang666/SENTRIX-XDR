-- Beaconing detector (Phase 2 network-domain analysis): repeated outbound
-- connections to ONE destination with low-jitter periodic cadence - implanted
-- C2 heartbeat signature. Runs on net_connect events from ANY source.

INSERT OR IGNORE INTO rules (id, name, format, enabled, severity, mitre, spec, content, version, created_at, updated_at) VALUES
('00000000-0000-0000-0000-00000000a01b', 'C2 beaconing pattern', 'behavioral', 1, 'high', 'T1071',
 '{}',
 'Built-in behavioral detector: 6+ outbound connections to one destination with a steady cadence (jitter under 25%) - implanted beacon heartbeats. Trusted publishers are exempt; IOC matches are not.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'));
