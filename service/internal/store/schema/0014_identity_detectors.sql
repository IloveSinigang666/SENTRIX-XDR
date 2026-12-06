-- Identity-domain detectors (Phase 4): impossible travel and IdP credential
-- fatigue, consuming idp_login / idp_login_failed events from feed pollers
-- (Authentik today; any IdP pushing those event types).

INSERT OR IGNORE INTO rules (id, name, format, enabled, severity, mitre, spec, content, version, created_at, updated_at) VALUES
('00000000-0000-0000-0000-00000000a01c', 'Impossible travel login', 'behavioral', 1, 'high', 'T1078',
 '{}',
 'Built-in behavioral detector: successful IdP logins for one account from two different source IPs within 15 minutes - physically impossible travel. One login is not the account owner.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now')),

('00000000-0000-0000-0000-00000000a01d', 'Identity credential fatigue', 'behavioral', 1, 'high', 'T1110.003',
 '{}',
 'Built-in behavioral detector: 5+ failed IdP logins for one account within the window - credential spraying or MFA fatigue. Check for a successful login right after the failures.',
 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'));
