-- Phase 3: detection content (rules, IOCs) and the detections they produce.

CREATE TABLE rules (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT NOT NULL,
    format     TEXT NOT NULL DEFAULT 'sigma' CHECK (format IN ('sigma', 'yara', 'behavioral')),
    enabled    BOOLEAN NOT NULL DEFAULT FALSE,
    severity   TEXT NOT NULL DEFAULT 'medium' CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    mitre      TEXT NOT NULL DEFAULT 'none',
    spec       JSONB NOT NULL DEFAULT '{}',
    content    TEXT NOT NULL DEFAULT '',
    version    INTEGER NOT NULL DEFAULT 1,
    hits_7d    INTEGER NOT NULL DEFAULT 0,
    last_hit   TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE iocs (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    type       TEXT NOT NULL CHECK (type IN ('ip', 'domain', 'url', 'sha256')),
    value      TEXT NOT NULL UNIQUE,
    verdict    TEXT NOT NULL DEFAULT 'suspicious' CHECK (verdict IN ('malicious', 'suspicious', 'clean')),
    confidence INTEGER NOT NULL DEFAULT 50 CHECK (confidence BETWEEN 0 AND 100),
    source     TEXT NOT NULL DEFAULT 'internal',
    context    TEXT NOT NULL DEFAULT '',
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE detections (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id      UUID REFERENCES rules (id),
    endpoint_id  UUID NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    sev          TEXT NOT NULL CHECK (sev IN ('low', 'medium', 'high', 'critical')),
    confidence   INTEGER NOT NULL DEFAULT 70,
    status       TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'in_progress', 'contained', 'resolved', 'false_positive')),
    title        TEXT NOT NULL,
    description  TEXT NOT NULL DEFAULT '',
    evidence     JSONB NOT NULL DEFAULT '[]',
    mitre        TEXT NOT NULL DEFAULT 'none',
    ts           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_detections_status ON detections (status);
CREATE INDEX idx_detections_endpoint ON detections (endpoint_id, ts DESC);

-- Seed: behavioral rules that fire on real Windows telemetry (System /
-- Application channels work without admin; Security rules arm automatically
-- on hosts that can read it). Seeded IOCs mirror the mockup's lab C2.
INSERT INTO rules (name, format, enabled, severity, mitre, spec, content) VALUES
('New service installed', 'sigma', TRUE, 'medium', 'T1543.003',
 '{"match":{"type":"system_event","field":"eventId","op":"eq","value":"7045"}}',
 'title: New service installed
id: aegis-7045-service-install
status: experimental
description: A service was installed on the endpoint (Service Control Manager 7045).
logsource:
    product: windows
    service: system
detection:
    selection:
        EventID: 7045
    condition: selection
tags:
    - attack.persistence
    - attack.t1543.003
level: medium'),
('Application error spike', 'behavioral', TRUE, 'low', 'none',
 '{"match":{"type":"app_event","field":"provider","op":"eq","value":"Application Error"},"threshold":{"count":5,"windowMinutes":30,"groupBy":"endpoint_id"}}',
 'rule:
  id: behavioral-app-error-spike
  version: 1
  signal: app_event
  provider: Application Error
  window: 30m
  threshold: 5
  mitre: [none]'),
('Event burst from endpoint', 'behavioral', TRUE, 'high', 'T1070.001',
 '{"threshold":{"count":300,"windowMinutes":5,"groupBy":"endpoint_id"}}',
 'rule:
  id: behavioral-event-burst
  version: 1
  signal: any
  window: 5m
  threshold: 300
  note: abnormal event volume may indicate log noise, flooding or tampering
  mitre: [T1070.001]'),
('Connection to listed IOC address', 'sigma', TRUE, 'critical', 'T1071.001',
 '{"match":{"type":"net_connect","field":"DestinationIp","op":"in_iocs","value":"ip"}}',
 'title: Connection to listed IOC address
id: aegis-ioc-net-connect
status: experimental
description: Outbound connection resolved to an address on the IOC list.
detection:
    selection:
        EventID: 3
        DestinationIp|in_iocs: ip
    condition: selection
tags:
    - attack.command_and_control
    - attack.t1071.001
level: critical'),
('Log audit cleared', 'sigma', TRUE, 'high', 'T1070.002',
 '{"match":{"type":"security_event","field":"eventId","op":"eq","value":"1102"}}',
 'title: Security audit log was cleared
id: aegis-1102-audit-clear
status: experimental
detection:
    selection:
        EventID: 1102
    condition: selection
tags:
    - attack.defense_evasion
    - attack.t1070.002
level: high');

INSERT INTO iocs (type, value, verdict, confidence, source, context) VALUES
('ip', '185.220.101.47', 'malicious', 92, 'lab-feed', 'Simulated lab C2 used by the mockup narrative (Tor exit node)'),
('domain', 'cdn-updates-service.net', 'malicious', 88, 'lab-feed', 'Simulated malware distribution domain'),
('sha256', '8c12c9f4da1a9b2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e', 'malicious', 85, 'lab-feed', 'Simulated rsash.exe payload hash');
