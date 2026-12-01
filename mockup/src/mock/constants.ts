import type { DetStatus, EventType, Health, IncidentStatus, Sev } from './types'

export const SEVS: Sev[] = ['critical', 'high', 'medium', 'low']

export const SEV_LABEL: Record<Sev, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
}

/** css class defined in index.css */
export const SEV_CLASS: Record<Sev, string> = {
  critical: 'sev-critical',
  high: 'sev-high',
  medium: 'sev-medium',
  low: 'sev-low',
}

export const SEV_HEX: Record<Sev, string> = {
  critical: 'var(--sev-critical)',
  high: 'var(--sev-high)',
  medium: 'var(--sev-medium)',
  low: 'var(--sev-low)',
}

export const DET_STATUS_LABEL: Record<DetStatus, string> = {
  new: 'New',
  in_progress: 'In progress',
  contained: 'Contained',
  resolved: 'Resolved',
  false_positive: 'False positive',
}

export const DET_STATUS_CLASS: Record<DetStatus, string> = {
  new: 'pill-new',
  in_progress: 'pill-progress',
  contained: 'pill-contained',
  resolved: 'pill-resolved',
  false_positive: 'pill-fp',
}

export const INC_STATUS_LABEL: Record<IncidentStatus, string> = {
  open: 'Open',
  investigating: 'Investigating',
  contained: 'Contained',
  closed: 'Closed',
}

export const INC_STATUS_CLASS: Record<IncidentStatus, string> = {
  open: 'pill-new',
  investigating: 'pill-progress',
  contained: 'pill-contained',
  closed: 'pill-resolved',
}

export const HEALTH_CLASS: Record<Health, string> = {
  healthy: 'pill-resolved',
  attention: 'pill-progress',
  degraded: 'pill-new',
  unknown: 'pill-fp',
}

export const EVENT_TYPES: EventType[] = [
  'process.create',
  'process.terminate',
  'file.write',
  'file.delete',
  'net.connect',
  'dns.query',
  'auth.logon',
  'auth.logon_fail',
  'registry.set',
  'service.install',
  'task.change',
  'host.metrics',
]

export const EVENT_TYPE_CLASS: Record<EventType, string> = {
  'process.create': 'ev-process',
  'process.terminate': 'ev-process',
  'file.write': 'ev-file',
  'file.delete': 'ev-file',
  'net.connect': 'ev-net',
  'dns.query': 'ev-net',
  'auth.logon': 'ev-auth',
  'auth.logon_fail': 'ev-auth',
  'registry.set': 'ev-reg',
  'service.install': 'ev-svc',
  'task.change': 'ev-task',
  'host.metrics': 'ev-sys',
}

export const PROPOSAL_META: Record<string, { label: string; verb: string }> = {
  isolate: { label: 'Host isolation', verb: 'Isolate host' },
  quarantine: { label: 'File quarantine', verb: 'Quarantine file' },
  killproc: { label: 'Process termination', verb: 'Terminate process tree' },
  disableacct: { label: 'Account disable', verb: 'Disable account' },
}

export const MITRE_TACTICS = [
  {
    tactic: 'Initial Access',
    items: [
      { id: 'T1566', n: 'Phishing', c: 'covered' },
      { id: 'T1190', n: 'Exploit Public-Facing App', c: 'partial' },
      { id: 'T1078', n: 'Valid Accounts', c: 'none' },
    ],
  },
  {
    tactic: 'Execution',
    items: [
      { id: 'T1059', n: 'Command & Scripting', c: 'covered' },
      { id: 'T1204', n: 'User Execution', c: 'covered' },
      { id: 'T1053', n: 'Scheduled Task', c: 'covered' },
    ],
  },
  {
    tactic: 'Persistence',
    items: [
      { id: 'T1547', n: 'Run Keys', c: 'covered' },
      { id: 'T1543', n: 'Windows Service', c: 'partial' },
      { id: 'T1546', n: 'Event Triggers', c: 'none' },
    ],
  },
  {
    tactic: 'Defense Evasion',
    items: [
      { id: 'T1070', n: 'Indicator Removal', c: 'covered' },
      { id: 'T1036', n: 'Masquerading', c: 'covered' },
      { id: 'T1562', n: 'Impair Defenses', c: 'none' },
    ],
  },
  {
    tactic: 'Credential Access',
    items: [
      { id: 'T1003', n: 'OS Credential Dumping', c: 'covered' },
      { id: 'T1110', n: 'Brute Force', c: 'covered' },
    ],
  },
  {
    tactic: 'Lateral Movement',
    items: [
      { id: 'T1021', n: 'Remote Services', c: 'none' },
      { id: 'T1210', n: 'Remote Exploitation', c: 'none' },
    ],
  },
  {
    tactic: 'Impact',
    items: [
      { id: 'T1486', n: 'Data Encrypted', c: 'covered' },
      { id: 'T1490', n: 'Inhibit Recovery', c: 'covered' },
      { id: 'T1489', n: 'Service Stop', c: 'none' },
    ],
  },
]

export const RANGE_MS: Record<string, number> = {
  '24h': 86400000,
  '7d': 604800000,
  '30d': 2592000000,
}
