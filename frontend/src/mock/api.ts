/* ============================================================
   Mock API - async boundary shaped like the future server.
   The stores consume these "responses"; swapping this file for a
   fetch client changes nothing else.
   ============================================================ */
import type { Detection, EdrEvent, Endpoint, Ioc } from './types'
import { mulberry32, pick, intRange } from './rng'
import { seedIocs } from './seed'

const MIN = 60_000
const wait = (ms: number) => new Promise<void>((r) => setTimeout(r, ms))

let seq = 91000

export interface TickResult {
  events: EdrEvent[]
  detection: Detection | null
  endpointPatches: { id: string; cpu: number; mem: number; disk: number; lastHeartbeat: number }[]
}

const TICK_TITLES: { title: string; sev: Detection['sev']; mitre: string; technique: string; ruleId: string; desc: string }[] = [
  { title: 'Unusual outbound connection from office process', sev: 'medium', mitre: 'T1071', technique: 'Application Layer Protocol', ruleId: 'R-007', desc: 'An office productivity process opened an outbound connection to a host with no prior estate visibility.' },
  { title: 'Repeated failed logons crossed threshold', sev: 'high', mitre: 'T1110.001', technique: 'Brute Force', ruleId: 'R-003', desc: 'Multiple failed authentication attempts for a single account within the correlation window.' },
  { title: 'Writable executable launched from temp directory', sev: 'medium', mitre: 'T1036', technique: 'Masquerading', ruleId: 'R-014', desc: 'A process started from a user-writable temp path with an executable extension.' },
  { title: 'Persistence registry write by scripting host', sev: 'medium', mitre: 'T1547.001', technique: 'Registry Run Keys', ruleId: 'R-005', desc: 'A script interpreter wrote an autostart registry value during a non-scheduled window.' },
  { title: 'Unsigned service registered by remote session', sev: 'high', mitre: 'T1543.003', technique: 'Windows Service', ruleId: 'R-015', desc: 'A service binary with no signature was registered while a remote session was active.' },
]

/** Called by the polling query every few seconds; simulates the ingest endpoint. */
export async function simulateTick(online: Endpoint[], tickNo: number): Promise<TickResult> {
  await wait(120 + Math.random() * 160)
  const rng = mulberry32(9000 + tickNo * 7919)
  const events: EdrEvent[] = []
  const now = Date.now()

  const n = intRange(rng, 1, 3)
  for (let i = 0; i < n; i++) {
    const ep = pick(rng, online)
    const type = pick(rng, ['process.create', 'file.write', 'net.connect', 'dns.query', 'auth.logon', 'host.metrics', 'registry.set', 'task.change'] as const)
    seq += 1
    let summary = ''
    let payload: EdrEvent['payload'] = {}
    switch (type) {
      case 'process.create': {
        const p = pick(rng, ['chrome.exe', 'Teams.exe', 'svchost.exe', 'conhost.exe', 'RuntimeBroker.exe', 'msedge.exe'])
        summary = `${p} started`
        payload = { Image: `C:\\Program Files\\${p}`, Pid: 2000 + intRange(rng, 1, 8000), User: 'CORP\\analyst' }
        break
      }
      case 'file.write':
        summary = `write ${intRange(rng, 10, 400)} KB → user profile`
        payload = { Path: `C:\\Users\\analyst\\AppData\\Local\\Temp\\${pick(rng, ['cache', 'tmp', 'log'])}${intRange(rng, 1, 900)}.tmp`, Process: pick(rng, ['chrome.exe', 'Teams.exe']) }
        break
      case 'net.connect':
        summary = 'TCP → internal service'
        payload = { DstIp: pick(rng, ['10.10.10.5', '10.10.10.8', '52.96.12.44', '20.190.151.7']), DstPort: pick(rng, [443, 80, 445]), Protocol: 'TCP' }
        break
      case 'dns.query':
        summary = `A ${pick(rng, ['portal.corp.local', 'graph.microsoft.com', 'api.corp.local'])}`
        payload = { Query: pick(rng, ['portal.corp.local', 'graph.microsoft.com', 'api.corp.local']), Type: 'A' }
        break
      case 'auth.logon':
        summary = '4624 logon (type 2)'
        payload = { TargetUserName: pick(rng, ['a.chen', 'fcastillo', 't.reyes']), LogonType: 2 }
        break
      case 'host.metrics':
        summary = `heartbeat: cpu ${intRange(rng, 5, 70)}%`
        payload = { Cpu: intRange(rng, 5, 70), Mem: intRange(rng, 20, 85), Disk: intRange(rng, 10, 90) }
        break
      case 'registry.set':
        summary = 'agent config value updated'
        payload = { TargetObject: 'HKLM\\SOFTWARE\\Company\\Agent\\Config', ValueType: 'REG_DWORD', Details: intRange(rng, 0, 40) }
        break
      case 'task.change':
        summary = 'task updated (scheduled maintenance)'
        payload = { TaskName: '\\Custom\\NightlyIndex', User: 'CORP\\svc_sched' }
        break
    }
    events.push({ id: `EVT-${seq}`, type, endpointId: ep.id, ts: now - intRange(rng, 0, 20), summary, payload, sim: true })
  }

  /* ongoing incident: WS-LAB-01 keeps beaconing while INC-2041 is unresolved */
  const lab = online.find((e) => e.id === 'EP-101')
  if (lab) {
    seq += 1
    events.push({
      id: `EVT-${seq}`, type: 'net.connect', endpointId: 'EP-101', ts: now,
      summary: 'TCP → 185.220.101.47:443 (beacon cadence)', sim: true,
      payload: { SrcIp: lab.ip, DstIp: '185.220.101.47', DstPort: 443, Protocol: 'TCP', Pid: 8152, Process: 'rsash.exe', BytesOut: 512 },
    })
  }

  const patches = online.map((e) => ({
    id: e.id,
    cpu: Math.max(3, Math.min(96, e.cpu + intRange(rng, -4, 5))),
    mem: Math.max(15, Math.min(94, e.mem + intRange(rng, -3, 3))),
    disk: e.disk,
    lastHeartbeat: now - intRange(rng, 0, 12_000),
  }))

  let detection: Detection | null = null
  if (tickNo > 2 && tickNo % 6 === 3) {
    const t = pick(rng, TICK_TITLES)
    const ep = pick(rng, online)
    detection = {
      id: `DET-95${String(10 + tickNo).slice(-2)}${intRange(rng, 10, 99)}`,
      title: t.title,
      sev: t.sev,
      confidence: intRange(rng, 48, 84),
      status: 'new',
      endpointId: ep.id,
      mitre: t.mitre,
      technique: t.technique,
      ruleId: t.ruleId,
      ts: now,
      description: t.desc,
      evidence: [
        { label: 'Endpoint', value: `${ep.hostname} (${ep.id})` },
        { label: 'Observed at', value: new Date(now).toISOString(), mono: true },
        { label: 'Correlation', value: 'Simulated by live telemetry tick' },
      ],
      falsePositives: 'Legitimate software performing similar actions during the same window.',
      steps: ['Inspect surrounding telemetry', 'Confirm with endpoint owner', 'Close or escalate'],
      notes: [],
      timeline: [{ ts: now, who: 'system', text: 'Detection opened by live simulation tick', kind: 'open' }],
    }
  }

  return { events, detection, endpointPatches: patches }
}

/** IOC enrichment against the cached feed. */
export async function enrichIoc(value: string): Promise<{ hit: Ioc | null; ms: number }> {
  const ms = 600 + Math.floor(Math.random() * 500)
  await wait(ms)
  const v = value.trim().toLowerCase()
  const hit = seedIocs.find((i) => i.value.toLowerCase() === v || i.value.toLowerCase().includes(v)) ?? null
  return { hit, ms }
}

export const lastSyncMinutes = (ts: number) => Math.round((Date.now() - ts) / MIN)
