/* ============================================================
   Domain store - every action mutates collections AND cascades:
   toast + notification + hash-chained audit entry. Timers drive
   the simulated async workflows (proposals, diagnostics, reports,
   rule tests, enrollment check-in) so progress continues even when
   the user navigates away.
   ============================================================ */
import { create } from 'zustand'
import type {
  AuditEntry, Detection, DetectionRule, DetStatus, EdrEvent, Endpoint, Enrollment,
  Incident, IncidentStatus, Ioc, Notification, ProposalType, Report, ResponseProposal,
  SavedSearch, TIProvider, User,
} from '../mock/types'
import {
  chainHash, defaultTree, seedAudit, seedDetections, seedEndpoints, seedEnrollments,
  seedEvents, seedIncidents, seedIocs, seedProposals, seedProviders, seedReports,
  seedRules, seedSavedSearches, seedTrees, seedUsers,
} from '../mock/seed'
import type { ProcessNode } from '../mock/types'
import type { TickResult } from '../mock/api'
import { useUi } from './ui'
import { uid } from '../lib/uid'

export interface DiagRun {
  endpointId: string
  steps: string[]
  idx: number
  done: boolean
  startedAt: number
}

export interface RuleTestLine {
  t: string
  level: 'info' | 'ok' | 'warn' | 'err'
}

export interface RuleTest {
  ruleId: string
  running: boolean
  done: boolean
  passed: number
  total: number
  lines: RuleTestLine[]
}

interface DataState {
  endpoints: Endpoint[]
  events: EdrEvent[]
  detections: Detection[]
  incidents: Incident[]
  rules: DetectionRule[]
  iocs: Ioc[]
  providers: TIProvider[]
  users: User[]
  audit: AuditEntry[]
  proposals: ResponseProposal[]
  enrollments: Enrollment[]
  savedSearches: SavedSearch[]
  reports: Report[]
  diagRuns: Record<string, DiagRun>
  ruleTests: Record<string, RuleTest>
  tickCount: number
  focusDetectionId: string | null
  focusIncidentId: string | null

  applyTick: (tick: TickResult) => void
  setFocusDetection: (id: string | null) => void
  setFocusIncident: (id: string | null) => void

  setDetectionStatus: (id: string, status: DetStatus, actor: string) => void
  addDetectionNote: (id: string, text: string, actor: string) => void
  escalateDetection: (id: string, actor: string) => string | null

  setIncidentStatus: (id: string, status: IncidentStatus, actor: string) => void
  addIncidentNote: (id: string, text: string, actor: string) => void
  toggleRemediation: (id: string, idx: number, actor: string) => void

  proposeResponse: (type: ProposalType, endpointId: string, detail: string, actor: string, title: string, incidentId?: string) => void
  approveProposal: (id: string, actor: string) => void
  rejectProposal: (id: string, actor: string) => void
  liftIsolation: (endpointId: string, actor: string) => void

  toggleRule: (id: string, actor: string) => void
  saveRule: (id: string, name: string, content: string, actor: string) => void
  validateRule: (id: string, actor: string) => void
  createRule: (name: string, format: 'Sigma' | 'YARA' | 'Behavioral', content: string, sev: Detection['sev'], mitre: string, actor: string) => void
  startRuleTest: (id: string) => void

  syncProvider: (id: string, actor: string) => void
  addInternalIoc: (value: string, actor: string) => void

  generateEnrollment: (actor: string) => void
  revokeEnrollment: (id: string, actor: string) => void
  revokeAgent: (endpointId: string, actor: string) => void
  runDiagnostics: (endpointId: string, actor: string) => void

  startReport: (type: string, name: string, actor: string) => void
  finishReport: (id: string) => void

  addSavedSearch: (name: string, q: string, type: string, ep: string, windowMs: number, actor: string) => void
  deleteSavedSearch: (id: string) => void

  addUser: (name: string, email: string, role: User['role'], actor: string) => void
  toggleUser: (id: string, actor: string) => void
  auditAction: (action: string, target: string, actor: string, result?: AuditEntry['result']) => void

  treeFor: (endpointId: string) => ProcessNode
}

const DIAG_STEPS = [
  'TLS handshake with ingest gateway (tls1.3)',
  'Agent token validation (device-bound)',
  'Collector health: process / file / network',
  'Local event buffer flush',
  'Heartbeat round-trip',
  'Configuration + rule sync',
]

let incidentSeq = 2050
let reportSeq = 10
let epSeq = 120

const ui = () => useUi.getState()

export const useData = create<DataState>()((set, get) => {
  const appendAudit = (action: string, target: string, actor: string, result: AuditEntry['result'] = 'success') => {
    set((s) => {
      const prev = s.audit.length ? s.audit[s.audit.length - 1].hash : 'genesis0'
      const ts = Date.now()
      const hash = chainHash(`${prev}|${ts}|${actor}|${action}|${target}`)
      const entry: AuditEntry = {
        id: `AUD-${8000 + s.audit.length}`,
        ts,
        actor,
        action,
        target,
        ip: actor === 'system' ? '-' : '10.10.50.2',
        result,
        prevHash: prev,
        hash,
      }
      return { audit: [...s.audit, entry] }
    })
  }

  const notify = (sev: Notification['sev'], title: string, body: string, route: string) => {
    ui().pushNotification({ sev, title, body, route })
  }

  return {
    endpoints: seedEndpoints,
    events: seedEvents,
    detections: seedDetections,
    incidents: seedIncidents,
    rules: seedRules,
    iocs: seedIocs,
    providers: seedProviders,
    users: seedUsers,
    audit: seedAudit,
    proposals: seedProposals,
    enrollments: seedEnrollments,
    savedSearches: seedSavedSearches,
    reports: seedReports,
    diagRuns: {},
    ruleTests: {},
    tickCount: 0,
    focusDetectionId: null,
    focusIncidentId: null,

    applyTick: (tick) => {
      const { tickCount } = get()
      set((s) => {
        const nextEvents = [...tick.events, ...s.events].slice(0, 600)
        const patchMap = new Map(tick.endpointPatches.map((p) => [p.id, p]))
        const endpoints = s.endpoints.map((e) => {
          const p = patchMap.get(e.id)
          return p ? { ...e, cpu: p.cpu, mem: p.mem, disk: p.disk, lastHeartbeat: p.lastHeartbeat } : e
        })
        let detections = s.detections
        let rules = s.rules
        if (tick.detection) {
          detections = [tick.detection, ...s.detections]
          rules = s.rules.map((r) => (r.id === tick.detection!.ruleId ? { ...r, hits7d: r.hits7d + 1, lastHit: Date.now() } : r))
        }
        return { events: nextEvents, endpoints, detections, rules, tickCount: tickCount + 1 }
      })
      if (tick.detection) {
        const d = tick.detection
        appendAudit('DETECTION_OPEN', d.id, 'system')
        notify(d.sev === 'critical' ? 'critical' : d.sev, `New detection · ${d.title}`, `${d.id} on ${d.endpointId} · confidence ${d.confidence}%`, '/detections')
        if (d.sev === 'critical' || d.sev === 'high') {
          ui().pushToast('warn', `New ${d.sev} detection`, `${d.id} · ${d.title}`)
        }
      }
    },

    setFocusDetection: (id) => set({ focusDetectionId: id }),
    setFocusIncident: (id) => set({ focusIncidentId: id }),

    setDetectionStatus: (id, status, actor) => {
      const det = get().detections.find((d) => d.id === id)
      if (!det || det.status === status) return
      set((s) => ({
        detections: s.detections.map((d) =>
          d.id === id
            ? { ...d, status, timeline: [...d.timeline, { ts: Date.now(), who: actor, text: `Status → ${status}`, kind: 'status' as const }] }
            : d,
        ),
      }))
      appendAudit('DETECTION_STATUS', `${id} → ${status}`, actor)
      notify('info', `Detection ${status.replace('_', ' ')}`, `${id} · ${det.title}`, '/detections')
      ui().pushToast('ok', 'Detection updated', `${id} marked ${status.replace('_', ' ')}`)
    },

    addDetectionNote: (id, text, actor) => {
      const t = text.trim()
      if (!t) return
      set((s) => ({
        detections: s.detections.map((d) =>
          d.id === id
            ? {
                ...d,
                notes: [...d.notes, { who: actor, ts: Date.now(), text: t }],
                timeline: [...d.timeline, { ts: Date.now(), who: actor, text: `Note added: ${t.slice(0, 80)}`, kind: 'note' as const }],
              }
            : d,
        ),
      }))
      appendAudit('DETECTION_NOTE_ADD', id, actor)
      ui().pushToast('ok', 'Note added', `Comment saved on ${id}`)
    },

    escalateDetection: (id, actor) => {
      const det = get().detections.find((d) => d.id === id)
      if (!det) return null
      if (det.incidentId) {
        ui().pushToast('warn', 'Already linked', `${id} belongs to ${det.incidentId}`)
        return det.incidentId
      }
      incidentSeq += 1
      const incId = `INC-${incidentSeq}`
      const ep = get().endpoints.find((e) => e.id === det.endpointId)
      const inc: Incident = {
        id: incId,
        title: `${det.title} - ${ep?.hostname ?? det.endpointId}`,
        sev: det.sev,
        status: 'investigating',
        endpointIds: [det.endpointId],
        detectionIds: [det.id],
        summary: `Escalated from ${det.id}. ${det.description}`,
        owner: actor,
        opened: Date.now(),
        updated: Date.now(),
        timeline: [
          { ts: Date.now(), who: actor, text: `Incident created from detection ${det.id}`, kind: 'open' },
          { ts: det.ts, who: 'system', text: det.title, kind: 'detect' },
        ],
        notes: [],
        remediation: [
          { text: 'Review supporting evidence and confirm scope', done: false },
          { text: 'Decide containment strategy (propose response action)', done: false },
          { text: 'Document timeline and close with findings', done: false },
        ],
      }
      set((s) => ({
        incidents: [inc, ...s.incidents],
        detections: s.detections.map((d) => (d.id === id ? { ...d, incidentId: incId } : d)),
      }))
      appendAudit('INCIDENT_ESCALATE', `${incId} ← ${id}`, actor)
      notify(det.sev === 'critical' ? 'critical' : 'high', `Incident ${incId} created`, `${det.title}`, '/incidents')
      ui().pushToast('ok', 'Incident created', `${incId} opened from ${id}`)
      return incId
    },

    setIncidentStatus: (id, status, actor) => {
      const inc = get().incidents.find((i) => i.id === id)
      if (!inc || inc.status === status) return
      set((s) => ({
        incidents: s.incidents.map((i) =>
          i.id === id
            ? {
                ...i,
                status,
                updated: Date.now(),
                timeline: [...i.timeline, { ts: Date.now(), who: actor, text: `Incident status → ${status}`, kind: 'status' as const }],
              }
            : i,
        ),
      }))
      appendAudit('INCIDENT_STATUS', `${id} → ${status}`, actor)
      notify(status === 'closed' ? 'info' : 'high', `Incident ${id} ${status}`, inc.title, '/incidents')
      ui().pushToast('ok', 'Incident updated', `${id} → ${status}`)
    },

    addIncidentNote: (id, text, actor) => {
      const t = text.trim()
      if (!t) return
      set((s) => ({
        incidents: s.incidents.map((i) =>
          i.id === id
            ? {
                ...i,
                updated: Date.now(),
                notes: [...i.notes, { who: actor, ts: Date.now(), text: t }],
                timeline: [...i.timeline, { ts: Date.now(), who: actor, text: `Note added: ${t.slice(0, 90)}`, kind: 'note' as const }],
              }
            : i,
        ),
      }))
      appendAudit('INCIDENT_NOTE_ADD', id, actor)
      ui().pushToast('ok', 'Note added', `Comment saved on ${id}`)
    },

    toggleRemediation: (id, idx, actor) => {
      set((s) => ({
        incidents: s.incidents.map((i) =>
          i.id === id
            ? {
                ...i,
                updated: Date.now(),
                remediation: i.remediation.map((r, j) => (j === idx ? { ...r, done: !r.done } : r)),
              }
            : i,
        ),
      }))
      appendAudit('INCIDENT_REMEDIATION', `${id} · step ${idx + 1}`, actor)
      ui().pushToast('ok', 'Remediation updated', 'Checklist item toggled')
    },

    proposeResponse: (type, endpointId, detail, actor, title, incidentId) => {
      const ep = get().endpoints.find((e) => e.id === endpointId)
      const proposal: ResponseProposal = {
        id: `P-${310 + get().proposals.length + Math.floor(Math.random() * 20)}`,
        type,
        title,
        endpointId,
        detail,
        by: actor,
        ts: Date.now(),
        status: 'pending',
        stepIdx: 0,
        steps: type === 'isolate'
          ? ['Validate approval policy', 'Push isolation command to agent', 'Confirm agent acknowledgement', 'Verify containment state']
          : type === 'quarantine'
            ? ['Verify file hash against proposal', 'Acquire exclusive lock', 'Move to quarantine vault', 'Record custody chain']
            : type === 'killproc'
              ? ['Enumerate process tree', 'Terminate root process', 'Verify descendants exited']
              : ['Confirm account identity', 'Disable account', 'Revoke tokens and sessions', 'Audit outcome'],
        incidentId,
      }
      set((s) => ({ proposals: [proposal, ...s.proposals] }))
      appendAudit('RESPONSE_PROPOSE', `${proposal.id} · ${type} · ${ep?.hostname ?? endpointId}`, actor)
      notify('info', `Response proposed · ${title}`, `Awaiting approval (${proposal.id})`, '/response')
      ui().pushToast('ok', 'Response proposed', `${proposal.id} is pending approval`)
    },

    approveProposal: (id, actor) => {
      const p = get().proposals.find((x) => x.id === id)
      if (!p || p.status !== 'pending') return
      set((s) => ({
        proposals: s.proposals.map((x) => (x.id === id ? { ...x, status: 'executing', stepIdx: 0, decisionBy: actor, decidedTs: Date.now() } : x)),
      }))
      appendAudit('RESPONSE_APPROVE', `${id} · ${p.type}`, actor)
      notify('high', `Response approved · ${p.title}`, `Executing on ${p.endpointId} (simulated)`, '/response')
      ui().pushToast('ok', 'Approved - executing', `${id} is running step-by-step`)

      let step = 0
      const timer = setInterval(() => {
        step += 1
        const cur = get().proposals.find((x) => x.id === id)
        if (!cur) {
          clearInterval(timer)
          return
        }
        if (step >= cur.steps.length) {
          clearInterval(timer)
          set((s) => ({
            proposals: s.proposals.map((x) => (x.id === id ? { ...x, status: 'completed', stepIdx: x.steps.length } : x)),
            endpoints: p.type === 'isolate'
              ? s.endpoints.map((e) => (e.id === p.endpointId ? { ...e, isolated: true } : e))
              : s.endpoints,
          }))
          appendAudit('RESPONSE_COMPLETE', `${id} · ${p.type}`, 'system')
          notify('info', `Response completed · ${p.title}`, `${p.endpointId} - simulated, no live change`, '/response')
          ui().pushToast('ok', 'Response completed', `${p.type.replace('acct', ' account')} finished (simulated)`)
        } else {
          set((s) => ({ proposals: s.proposals.map((x) => (x.id === id ? { ...x, stepIdx: step } : x)) }))
        }
      }, 900)
    },

    rejectProposal: (id, actor) => {
      const p = get().proposals.find((x) => x.id === id)
      if (!p || p.status !== 'pending') return
      set((s) => ({
        proposals: s.proposals.map((x) => (x.id === id ? { ...x, status: 'rejected', decisionBy: actor, decidedTs: Date.now() } : x)),
      }))
      appendAudit('RESPONSE_REJECT', `${id} · ${p.type}`, actor)
      ui().pushToast('warn', 'Proposal rejected', `${id} moved to response history`)
    },

    liftIsolation: (endpointId, actor) => {
      set((s) => ({ endpoints: s.endpoints.map((e) => (e.id === endpointId ? { ...e, isolated: false } : e)) }))
      appendAudit('RESPONSE_LIFT_ISOLATION', endpointId, actor)
      notify('info', 'Isolation lifted', `${endpointId} returned to normal network state (simulated)`, '/response')
      ui().pushToast('ok', 'Isolation lifted', `${endpointId} is reachable again (simulated)`)
    },

    toggleRule: (id, actor) => {
      const rule = get().rules.find((r) => r.id === id)
      if (!rule) return
      const next = !rule.enabled
      set((s) => ({ rules: s.rules.map((r) => (r.id === id ? { ...r, enabled: next } : r)) }))
      appendAudit('RULE_TOGGLE', `${id} → ${next ? 'enabled' : 'disabled'}`, actor)
      notify('info', `Rule ${next ? 'enabled' : 'disabled'}`, `${id} · ${rule.name}`, '/rules')
      ui().pushToast(next ? 'ok' : 'warn', `Rule ${next ? 'enabled' : 'disabled'}`, rule.name)
    },

    saveRule: (id, name, content, actor) => {
      set((s) => ({
        rules: s.rules.map((r) => (r.id === id ? { ...r, name, content, version: r.version + 1, lastValidation: null } : r)),
      }))
      appendAudit('RULE_SAVE_VERSION', `${id} v+1`, actor)
      ui().pushToast('ok', 'Rule saved', `${id} version incremented`)
    },

    validateRule: (id, actor) => {
      const rule = get().rules.find((r) => r.id === id)
      if (!rule) return
      setTimeout(() => {
        const ok = rule.format === 'Sigma'
          ? rule.content.includes('detection:') && rule.content.includes('condition:') && rule.content.includes('title:')
          : rule.format === 'YARA'
            ? rule.content.includes('rule ') && rule.content.includes('condition:') && rule.content.includes('strings:')
            : rule.content.includes('signal:') && rule.content.includes('model:')
        const msg = ok
          ? 'Schema valid · all required fields present · modifier support verified'
          : 'Validation failed · missing required sections. Sigma needs title/detection/condition; YARA needs rule/strings/condition.'
        set((s) => ({
          rules: s.rules.map((r) => (r.id === id ? { ...r, lastValidation: { ts: Date.now(), ok, msg } } : r)),
        }))
        appendAudit('RULE_VALIDATE', `${id} · ${ok ? 'pass' : 'fail'}`, actor, ok ? 'success' : 'failure')
        ui().pushToast(ok ? 'ok' : 'err', ok ? 'Validation passed' : 'Validation failed', msg)
      }, 700)
      ui().pushToast('info', 'Validating rule…', 'Checking schema and syntax')
    },

    createRule: (name, format, content, sev, mitre, actor) => {
      const id = `R-${String(400 + get().rules.length)}`
      set((s) => ({
        rules: [{ id, name, format, sev, enabled: false, version: 1, hits7d: 0, lastHit: null, mitre, content, lastValidation: null }, ...s.rules],
      }))
      appendAudit('RULE_CREATE', `${id} · ${name}`, actor)
      notify('info', 'Detection rule created', `${id} · ${name} (disabled until enabled)`, '/rules')
      ui().pushToast('ok', 'Rule created', `${id} added - enable when ready`)
    },

    startRuleTest: (id) => {
      const rule = get().rules.find((r) => r.id === id)
      if (!rule) return
      const lines: RuleTestLine[] = []
      const total = 60
      set((s) => ({ ruleTests: { ...s.ruleTests, [id]: { ruleId: id, running: true, done: false, passed: 0, total, lines } } }))
      const steps = [
        'Loading 60 recorded sample events…',
        'Compiling rule AST…',
        'Evaluating selection clauses…',
        'Applying correlation window…',
        'Scoring matches…',
      ]
      let i = 0
      const iv = setInterval(() => {
        i += 1
        set((s) => {
          const rt = s.ruleTests[id]
          if (!rt) return s
          const lines2 = [...rt.lines, { t: steps[Math.min(i - 1, steps.length - 1)], level: 'info' as const }]
          const matched = Math.max(1, rule.hits7d % 6)
          if (i === steps.length) {
            lines2.push({ t: `matched ${matched} / ${total} sample events (${((matched / total) * 100).toFixed(1)}%)`, level: 'ok' })
            return { ruleTests: { ...s.ruleTests, [id]: { ...rt, running: false, done: true, passed: matched, lines: lines2 } } }
          }
          return { ruleTests: { ...s.ruleTests, [id]: { ...rt, passed: matched, lines: lines2 } } }
        })
        if (i >= steps.length) clearInterval(iv)
      }, 450)
    },

    syncProvider: (id, actor) => {
      const p = get().providers.find((x) => x.id === id)
      if (!p || p.status === 'syncing') return
      set((s) => ({ providers: s.providers.map((x) => (x.id === id ? { ...x, status: 'syncing' } : x)) }))
      setTimeout(() => {
        const degraded = Math.random() < 0.25
        set((s) => ({
          providers: s.providers.map((x) =>
            x.id === id
              ? { ...x, status: degraded ? 'degraded' : 'ok', lastSync: Date.now(), quotaPct: degraded ? Math.min(99, x.quotaPct + 4) : Math.max(5, x.quotaPct - 2) }
              : x,
          ),
        }))
        appendAudit('TI_SYNC', `${id} · ${degraded ? 'degraded' : 'ok'}`, actor, degraded ? 'warning' : 'success')
        notify(degraded ? 'medium' : 'info', `${p.name} sync ${degraded ? 'degraded' : 'complete'}`, degraded ? 'Provider quota is close to its limit' : 'Indicators refreshed', '/intel')
        ui().pushToast(degraded ? 'warn' : 'ok', `${p.name} sync ${degraded ? 'degraded' : 'finished'}`, degraded ? 'Quota nearly exhausted' : 'Feed updated')
      }, 1800)
    },

    addInternalIoc: (value, actor) => {
      if (get().iocs.some((i) => i.value === value)) return
      set((s) => ({
        iocs: [
          { value, type: value.includes('.') && /^\d+\.\d+\.\d+\.\d+$/.test(value) ? 'ip' : value.length >= 32 ? 'sha256' : 'domain', verdict: 'suspicious', sources: ['Internal'], confidence: 50, firstSeen: Date.now(), lastSeen: Date.now(), context: 'Added by analyst from enrichment lookup' },
          ...s.iocs,
        ],
      }))
      appendAudit('IOC_CREATE_INTERNAL', value, actor)
      ui().pushToast('ok', 'IOC added', `${value} saved as internal indicator`)
    },

    generateEnrollment: (actor) => {
      const seg = () => Math.random().toString(36).slice(2, 6).toUpperCase()
      const code = `EDR-${seg()}-${seg()}-${seg()}`
      const enr: Enrollment = { id: uid('EN'), code, createdAt: Date.now(), expiresAt: Date.now() + 30 * 60_000, status: 'pending' }
      set((s) => ({ enrollments: [enr, ...s.enrollments] }))
      appendAudit('ENROLLMENT_CREATE', code, actor)
      notify('info', 'Enrollment code generated', `Valid for 30 minutes · ${code}`, '/agents')
      ui().pushToast('ok', 'Enrollment code generated', 'Valid for 30 minutes')

      /* simulated device checks in with this code */
      setTimeout(() => {
        epSeq += 1
        const newId = `EP-${epSeq}`
        const host = `NEW-LAB-${String(epSeq - 119).padStart(2, '0')}`
        const ep: Endpoint = {
          id: newId, hostname: host, os: 'Windows 11 Pro 23H2', ip: `10.10.20.${100 + (epSeq % 40)}`,
          agentVersion: '1.4.2', status: 'online', isolated: false, risk: 4, health: 'healthy',
          cpu: 9, mem: 28, disk: 31, uptimeH: 0, lastHeartbeat: Date.now(), telemetry: 'standard', group: 'Workstations',
        }
        set((s) => ({
          endpoints: [...s.endpoints, ep],
          enrollments: s.enrollments.map((e2) => (e2.id === enr.id ? { ...e2, status: 'used', hostname: host } : e2)),
        }))
        appendAudit('ENROLLMENT_USED', `${code} → ${host}`, 'system')
        notify('info', `New device enrolled · ${host}`, 'Agent 1.4.2 checked in and heartbeat is healthy', '/endpoints')
        ui().pushToast('ok', `${host} enrolled`, 'Simulated device completed enrollment')
      }, 7000)
    },

    revokeEnrollment: (id, actor) => {
      const enr = get().enrollments.find((e) => e.id === id)
      if (!enr || enr.status !== 'pending') return
      set((s) => ({ enrollments: s.enrollments.map((e) => (e.id === id ? { ...e, status: 'revoked' } : e)) }))
      appendAudit('ENROLLMENT_REVOKE', enr.code, actor)
      ui().pushToast('warn', 'Enrollment revoked', 'The code can no longer be redeemed')
    },

    revokeAgent: (endpointId, actor) => {
      set((s) => ({
        endpoints: s.endpoints.map((e) =>
          e.id === endpointId ? { ...e, status: 'offline', health: 'unknown', lastHeartbeat: Date.now() } : e,
        ),
      }))
      appendAudit('AGENT_REVOKE', endpointId, actor)
      notify('medium', 'Agent revoked', `${endpointId} will no longer report telemetry`, '/agents')
      ui().pushToast('warn', 'Agent revoked', `${endpointId} is now offline`)
    },

    runDiagnostics: (endpointId, actor) => {
      const existing = get().diagRuns[endpointId]
      if (existing && !existing.done) return
      const run: DiagRun = { endpointId, steps: DIAG_STEPS, idx: 0, done: false, startedAt: Date.now() }
      set((s) => ({ diagRuns: { ...s.diagRuns, [endpointId]: run } }))
      appendAudit('AGENT_DIAGNOSTICS', endpointId, actor)
      let i = 0
      const iv = setInterval(() => {
        i += 1
        set((s) => {
          const cur = s.diagRuns[endpointId]
          if (!cur) return s
          if (i >= cur.steps.length) {
            clearInterval(iv)
            return { diagRuns: { ...s.diagRuns, [endpointId]: { ...cur, idx: cur.steps.length, done: true } } }
          }
          return { diagRuns: { ...s.diagRuns, [endpointId]: { ...cur, idx: i } } }
        })
        if (i >= DIAG_STEPS.length) clearInterval(iv)
      }, 750)
      ui().pushToast('info', 'Diagnostics started', `Running ${DIAG_STEPS.length} checks on ${endpointId}`)
    },

    startReport: (type, name, actor) => {
      reportSeq += 1
      const id = `REP-${reportSeq}`
      const report: Report = { id, name, type, status: 'queued', progress: 0, created: Date.now(), by: actor }
      set((s) => ({ reports: [report, ...s.reports] }))
      appendAudit('REPORT_GENERATE', `${id} · ${type}`, actor)
      ui().pushToast('info', 'Report queued', `${name} - generating`)
      const iv = setInterval(() => {
        const cur = get().reports.find((r) => r.id === id)
        if (!cur) {
          clearInterval(iv)
          return
        }
        if (cur.progress >= 100) {
          clearInterval(iv)
          set((s) => ({ reports: s.reports.map((r) => (r.id === id ? { ...r, status: 'completed', progress: 100, sizeKb: 180 + Math.floor(Math.random() * 400) } : r)) }))
          notify('info', 'Report ready', `${name} finished generating`, '/reports')
          ui().pushToast('ok', 'Report ready', 'Download it from the generated reports list')
          return
        }
        const next = Math.min(100, cur.progress + 7 + Math.floor(Math.random() * 9))
        set((s) => ({ reports: s.reports.map((r) => (r.id === id ? { ...r, status: 'running', progress: next } : r)) }))
      }, 500)
    },

    finishReport: (id) => {
      set((s) => ({ reports: s.reports.map((r) => (r.id === id ? { ...r, status: 'completed', progress: 100, sizeKb: r.sizeKb ?? 250 } : r)) }))
    },

    addSavedSearch: (name, q, type, ep, windowMs, actor) => {
      const ss: SavedSearch = { id: uid('SS'), name, q, type, ep, windowMs }
      set((s) => ({ savedSearches: [...s.savedSearches, ss] }))
      appendAudit('SAVED_SEARCH_CREATE', name, actor)
      ui().pushToast('ok', 'Search saved', name)
    },

    deleteSavedSearch: (id) => {
      set((s) => ({ savedSearches: s.savedSearches.filter((x) => x.id !== id) }))
      ui().pushToast('info', 'Saved search removed', '')
    },

    addUser: (name, email, role, actor) => {
      const u: User = { id: uid('U'), name, email, role, lastActive: Date.now(), status: 'active' }
      set((s) => ({ users: [...s.users, u] }))
      appendAudit('USER_CREATE', `${name} · ${role}`, actor)
      notify('info', 'User created', `${name} (${role}) can now sign in`, '/settings')
      ui().pushToast('ok', 'User created', `${name} · ${role}`)
    },

    toggleUser: (id, actor) => {
      const user = get().users.find((u) => u.id === id)
      if (!user) return
      const next = user.status === 'active' ? 'disabled' : 'active'
      set((s) => ({ users: s.users.map((u) => (u.id === id ? { ...u, status: next } : u)) }))
      appendAudit('USER_STATUS', `${id} → ${next}`, actor)
      ui().pushToast(next === 'active' ? 'ok' : 'warn', `User ${next}`, user.name)
    },

    auditAction: (action, target, actor, result = 'success') => {
      appendAudit(action, target, actor, result)
      ui().pushToast('ok', 'Saved', `${action} · ${target}`)
    },

    treeFor: (endpointId) => {
      const ep = get().endpoints.find((e) => e.id === endpointId)
      return seedTrees[endpointId] ?? (ep ? defaultTree(ep) : defaultTree(seedEndpoints[0]))
    },
  }
})
