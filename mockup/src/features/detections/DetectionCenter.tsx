import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  ArrowUpRight, Bot, CheckCircle2, Clock, Flame, MessageSquarePlus, Search, ShieldAlert, ShieldOff, Sparkles,
} from 'lucide-react'
import { useData } from '../../stores/data'
import { useUi } from '../../stores/ui'
import { LiveDetectionCenter } from './LiveDetectionCenter'
import { can } from '../../lib/rbac'
import { ago, fmtTime } from '../../lib/time'
import { cn } from '../../lib/cn'
import type { Detection, DetStatus } from '../../mock/types'
import { DET_STATUS_CLASS, DET_STATUS_LABEL, SEVS } from '../../mock/constants'
import {
  Button, EmptyState, inputCls, KV, Mono, PageHead, Progress, Select,
  SevBadge, StatusPill, SectionTitle,
} from '../../components/ui'

const STATUS_FILTERS: { id: string; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'new', label: 'New' },
  { id: 'in_progress', label: 'In progress' },
  { id: 'contained', label: 'Contained' },
  { id: 'resolved', label: 'Resolved' },
  { id: 'false_positive', label: 'False positive' },
]

export function DetectionCenter() {
  const navigate = useNavigate()
  const detections = useData((s) => s.detections)
  const endpoints = useData((s) => s.endpoints)
  const incidents = useData((s) => s.incidents)
  const focusId = useData((s) => s.focusDetectionId)
  const setFocusDetection = useData((s) => s.setFocusDetection)
  const setDetectionStatus = useData((s) => s.setDetectionStatus)
  const addNote = useData((s) => s.addDetectionNote)
  const escalate = useData((s) => s.escalateDetection)
  const proposeResponse = useData((s) => s.proposeResponse)
  const setFocusIncident = useData((s) => s.setFocusIncident)
  const session = useUi((s) => s.session)

  const [q, setQ] = useState('')
  const [sev, setSev] = useState('all')
  const [status, setStatus] = useState('all')
  const [endpointId, setEndpointId] = useState('all')
  const [selectedId, setSelectedId] = useState<string | null>(focusId)
  const [note, setNote] = useState('')

  useEffect(() => {
    if (focusId) setSelectedId(focusId)
  }, [focusId])

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return detections.filter((d) => {
      if (sev !== 'all' && d.sev !== sev) return false
      if (status !== 'all' && d.status !== status) return false
      if (endpointId !== 'all' && d.endpointId !== endpointId) return false
      if (!needle) return true
      return `${d.id} ${d.title} ${d.endpointId} ${d.mitre} ${d.technique} ${d.ruleId}`.toLowerCase().includes(needle)
    })
  }, [detections, q, sev, status, endpointId])

  const source = useUi((s) => s.session?.source)
  /* Live API session (Phase 3): server-side detections from the rule engine. */
  if (source === 'live') return <LiveDetectionCenter />

  const selected: Detection | null = detections.find((d) => d.id === selectedId) ?? null
  const actor = session?.name ?? 'demo'
  const canWrite = can(session?.role, 'write')
  const canRespond = can(session?.role, 'respond')

  const select = (d: Detection) => {
    setSelectedId(d.id)
    setFocusDetection(d.id)
    setNote('')
  }

  const endpoint = selected ? endpoints.find((e) => e.id === selected.endpointId) : undefined
  const incident = selected?.incidentId ? incidents.find((i) => i.id === selected.incidentId) : undefined

  const quickSet = (id: string, s: DetStatus) => {
    setDetectionStatus(id, s, actor)
  }

  return (
    <div>
      <PageHead
        title="Detection Center"
        sub={`${detections.filter((d) => d.status === 'new').length} new · ${detections.filter((d) => d.status === 'in_progress').length} in progress · live simulated ingest`}
        actions={
          <div className="hidden items-center gap-2 md:flex">
            <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-ok" />
            <span className="text-[11px] text-fg-subtle">watching for new alerts</span>
          </div>
        }
      />

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="relative min-w-[220px] flex-1 md:max-w-[340px]">
          <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle" />
          <input className={inputCls + ' pl-8'} placeholder="Search title, MITRE, rule, ID…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <Select ariaLabel="Severity" value={sev} onChange={setSev} options={[{ value: 'all', label: 'All severities' }, ...SEVS.map((s) => ({ value: s, label: s[0].toUpperCase() + s.slice(1) }))]} />
        <Select
          ariaLabel="Status"
          value={status}
          onChange={setStatus}
          options={[{ value: 'all', label: 'All statuses' }, ...STATUS_FILTERS.slice(1).map((s) => ({ value: s.id, label: s.label }))]}
        />
        <Select
          ariaLabel="Endpoint"
          value={endpointId}
          onChange={setEndpointId}
          options={[{ value: 'all', label: 'All endpoints' }, ...endpoints.map((e) => ({ value: e.id, label: `${e.hostname} (${e.id})` }))]}
        />
        <span className="ml-auto text-[11px] text-fg-subtle">{filtered.length} of {detections.length}</span>
      </div>

      <div className="mb-2 flex flex-wrap gap-1.5">
        {STATUS_FILTERS.map((f) => {
          const count = f.id === 'all' ? detections.length : detections.filter((d) => d.status === f.id).length
          return (
            <button
              key={f.id}
              onClick={() => setStatus(f.id)}
              className={cn(
                'rounded-full border px-2.5 py-0.5 text-[11px] font-semibold transition-colors',
                status === f.id ? 'border-accent bg-accent-soft text-accent' : 'border-border text-fg-muted hover:text-fg',
              )}
            >
              {f.label} <span className="ml-1 opacity-60">{count}</span>
            </button>
          )
        })}
      </div>

      <div className="grid grid-cols-12 gap-3">
        <div className="col-span-12 overflow-hidden rounded-xl border border-border bg-panel lg:col-span-5">
          <div className="flex items-center justify-between border-b border-border px-3 py-2">
            <span className="text-[11px] font-bold uppercase tracking-wider text-fg-subtle">Alert queue</span>
            <span className="text-[10.5px] text-fg-subtle">severity · recency</span>
          </div>
          <div className="max-h-[640px] overflow-y-auto">
            {filtered.slice(0, 120).map((d) => (
              <button
                key={d.id}
                onClick={() => select(d)}
                className={cn(
                  'flex w-full items-start gap-2 border-b border-border/60 px-3 py-2.5 text-left transition-colors last:border-0',
                  selected?.id === d.id ? 'bg-accent-soft' : 'hover:bg-panel-2',
                )}
              >
                <span className={cn('mt-1 h-2 w-2 flex-none rounded-full', d.sev === 'critical' ? 'bg-err' : d.sev === 'high' ? 'bg-warn' : d.sev === 'medium' ? 'bg-[#eab308]' : 'bg-info')} />
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-1.5">
                    <Mono className="text-[10px] text-fg-subtle">{d.id}</Mono>
                    {d.incidentId && <span className="rounded bg-accent-soft px-1 text-[9px] font-bold text-accent">{d.incidentId}</span>}
                    <span className="ml-auto flex-none font-mono text-[9.5px] text-fg-subtle">{ago(d.ts)}</span>
                  </span>
                  <span className="mt-0.5 block truncate text-[12.5px] font-semibold text-fg">{d.title}</span>
                  <span className="mt-0.5 flex items-center gap-1.5">
                    <SevBadge sev={d.sev} />
                    <span className="font-mono text-[10px] text-fg-subtle">{d.endpointId}</span>
                    <span className="font-mono text-[10px] text-fg-subtle">· {d.mitre}</span>
                    <span className={cn('ml-auto rounded-full px-1.5 py-px text-[9.5px] font-semibold', DET_STATUS_CLASS[d.status])}>{DET_STATUS_LABEL[d.status]}</span>
                  </span>
                </span>
              </button>
            ))}
            {filtered.length === 0 && <EmptyState title="No detections match" sub="Adjust severity, status or search." icon={<ShieldAlert size={18} />} />}
          </div>
        </div>

        <div className="col-span-12 lg:col-span-7">
          {!selected && (
            <div className="rounded-xl border border-border bg-panel p-6">
              <EmptyState title="Select a detection" sub="Choose an alert from the queue to inspect evidence and triage." icon={<ShieldAlert size={18} />} />
            </div>
          )}
          {selected && (
            <div className="overflow-hidden rounded-xl border border-border bg-panel">
              <div className="border-b border-border p-3.5">
                <div className="flex items-start gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <SevBadge sev={selected.sev} />
                      <StatusPill status={selected.status} />
                      <Mono className="text-[10.5px] text-fg-subtle">{selected.id}</Mono>
                      <Mono className="text-[10px] text-fg-subtle">· {fmtTime(selected.ts)}</Mono>
                      {selected.incidentId && (
                        <button
                          onClick={() => { setFocusIncident(selected.incidentId!); navigate('/incidents') }}
                          className="inline-flex items-center gap-1 rounded-full bg-accent-soft px-2 py-0.5 text-[10px] font-bold text-accent hover:underline"
                        >
                          <Flame size={10} /> {selected.incidentId}
                        </button>
                      )}
                    </div>
                    <h2 className="mt-1.5 text-[15px] font-bold leading-snug">{selected.title}</h2>
                    <div className="mt-1 flex items-center gap-2 text-[11px] text-fg-subtle">
                      {endpoint ? (
                        <button onClick={() => navigate(`/endpoints/${endpoint.id}`)} className="inline-flex items-center gap-1 text-accent hover:underline">
                          {endpoint.hostname} ({endpoint.id}) <ArrowUpRight size={10} />
                        </button>
                      ) : selected.endpointId}
                      <span>·</span>
                      <span>{selected.mitre !== 'none' ? `${selected.mitre} — ${selected.technique}` : selected.technique}</span>
                    </div>
                  </div>
                </div>

                <div className="mt-3 flex flex-wrap items-center gap-1.5">
                  <Select
                    ariaLabel="Change status"
                    value={selected.status}
                    onChange={(v) => quickSet(selected.id, v as DetStatus)}
                    options={STATUS_FILTERS.slice(1).map((s) => ({ value: s.id, label: `Mark ${s.label.toLowerCase()}` }))}
                    className="h-7 text-[11.5px]"
                  />
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={!canWrite || !!selected.incidentId}
                    onClick={() => escalate(selected.id, actor)}
                    title={selected.incidentId ? 'Already linked to an incident' : !canWrite ? 'Requires analyst or admin' : undefined}
                  >
                    <Flame size={11} /> {selected.incidentId ? 'In incident' : 'Escalate to incident'}
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    disabled={!canRespond}
                    onClick={() => proposeResponse('isolate', selected.endpointId, `Isolation proposed from detection ${selected.id}. Simulated containment workflow.`, actor, `Isolate ${endpoint?.hostname ?? selected.endpointId}`, selected.incidentId)}
                  >
                    <ShieldOff size={11} /> Propose isolation
                  </Button>
                </div>
              </div>

              <div className="grid grid-cols-12 gap-3 p-3.5">
                <div className="col-span-12 md:col-span-8">
                  <SectionTitle>Description</SectionTitle>
                  <p className="text-[12.5px] leading-relaxed text-fg-muted">{selected.description}</p>

                  <div className="mt-4">
                    <SectionTitle>Evidence</SectionTitle>
                    <div className="rounded-lg border border-border bg-bg p-3">
                      <KV rows={selected.evidence.map((e) => ({ k: e.label, v: e.value, mono: e.mono }))} />
                    </div>
                  </div>

                  <div className="mt-4">
                    <SectionTitle>Investigation steps</SectionTitle>
                    <ol className="space-y-1.5">
                      {selected.steps.map((s, i) => (
                        <li key={i} className="flex items-start gap-2 text-[12px] text-fg-muted">
                          <span className="mt-px flex h-4 w-4 flex-none items-center justify-center rounded-full bg-panel-2 font-mono text-[9px] text-fg-subtle">{i + 1}</span>
                          {s}
                        </li>
                      ))}
                    </ol>
                  </div>

                  <div className="mt-4 rounded-lg border border-border bg-panel-2/50 p-3">
                    <div className="mb-1 flex items-center gap-1.5 text-[10.5px] font-bold uppercase tracking-wider text-fg-subtle"><Sparkles size={11} /> Known false positives</div>
                    <div className="text-[11.5px] leading-relaxed text-fg-muted">{selected.falsePositives}</div>
                  </div>
                </div>

                <div className="col-span-12 md:col-span-4">
                  <div className="rounded-lg border border-border bg-bg p-3">
                    <div className="mb-1.5 flex items-center justify-between text-[10.5px] font-bold uppercase tracking-wider text-fg-subtle">
                      <span>Confidence</span><span className="font-mono text-fg">{selected.confidence}%</span>
                    </div>
                    <Progress value={selected.confidence} tone={selected.confidence >= 80 ? 'ok' : selected.confidence >= 60 ? 'accent' : 'warn'} />
                    <div className="mt-2 text-[10px] leading-snug text-fg-subtle">Confidence reflects evidence quality, independent of severity.</div>
                  </div>

                  <div className="mt-2.5 rounded-lg border border-border bg-bg p-3">
                    <KV
                      className="!grid-cols-[52px_minmax(0,1fr)]"
                      rows={[
                        { k: 'Rule', v: selected.ruleId, mono: true },
                        { k: 'MITRE', v: selected.mitre, mono: true },
                        { k: 'Source', v: selected.id.startsWith('DET-95') ? 'live simulation' : 'seeded dataset' },
                        { k: 'Incident', v: incident?.id ?? '—', mono: true },
                      ]}
                    />
                  </div>

                  <div className="mt-2.5 rounded-lg border border-border bg-bg p-3">
                    <div className="mb-1.5 flex items-center gap-1.5 text-[10.5px] font-bold uppercase tracking-wider text-fg-subtle"><Clock size={11} /> Timeline</div>
                    <div className="space-y-2">
                      {selected.timeline.slice(-6).map((t, i) => (
                        <div key={i} className="flex gap-2">
                          <span className="mt-1 h-1.5 w-1.5 flex-none rounded-full bg-accent" />
                          <div className="min-w-0">
                            <div className="text-[10.5px] leading-snug text-fg-muted">{t.text}</div>
                            <div className="font-mono text-[9.5px] text-fg-subtle">{t.who} · {ago(t.ts)}</div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="col-span-12">
                  <SectionTitle right={<span className="text-[10.5px] text-fg-subtle">{selected.notes.length} note{selected.notes.length === 1 ? '' : 's'}</span>}>
                    Analyst notes
                  </SectionTitle>
                  <div className="space-y-1.5">
                    {selected.notes.map((n, i) => (
                      <div key={i} className="rounded-lg border border-border bg-bg p-2.5">
                        <div className="flex items-center gap-1.5 text-[10px] text-fg-subtle">
                          <span className="font-semibold text-fg-muted">{n.who}</span> · {ago(n.ts)}
                        </div>
                        <div className="mt-0.5 text-[12px] leading-snug text-fg-muted">{n.text}</div>
                      </div>
                    ))}
                    {selected.notes.length === 0 && <div className="rounded-lg border border-dashed border-border py-3 text-center text-[11px] text-fg-subtle">No notes yet.</div>}
                  </div>
                  <div className="mt-2 flex gap-2">
                    <input
                      className={inputCls}
                      placeholder={canWrite ? 'Add an investigation note…' : 'Read-only role — notes disabled'}
                      value={note}
                      disabled={!canWrite}
                      onChange={(e) => setNote(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' && note.trim() && canWrite) {
                          addNote(selected.id, note, actor)
                          setNote('')
                        }
                      }}
                    />
                    <Button
                      size="sm"
                      disabled={!canWrite || !note.trim()}
                      onClick={() => {
                        addNote(selected.id, note, actor)
                        setNote('')
                      }}
                    >
                      <MessageSquarePlus size={12} /> Add note
                    </Button>
                  </div>
                </div>
              </div>

              {selected.status === 'false_positive' && (
                <div className="flex items-center gap-2 border-t border-border px-3.5 py-2 text-[11px] text-fg-subtle">
                  <CheckCircle2 size={12} className="text-ok" /> Marked as false positive — retained for detection tuning.
                </div>
              )}
              {selected.status === 'resolved' && (
                <div className="flex items-center gap-2 border-t border-border px-3.5 py-2 text-[11px] text-fg-subtle">
                  <Bot size={12} className="text-fg-subtle" /> Resolved {ago(selected.ts)} · audit trail preserved.
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
