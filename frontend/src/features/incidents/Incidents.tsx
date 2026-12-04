import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { CheckSquare, ChevronRight, Flame, MessageSquarePlus, Search, ShieldOff, Square } from 'lucide-react'
import { useData } from '../../stores/data'
import { useUi } from '../../stores/ui'
import { LiveIncidents } from './LiveIncidents'
import { can } from '../../lib/rbac'
import { ago, fmtTime } from '../../lib/time'
import { cn } from '../../lib/cn'
import type { Incident, IncidentStatus } from '../../mock/types'
import { INC_STATUS_CLASS, INC_STATUS_LABEL, PROPOSAL_META } from '../../mock/constants'
import {
  Button, EmptyState, GenericPill, inputCls, Mono, PageHead, Progress, Select, SectionTitle,
  SevBadge,
} from '../../components/ui'

const STATUSES: IncidentStatus[] = ['open', 'investigating', 'contained', 'closed']

export function Incidents() {
  const navigate = useNavigate()
  const incidents = useData((s) => s.incidents)
  const detections = useData((s) => s.detections)
  const endpoints = useData((s) => s.endpoints)
  const proposals = useData((s) => s.proposals)
  const focusId = useData((s) => s.focusIncidentId)
  const setFocusIncident = useData((s) => s.setFocusIncident)
  const setFocusDetection = useData((s) => s.setFocusDetection)
  const updateStatus = useData((s) => s.setIncidentStatus)
  const addNote = useData((s) => s.addIncidentNote)
  const toggleRemediation = useData((s) => s.toggleRemediation)
  const proposeResponse = useData((s) => s.proposeResponse)
  const session = useUi((s) => s.session)

  const [q, setQ] = useState('')
  const [sev, setSev] = useState('all')
  const [status, setStatus] = useState('all')
  const [selectedId, setSelectedId] = useState<string | null>(focusId ?? incidents[0]?.id ?? null)
  const [note, setNote] = useState('')

  useEffect(() => {
    if (focusId) setSelectedId(focusId)
  }, [focusId])

  const source = useUi((s) => s.session?.source)
  /* Live API session (Phase 4): correlation-engine incidents. */
  if (source === 'live') return <LiveIncidents />

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return incidents.filter((i) => {
      if (sev !== 'all' && i.sev !== sev) return false
      if (status !== 'all' && i.status !== status) return false
      if (!needle) return true
      return `${i.id} ${i.title} ${i.summary} ${i.owner} ${i.endpointIds.join(' ')}`.toLowerCase().includes(needle)
    })
  }, [incidents, q, sev, status])

  const selected: Incident | null = incidents.find((i) => i.id === selectedId) ?? null
  const actor = session?.name ?? 'demo'
  const canWrite = can(session?.role, 'write')
  const canRespond = can(session?.role, 'respond')

  const linkedDets = selected ? detections.filter((d) => selected.detectionIds.includes(d.id)) : []
  const linkedProps = selected ? proposals.filter((p) => p.incidentId === selected.id) : []
  const done = selected ? selected.remediation.filter((r) => r.done).length : 0

  const pick = (i: Incident) => {
    setSelectedId(i.id)
    setFocusIncident(i.id)
    setNote('')
  }

  return (
    <div>
      <PageHead
        title="Incidents"
        sub={`${incidents.filter((i) => i.status === 'open' || i.status === 'investigating').length} active · ${incidents.filter((i) => i.sev === 'critical' && i.status !== 'closed').length} critical · correlated from detections`}
        actions={
          <Button size="sm" variant="ghost" onClick={() => navigate('/detections')}>Open Detection Center <ChevronRight size={11} /></Button>
        }
      />

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="relative min-w-[220px] flex-1 md:max-w-[340px]">
          <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle" />
          <input className={inputCls + ' pl-8'} placeholder="Search incident, summary, owner, endpoint…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <Select ariaLabel="Severity" value={sev} onChange={setSev} options={[{ value: 'all', label: 'All severities' }, { value: 'critical', label: 'Critical' }, { value: 'high', label: 'High' }, { value: 'medium', label: 'Medium' }, { value: 'low', label: 'Low' }]} />
        <Select ariaLabel="Status" value={status} onChange={setStatus} options={[{ value: 'all', label: 'All statuses' }, ...STATUSES.map((s) => ({ value: s, label: INC_STATUS_LABEL[s] }))]} />
        <span className="ml-auto text-[11px] text-fg-subtle">{filtered.length} of {incidents.length}</span>
      </div>

      <div className="grid grid-cols-12 gap-3">
        <div className="col-span-12 overflow-hidden rounded-xl border border-border bg-panel lg:col-span-5">
          <div className="border-b border-border px-3 py-2 text-[11px] font-bold uppercase tracking-wider text-fg-subtle">Incident queue</div>
          <div className="max-h-[640px] overflow-y-auto">
            {filtered.map((i) => {
              const rem = i.remediation.filter((r) => r.done).length
              return (
                <button
                  key={i.id}
                  onClick={() => pick(i)}
                  className={cn(
                    'flex w-full items-start gap-2 border-b border-border/60 px-3 py-2.5 text-left last:border-0',
                    selected?.id === i.id ? 'bg-accent-soft' : 'hover:bg-panel-2',
                  )}
                >
                  <Flame size={14} className={cn('mt-0.5 flex-none', i.sev === 'critical' ? 'text-err' : i.sev === 'high' ? 'text-warn' : 'text-fg-subtle')} />
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center gap-1.5">
                      <Mono className="text-[10px] text-fg-subtle">{i.id}</Mono>
                      <span className={cn('ml-auto rounded-full px-1.5 py-px text-[9.5px] font-semibold', INC_STATUS_CLASS[i.status])}>{INC_STATUS_LABEL[i.status]}</span>
                    </span>
                    <span className="mt-0.5 block truncate text-[12.5px] font-semibold">{i.title}</span>
                    <span className="mt-0.5 flex items-center gap-2">
                      <SevBadge sev={i.sev} />
                      <span className="font-mono text-[10px] text-fg-subtle">{i.endpointIds.join(', ')}</span>
                      <span className="ml-auto font-mono text-[9.5px] text-fg-subtle">{rem}/{i.remediation.length} done · {ago(i.updated)}</span>
                    </span>
                  </span>
                </button>
              )
            })}
            {filtered.length === 0 && <EmptyState title="No incidents match" sub="Adjust filters or clear the search." icon={<Flame size={18} />} />}
          </div>
        </div>

        <div className="col-span-12 lg:col-span-7">
          {!selected && (
            <div className="rounded-xl border border-border bg-panel p-6">
              <EmptyState title="Select an incident" sub="Open an incident to review the timeline, evidence and containment checklist." icon={<Flame size={18} />} />
            </div>
          )}
          {selected && (
            <div className="overflow-hidden rounded-xl border border-border bg-panel">
              <div className="border-b border-border p-3.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <SevBadge sev={selected.sev} />
                  <GenericPill className={cn(INC_STATUS_CLASS[selected.status], 'text-[10.5px]')}>{INC_STATUS_LABEL[selected.status]}</GenericPill>
                  <Mono className="text-[10.5px] text-fg-subtle">{selected.id}</Mono>
                  <span className="text-[10px] text-fg-subtle">· owner {selected.owner} · opened {ago(selected.opened)}</span>
                </div>
                <h2 className="mt-1.5 text-[15px] font-bold leading-snug">{selected.title}</h2>
                <div className="mt-2 flex flex-wrap items-center gap-1.5">
                  {selected.endpointIds.map((id) => {
                    const ep = endpoints.find((e) => e.id === id)
                    return (
                      <button
                        key={id}
                        onClick={() => navigate(`/endpoints/${id}`)}
                        className="rounded-md border border-border px-1.5 py-0.5 font-mono text-[10px] text-fg-muted hover:border-accent hover:text-accent"
                      >
                        {ep?.hostname ?? id}
                      </button>
                    )
                  })}
                  <span className="ml-auto">
                    <Select
                      ariaLabel="Incident status"
                      value={selected.status}
                      onChange={(v) => updateStatus(selected.id, v as IncidentStatus, actor)}
                      options={STATUSES.map((s) => ({ value: s, label: `Status: ${INC_STATUS_LABEL[s]}` }))}
                      className="h-7 text-[11.5px]"
                    />
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-12 gap-3 p-3.5">
                <div className="col-span-12 md:col-span-7">
                  <SectionTitle>Summary</SectionTitle>
                  <p className="text-[12.5px] leading-relaxed text-fg-muted">{selected.summary}</p>

                  <div className="mt-4">
                    <SectionTitle right={<span className="text-[10px] text-fg-subtle">{linkedDets.length} linked</span>}>Detections</SectionTitle>
                    <div className="space-y-1">
                      {linkedDets.map((d) => (
                        <button
                          key={d.id}
                          onClick={() => { setFocusDetection(d.id); navigate('/detections') }}
                          className="flex w-full items-center gap-2 rounded-md border border-border bg-bg px-2 py-1.5 text-left hover:border-accent"
                        >
                          <SevBadge sev={d.sev} />
                          <Mono className="flex-none text-[10px] text-fg-subtle">{d.id}</Mono>
                          <span className="min-w-0 flex-1 truncate text-[11.5px] font-medium">{d.title}</span>
                          <ChevronRight size={11} className="flex-none text-fg-subtle" />
                        </button>
                      ))}
                      {linkedDets.length === 0 && <div className="text-[11px] text-fg-subtle">No linked detections.</div>}
                    </div>
                  </div>

                  <div className="mt-4">
                    <SectionTitle>Timeline</SectionTitle>
                    <div className="space-y-2.5">
                      {[...selected.timeline].sort((a, b) => a.ts - b.ts).map((t, i) => (
                        <div key={i} className="flex gap-2.5">
                          <div className="flex flex-none flex-col items-center">
                            <span className={cn('mt-1 h-2 w-2 rounded-full', t.kind === 'detect' ? 'bg-err' : t.kind === 'action' ? 'bg-ok' : t.kind === 'status' ? 'bg-accent' : 'bg-fg-subtle')} />
                            {i < selected.timeline.length - 1 && <span className="mt-1 w-px flex-1 bg-border" />}
                          </div>
                          <div className="min-w-0 pb-1">
                            <div className="text-[11.5px] leading-snug text-fg-muted">{t.text}</div>
                            <div className="mt-0.5 font-mono text-[9.5px] text-fg-subtle">{fmtTime(t.ts)} · {t.who} · {t.kind}</div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="mt-4">
                    <SectionTitle>Notes</SectionTitle>
                    <div className="space-y-1.5">
                      {selected.notes.map((n, i) => (
                        <div key={i} className="rounded-lg border border-border bg-bg p-2.5">
                          <div className="text-[10px] text-fg-subtle"><span className="font-semibold text-fg-muted">{n.who}</span> · {ago(n.ts)}</div>
                          <div className="mt-0.5 text-[12px] leading-snug text-fg-muted">{n.text}</div>
                        </div>
                      ))}
                    </div>
                    <div className="mt-2 flex gap-2">
                      <input
                        className={inputCls}
                        placeholder={canWrite ? 'Add an incident note…' : 'Read-only role - notes disabled'}
                        disabled={!canWrite}
                        value={note}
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
                        <MessageSquarePlus size={12} /> Add
                      </Button>
                    </div>
                  </div>
                </div>

                <div className="col-span-12 md:col-span-5">
                  <div className="rounded-lg border border-border bg-bg p-3">
                    <div className="flex items-center justify-between text-[10.5px] font-bold uppercase tracking-wider text-fg-subtle">
                      <span>Response checklist</span><span className="font-mono">{Math.round((done / Math.max(1, selected.remediation.length)) * 100)}%</span>
                    </div>
                    <Progress value={(done / Math.max(1, selected.remediation.length)) * 100} tone={done === selected.remediation.length ? 'ok' : 'accent'} className="mt-2" />
                    <div className="mt-3 space-y-1">
                      {selected.remediation.map((r, idx) => (
                        <button
                          key={idx}
                          onClick={() => toggleRemediation(selected.id, idx, actor)}
                          disabled={!canWrite}
                          className={cn('flex w-full items-start gap-2 rounded-md px-1 py-1 text-left hover:bg-panel-2', !canWrite && 'cursor-not-allowed opacity-80')}
                        >
                          {r.done ? <CheckSquare size={13} className="mt-px flex-none text-ok" /> : <Square size={13} className="mt-px flex-none text-fg-subtle" />}
                          <span className={cn('text-[11.5px] leading-snug', r.done ? 'text-fg-subtle line-through' : 'text-fg-muted')}>{r.text}</span>
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="mt-2.5 rounded-lg border border-border bg-bg p-3">
                    <SectionTitle>Response proposals</SectionTitle>
                    {linkedProps.length === 0 && <div className="text-[11px] text-fg-subtle">No response actions linked.</div>}
                    {linkedProps.map((p) => (
                      <div key={p.id} className="flex items-center gap-2 border-b border-border/60 py-1.5 last:border-0">
                        <GenericPill className={p.status === 'pending' ? 'pill-progress' : p.status === 'executing' ? 'pill-contained' : p.status === 'completed' ? 'pill-resolved' : 'pill-fp'}>{p.status}</GenericPill>
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-[11.5px] font-semibold">{p.title}</div>
                          <div className="text-[9.5px] text-fg-subtle">{p.id} · {PROPOSAL_META[p.type]?.label}</div>
                        </div>
                      </div>
                    ))}
                    <Button
                      size="sm"
                      variant="danger"
                      className="mt-2 w-full"
                      disabled={!canRespond || selected.endpointIds.length === 0}
                      onClick={() => proposeResponse('isolate', selected.endpointIds[0], `Containment proposed from ${selected.id}. Isolate ${selected.endpointIds.join(', ')} (simulated).`, actor, `Contain incident ${selected.id}`, selected.id)}
                    >
                      <ShieldOff size={12} /> Propose containment
                    </Button>
                  </div>

                  <div className="mt-2.5 rounded-lg border border-border bg-bg p-3">
                    <SectionTitle>Affected endpoints</SectionTitle>
                    {selected.endpointIds.map((id) => {
                      const ep = endpoints.find((e) => e.id === id)
                      return (
                        <button key={id} onClick={() => navigate(`/endpoints/${id}`)} className="flex w-full items-center gap-2 py-1 text-left hover:text-accent">
                          <span className={cn('h-1.5 w-1.5 rounded-full', ep?.status === 'online' ? 'bg-ok' : 'bg-fg-subtle')} />
                          <span className="text-[11.5px] font-medium">{ep?.hostname ?? id}</span>
                          <Mono className="ml-auto text-[9.5px] text-fg-subtle">{id}</Mono>
                        </button>
                      )
                    })}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
