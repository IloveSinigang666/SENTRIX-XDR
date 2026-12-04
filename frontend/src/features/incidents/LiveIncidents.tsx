/* Incidents on live data (Phase 4): the correlation engine groups open
   detections per endpoint; this workspace triages them. */
import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { ChevronRight, Flame, MessageSquarePlus, Search } from 'lucide-react'
import { liveApi, type LiveDetection } from '../../lib/liveApi'
import { useUi } from '../../stores/ui'
import { can } from '../../lib/rbac'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import {
  Button, EmptyState, GenericPill, inputCls, Mono, PageHead, SectionTitle, SevBadge, Select,
} from '../../components/ui'

const STATUSES = ['all', 'open', 'investigating', 'contained', 'closed'] as const

/* Legacy correlated incidents stored a JSON object in `summary` and timeline
   entries without `text` - render those as their human equivalents. */
function summaryText(s: string | undefined): string {
  if (!s) return 'No summary.'
  const t = s.trim()
  if (t.startsWith('{')) {
    try {
      const o = JSON.parse(t) as { event?: string; by?: string }
      if (o && typeof o === 'object' && o.event === 'incident_opened') {
        return `Incident opened by ${o.by ?? 'the correlation engine'}.`
      }
    } catch { /* plain text after all */ }
  }
  return s
}

function timelineText(t: { text?: string } & Record<string, unknown>): string {
  if (t.text) return t.text
  if (t.event === 'incident_opened') return `Incident opened by ${String(t.by ?? 'the correlation engine')}.`
  const raw = JSON.stringify(t)
  return raw.length > 120 ? raw.slice(0, 120) + '…' : raw
}

export function LiveIncidents() {
  const navigate = useNavigate()
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const canWrite = can(session?.role, 'write')

  const [status, setStatus] = useState<(typeof STATUSES)[number]>('all')
  const [q, setQ] = useState('')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [note, setNote] = useState('')
  const [sel, setSel] = useState<Set<string>>(new Set())
  const [bulkBusy, setBulkBusy] = useState(false)

  const { data, isLoading, isError, error, isFetching, refetch } = useQuery({
    queryKey: ['live-incidents', status],
    queryFn: () => liveApi.incidents({ status: status === 'all' ? undefined : status, limit: 100 }),
    refetchInterval: 8000,
    retry: 1,
  })

  const { data: dets } = useQuery({
    queryKey: ['live-detections-lite'],
    queryFn: () => liveApi.detections({ limit: 200 }),
    staleTime: 20_000,
  })

  const incidents = useMemo(() => {
    const rows = data?.items ?? []
    const needle = q.trim().toLowerCase()
    if (!needle) return rows
    return rows.filter((i) =>
      `${i.id} ${i.title} ${i.status} ${i.summary} ${(i.endpointIds ?? []).join(' ')}`.toLowerCase().includes(needle),
    )
  }, [data, q])
  const selected = incidents.find((i) => i.id === selectedId) ?? incidents[0] ?? null

  useEffect(() => { setNote('') }, [selected?.id])

  const detById = useMemo(() => {
    const m = new Map<string, LiveDetection>()
    for (const d of dets?.items ?? []) m.set(d.id, d)
    return m
  }, [dets])

  const changeStatus = async (id: string, next: 'open' | 'investigating' | 'contained' | 'closed') => {
    try {
      await liveApi.setIncidentStatus(id, next)
      pushToast('ok', 'Incident updated', `Status → ${next} (server-side)`)
      await refetch()
    } catch (e) {
      pushToast('err', 'Update failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const addNote = async (id: string) => {
    if (!note.trim()) return
    try {
      await liveApi.addIncidentNote(id, note.trim())
      setNote('')
      pushToast('ok', 'Note added', 'Timestamped on the server')
      await refetch()
    } catch (e) {
      pushToast('err', 'Note failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const toggleSel = (id: string) => {
    setSel((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const bulkStatus = async (next: 'open' | 'investigating' | 'contained' | 'closed') => {
    if (sel.size === 0) return
    setBulkBusy(true)
    try {
      await Promise.all([...sel].map((id) => liveApi.setIncidentStatus(id, next)))
      pushToast('ok', 'Incidents updated', `${sel.size} incident(s) → ${next}`)
      setSel(new Set())
      await refetch()
    } catch (e) {
      pushToast('err', 'Bulk update failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBulkBusy(false)
    }
  }

  return (
    <div>
      <PageHead
        title="Incidents"
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> correlation engine · open detections grouped per endpoint · {data?.total ?? 0} match
          </span>
        }
        actions={<Button size="sm" variant="ghost" onClick={() => void refetch()} disabled={isFetching}>{isFetching ? '…' : 'Refresh'}</Button>}
      />

      <div className="mb-2 flex flex-wrap items-center gap-2">
        {STATUSES.map((s) => (
          <button
            key={s}
            onClick={() => setStatus(s)}
            className={cn(
              'rounded-full border px-2.5 py-1 text-[11px] font-semibold',
              status === s ? 'border-accent bg-accent-soft text-accent' : 'border-border text-fg-muted hover:border-fg-subtle',
            )}
          >
            {s === 'all' ? 'All' : s}
          </button>
        ))}
        <div className="relative min-w-[180px] flex-1 md:max-w-[300px]">
          <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle" />
          <input className={inputCls + ' pl-8'} placeholder="Search title, status, endpoint…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <span className="ml-auto text-[11px] text-fg-subtle">{incidents.length} shown</span>
      </div>

      {sel.size > 0 && (
        <div className="mb-2 flex flex-wrap items-center gap-2 rounded-lg border border-accent/40 bg-accent-soft px-3 py-2">
          <span className="text-[11.5px] font-semibold text-accent">{sel.size} selected</span>
          <span className="text-[10.5px] text-fg-subtle">Bulk status:</span>
          {(['investigating', 'contained', 'closed'] as const).map((s) => (
            <Button key={s} size="sm" variant="ghost" disabled={bulkBusy || !canWrite} onClick={() => void bulkStatus(s)}>{s}</Button>
          ))}
          <Button size="sm" variant="ghost" className="ml-auto" onClick={() => setSel(new Set())}>Clear</Button>
        </div>
      )}

      {isLoading && <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Loading incidents…</div>}
      {isError && <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.</div>}

      {!isLoading && !isError && incidents.length === 0 && (
        <div className="rounded-xl border border-border bg-panel p-6">
          <EmptyState title="No incidents" sub="The correlation engine opens an incident when an endpoint accrues two or more open detections." icon={<Flame size={18} />} />
        </div>
      )}

      {!isLoading && !isError && incidents.length > 0 && (
        <div className="grid grid-cols-12 gap-3">
          <div className="col-span-12 overflow-hidden rounded-xl border border-border bg-panel lg:col-span-5">
            <div className="max-h-[600px] overflow-y-auto">
              {incidents.map((i) => (
                <div
                  key={i.id}
                  className={cn(
                    'flex w-full items-start gap-2 border-b border-border/60 px-3 py-2.5 text-left last:border-0',
                    selected?.id === i.id ? 'bg-accent-soft' : 'hover:bg-panel-2',
                  )}
                >
                  <input
                    type="checkbox"
                    className="mt-1 h-3 w-3 flex-none accent-[var(--accent)]"
                    checked={sel.has(i.id)}
                    onChange={() => toggleSel(i.id)}
                    aria-label={`Select ${i.title}`}
                  />
                  <button onClick={() => setSelectedId(i.id)} className="flex min-w-0 flex-1 items-start gap-2 text-left">
                    <Flame size={14} className={cn('mt-0.5 flex-none', i.sev === 'critical' ? 'text-err' : i.sev === 'high' ? 'text-warn' : 'text-fg-subtle')} />
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center gap-1.5">
                        <GenericPill className="pill-progress text-[9.5px] capitalize">{i.status}</GenericPill>
                        <span className="ml-auto font-mono text-[9.5px] text-fg-subtle">{ago(new Date(i.openedAt).getTime())}</span>
                      </span>
                      <span className="mt-0.5 block truncate text-[12.5px] font-semibold">{i.title}</span>
                      <span className="mt-0.5 flex items-center gap-2 text-[10px] text-fg-subtle">
                        <SevBadge sev={i.sev} />
                        <span>{(i.detectionIds ?? []).length} linked detections</span>
                      </span>
                    </span>
                  </button>
                </div>
              ))}
            </div>
          </div>

          {selected && (
            <div className="col-span-12 overflow-hidden rounded-xl border border-border bg-panel lg:col-span-7">
              <div className="border-b border-border p-3.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <SevBadge sev={selected.sev} />
                  <GenericPill className="pill-progress text-[10px] capitalize">{selected.status}</GenericPill>
                  <span className="ml-auto text-[10px] text-fg-subtle">opened {ago(new Date(selected.openedAt).getTime())}</span>
                </div>
                <h2 className="mt-1.5 text-[15px] font-bold leading-snug">{selected.title}</h2>
                <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                  <span className={cn(!canWrite && 'pointer-events-none opacity-60')}>
                    <Select
                      ariaLabel="Incident status"
                      value={selected.status}
                      onChange={(v) => void changeStatus(selected.id, v as 'open' | 'investigating' | 'contained' | 'closed')}
                      options={['open', 'investigating', 'contained', 'closed'].map((s) => ({ value: s, label: `Status: ${s}` }))}
                      className="h-7 text-[11.5px]"
                    />
                  </span>
                  <Button size="sm" variant="ghost" onClick={() => navigate('/detections')}>Detection Center <ChevronRight size={10} /></Button>
                </div>
              </div>

              <div className="grid grid-cols-12 gap-3 p-3.5">
                <div className="col-span-12 md:col-span-7">
                  <SectionTitle>Summary</SectionTitle>
                  <p className="text-[12.5px] leading-relaxed text-fg-muted">{summaryText(selected.summary)}</p>

                  <div className="mt-4">
                    <SectionTitle right={<span className="text-[10px] text-fg-subtle">{(selected.detectionIds ?? []).length} linked</span>}>Linked detections</SectionTitle>
                    <div className="space-y-1">
                      {(selected.detectionIds ?? []).map((id) => {
                        const d = detById.get(id)
                        return (
                          <div key={id} className="flex items-center gap-2 rounded-md border border-border bg-bg px-2 py-1.5">
                            <Mono className="text-[9.5px] text-fg-subtle">{id.slice(0, 8)}</Mono>
                            <span className="min-w-0 flex-1 truncate text-[11.5px] font-medium">{d?.title ?? 'detection'}</span>
                            <SevBadge sev={d?.sev ?? 'low'} />
                          </div>
                        )
                      })}
                    </div>
                  </div>

                  <div className="mt-4">
                    <SectionTitle>Notes</SectionTitle>
                    <div className="space-y-1.5">
                      {(selected.notes ?? []).map((n, idx) => (
                        <div key={idx} className="rounded-lg border border-border bg-bg p-2.5">
                          <div className="text-[10px] text-fg-subtle"><span className="font-semibold text-fg-muted">{n.who}</span> · {ago(new Date(n.ts).getTime())}</div>
                          <div className="mt-0.5 text-[12px] leading-snug text-fg-muted">{n.text}</div>
                        </div>
                      ))}
                      {(selected.notes ?? []).length === 0 && <div className="text-[11px] text-fg-subtle">No notes yet.</div>}
                    </div>
                    <div className="mt-2 flex gap-2">
                      <input
                        className={inputCls}
                        placeholder={canWrite ? 'Add an incident note…' : 'Read-only role - notes disabled'}
                        disabled={!canWrite}
                        value={note}
                        onChange={(e) => setNote(e.target.value)}
                        onKeyDown={(e) => { if (e.key === 'Enter') void addNote(selected.id) }}
                      />
                      <Button size="sm" disabled={!canWrite || !note.trim()} onClick={() => void addNote(selected.id)}>
                        <MessageSquarePlus size={12} /> Add
                      </Button>
                    </div>
                  </div>
                </div>

                <div className="col-span-12 md:col-span-5">
                  <SectionTitle>Timeline</SectionTitle>
                  <div className="space-y-2">
                    {(selected.timeline ?? []).map((t, i) => (
                      <div key={i} className="rounded-md border border-border bg-bg px-2 py-1.5 text-[11px] text-fg-muted">
                        {timelineText(t)}
                        <div className="mt-0.5 font-mono text-[9.5px] text-fg-subtle">
                          {t.ts ? ago(new Date(t.ts).getTime()) : ''} · {t.who ?? t.kind ?? 'event'}
                        </div>
                      </div>
                    ))}
                  </div>
                  <div className="mt-3 rounded-lg border border-dashed border-border p-2.5 text-[10px] leading-snug text-fg-subtle">
                    Correlation opens an incident at ≥2 open detections on one endpoint; later detections join automatically. Close or resolve detections to work the incident down.
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
