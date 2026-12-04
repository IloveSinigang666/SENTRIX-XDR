/* Detection Center on live data (Phase 3): server-side rule + IOC engine
   output. Status changes require the analyst role (RBAC enforced by the API). */
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery, keepPreviousData } from '@tanstack/react-query'
import { ChevronRight, Cog, Flame, MessageSquarePlus, Search, ShieldAlert, ShieldCheck, Sparkles } from 'lucide-react'
import { liveApi, type LiveDetection } from '../../lib/liveApi'
import { useUi } from '../../stores/ui'
import { can } from '../../lib/rbac'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import {
  Button, EmptyState, GenericPill, inputCls, JsonView, Mono, PageHead, Progress, SevBadge, SectionTitle, Select, StatCard,
} from '../../components/ui'

const SEV_CLASS: Record<string, string> = {
  critical: 'sev-critical',
  high: 'sev-high',
  medium: 'sev-medium',
  low: 'sev-low',
}

const STATUSES = ['all', 'new', 'in_progress', 'contained', 'resolved', 'false_positive'] as const

export function LiveDetectionCenter() {
  const navigate = useNavigate()
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const canWrite = can(session?.role, 'write')

  const [status, setStatus] = useState<(typeof STATUSES)[number]>('all')
  const [sev, setSev] = useState('all')
  const [q, setQ] = useState('')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)

  const { data, isLoading, isError, error, isFetching, refetch } = useQuery({
    queryKey: ['live-detections', status, sev],
    queryFn: () => liveApi.detections({ status: status === 'all' ? undefined : status, sev: sev === 'all' ? undefined : sev, limit: 200 }),
    placeholderData: keepPreviousData,
    refetchInterval: 6000,
    retry: 1,
  })

  const items = useMemo(() => {
    const rows = data?.items ?? []
    const needle = q.trim().toLowerCase()
    if (!needle) return rows
    return rows.filter((d) =>
      `${d.id} ${d.title} ${d.hostname} ${d.mitre} ${d.status}`.toLowerCase().includes(needle),
    )
  }, [data, q])
  const selected = items.find((d) => d.id === selectedId) ?? items[0] ?? null

  const bySev = useMemo(() => {
    const m: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 }
    for (const d of items) m[d.sev] = (m[d.sev] ?? 0) + 1
    return m
  }, [items])

  const changeStatus = async (id: string, next: LiveDetection['status']) => {
    try {
      await liveApi.setDetectionStatus(id, next)
      pushToast('ok', 'Detection updated', `Status changed to ${next.replace('_', ' ')} (server-side)`)
      await refetch()
    } catch (e) {
      pushToast('err', 'Update failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const addNote = async () => {
    if (!selected || !note.trim()) return
    setBusy(true)
    try {
      await liveApi.addDetectionNote(selected.id, note.trim())
      pushToast('ok', 'Note added', `${selected.hostname} · ${selected.title}`)
      setNote('')
      await refetch()
    } catch (e) {
      pushToast('err', 'Note failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(false)
    }
  }

  const escalate = async () => {
    if (!selected) return
    setBusy(true)
    try {
      const inc = await liveApi.escalateDetection(selected.id)
      pushToast('ok', 'Escalated to incident', `${inc.title} · ${inc.status}`)
      navigate('/incidents')
    } catch (e) {
      pushToast('err', 'Escalation failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <PageHead
        title="Detection Center"
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> live detections · rule + IOC engine evaluated every 20s · {data?.total ?? 0} match
          </span>
        }
        actions={
          <Button size="sm" variant="ghost" onClick={() => void refetch()} disabled={isFetching}>
            <Cog size={12} className={isFetching ? 'animate-spin' : ''} /> Refresh
          </Button>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Critical" value={bySev.critical} sub="open" icon={<Flame size={13} />} valueClass={bySev.critical ? 'text-err' : undefined} />
        <StatCard label="High" value={bySev.high} sub="open" icon={<ShieldAlert size={13} />} valueClass={bySev.high ? 'text-warn' : undefined} />
        <StatCard label="Medium / Low" value={bySev.medium + bySev.low} sub="open" icon={<ShieldCheck size={13} />} />
        <StatCard label="Shown" value={items.length} sub={`${status === 'all' ? 'any status' : status}`} icon={<Cog size={13} />} />
      </div>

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
            {s === 'all' ? 'All' : s.replace('_', ' ')}
          </button>
        ))}
        <Select
          ariaLabel="Severity"
          value={sev}
          onChange={setSev}
          options={[{ value: 'all', label: 'All severities' }, { value: 'critical', label: 'Critical' }, { value: 'high', label: 'High' }, { value: 'medium', label: 'Medium' }, { value: 'low', label: 'Low' }]}
          className="w-[150px]"
        />
        <div className="relative min-w-[180px] flex-1 md:max-w-[280px]">
          <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle" />
          <input className={inputCls + ' pl-8'} placeholder="Search title, host, ATT&CK…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <span className="ml-auto text-[11px] text-fg-subtle">{isFetching ? 'refreshing…' : 'polling every 6s'}</span>
      </div>

      {isLoading && <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Loading detections…</div>}
      {isError && (
        <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">
          Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.
        </div>
      )}

      {!isLoading && !isError && items.length === 0 && (
        <div className="rounded-xl border border-border bg-panel p-6">
          <EmptyState title="No detections" sub="The Cog evaluates enabled rules + IOCs every 20 seconds. Generate telemetry (agent or eventgen) to feed it." icon={<ShieldCheck size={18} />} />
        </div>
      )}

      {!isLoading && !isError && items.length > 0 && (
        <div className="grid grid-cols-12 gap-3">
          <div className="col-span-12 overflow-hidden rounded-xl border border-border bg-panel lg:col-span-5">
            <div className="max-h-[600px] overflow-y-auto">
              {items.map((d) => (
                <button
                  key={d.id}
                  onClick={() => setSelectedId(d.id)}
                  className={cn(
                    'flex w-full items-start gap-2 border-b border-border/60 px-3 py-2.5 text-left last:border-0',
                    selected?.id === d.id ? 'bg-accent-soft' : 'hover:bg-panel-2',
                  )}
                >
                  <Flame size={14} className={cn('mt-0.5 flex-none', d.sev === 'critical' ? 'text-err' : d.sev === 'high' ? 'text-warn' : 'text-fg-subtle')} />
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center gap-1.5">
                      <GenericPill className={cn(SEV_CLASS[d.sev], 'text-[9.5px]')}>{d.sev}</GenericPill>
                      <span className="truncate text-[12.5px] font-semibold">{d.title}</span>
                    </span>
                    <span className="mt-0.5 flex items-center gap-2 text-[10px] text-fg-subtle">
                      <Mono>{d.hostname}</Mono>
                      <span>{d.mitre !== 'none' ? d.mitre : ''}</span>
                      <span className="ml-auto font-mono">{ago(new Date(d.ts).getTime())}</span>
                    </span>
                    <span className="mt-0.5 block text-[10px] text-fg-subtle capitalize">{d.status.replace('_', ' ')}</span>
                  </span>
                </button>
              ))}
            </div>
          </div>

          {selected && (
            <div className="col-span-12 overflow-hidden rounded-xl border border-border bg-panel lg:col-span-7">
              <div className="border-b border-border p-3.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <SevBadge sev={selected.sev} />
                  <GenericPill className="pill-progress capitalize text-[10px]">{selected.status.replace('_', ' ')}</GenericPill>
                  {selected.mitre !== 'none' && <Mono className="text-[10.5px] text-fg-subtle">{selected.mitre}</Mono>}
                  <span className="ml-auto font-mono text-[10px] text-fg-subtle">confidence {selected.confidence}%</span>
                </div>
                <h2 className="mt-1.5 text-[15px] font-bold leading-snug">{selected.title}</h2>
                <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-fg-subtle">
                  <button onClick={() => navigate(`/endpoints/${selected.endpointId}`)} className="inline-flex items-center gap-1 text-accent hover:underline">
                    {selected.hostname} <ChevronRight size={10} />
                  </button>
                  <span>· raised {ago(new Date(selected.ts).getTime())}</span>
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-1.5">
                  <span className={cn(!canWrite && 'pointer-events-none opacity-60')}>
                    <Select
                      ariaLabel="Change status"
                      value={selected.status}
                      onChange={(v) => void changeStatus(selected.id, v as LiveDetection['status'])}
                      options={['new', 'in_progress', 'contained', 'resolved', 'false_positive'].map((s) => ({ value: s, label: `Mark ${s.replace('_', ' ')}` }))}
                      className="h-7 text-[11.5px]"
                    />
                  </span>
                  <Button size="sm" variant="ghost" disabled={!canWrite || busy} onClick={() => void escalate()}>
                    <Sparkles size={11} /> Escalate to incident
                  </Button>
                  {!canWrite && <span className="text-[10px] text-warn">analyst role required to triage</span>}
                </div>
              </div>

              <div className="p-3.5">
                <SectionTitle>Description</SectionTitle>
                <p className="text-[12.5px] leading-relaxed text-fg-muted">{selected.description}</p>

                <SectionTitle right={<span className="text-[10px] text-fg-subtle">server evidence</span>}>Evidence</SectionTitle>
                <JsonView value={selected.evidence} />

                <div className="mt-3 rounded-lg border border-border bg-bg p-2.5">
                  <div className="mb-1 flex items-center justify-between text-[10.5px] font-bold uppercase tracking-wider text-fg-subtle">
                    <span>Confidence</span><span className="font-mono text-fg">{selected.confidence}%</span>
                  </div>
                  <Progress value={selected.confidence} tone={selected.confidence >= 80 ? 'ok' : selected.confidence >= 60 ? 'accent' : 'warn'} />
                </div>

                <SectionTitle right={<span className="text-[10px] text-fg-subtle">{selected.notes?.length ?? 0} notes</span>}>Analyst notes</SectionTitle>
                <div className="space-y-2">
                  {(selected.notes ?? []).length === 0 && <div className="text-[11px] text-fg-subtle">No notes yet. Record triage context for the next analyst.</div>}
                  {(selected.notes ?? []).map((n, i) => (
                    <div key={`${n.ts}-${i}`} className="rounded-lg border border-border bg-bg p-2.5">
                      <div className="flex items-center gap-2 text-[10px] text-fg-subtle">
                        <span className="font-semibold text-fg-muted">{n.who}</span>
                        <span>·</span>
                        <Mono>{ago(new Date(n.ts).getTime())}</Mono>
                      </div>
                      <p className="mt-1 whitespace-pre-wrap text-[11.5px] leading-relaxed text-fg-muted">{n.text}</p>
                    </div>
                  ))}
                </div>
                <div className="mt-2 flex items-start gap-2">
                  <textarea
                    className="min-h-[62px] flex-1 resize-y rounded-lg border border-border bg-bg p-2 text-[11.5px] text-fg outline-none placeholder:text-fg-subtle focus:border-accent"
                    placeholder={canWrite ? 'Add triage note…' : 'Analyst role required'}
                    value={note}
                    disabled={!canWrite}
                    onChange={(e) => setNote(e.target.value)}
                  />
                  <Button size="sm" variant="primary" disabled={!canWrite || busy || !note.trim()} onClick={() => void addNote()}>
                    <MessageSquarePlus size={11} /> Add
                  </Button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
