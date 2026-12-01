/* Response Center on live data (Phase 5): simulated containment workflow with
   an explicit approval gate. The isolate kind flips the endpoint's isolated
   flag in the real inventory — nothing else touches a machine (SIM). */
import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Check, Clock, ShieldCheck, ShieldOff, ThumbsDown, ThumbsUp, Wrench } from 'lucide-react'
import { liveApi } from '../../lib/liveApi'
import { useUi } from '../../stores/ui'
import { can } from '../../lib/rbac'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import {
  Button, EmptyState, Field, GenericPill, inputCls, Modal, Mono, PageHead, Progress, Select, StatCard,
} from '../../components/ui'

const KINDS = ['isolate', 'quarantine', 'killproc', 'disableacct'] as const

export function LiveResponseCenter() {
  const navigate = useNavigate()
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const canRespond = can(session?.role, 'respond')

  const [proposeOpen, setProposeOpen] = useState(false)
  const [kind, setKind] = useState<(typeof KINDS)[number]>('isolate')
  const [title, setTitle] = useState('')
  const [detail, setDetail] = useState('')
  const [epId, setEpId] = useState('')

  const { data: all, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['live-responses'],
    queryFn: () => liveApi.responses(),
    refetchInterval: 3000,
    retry: 1,
  })

  const { data: eps } = useQuery({
    queryKey: ['live-endpoints-lite'],
    queryFn: () => liveApi.endpoints({ limit: 200 }),
    staleTime: 15_000,
  })

  const items = all?.items ?? []
  const pending = items.filter((r) => r.status === 'pending')
  const executing = items.filter((r) => r.status === 'executing')
  const history = items.filter((r) => r.status === 'completed' || r.status === 'rejected')
  const isolatedEps = (eps?.items ?? []).filter((e) => e.isolated)

  const decide = async (id: string, decision: 'approve' | 'reject') => {
    try {
      await liveApi.respond(id, decision)
      pushToast('ok', decision === 'approve' ? 'Approved' : 'Rejected', decision === 'approve' ? 'Simulated execution started' : 'Proposal discarded')
      await refetch()
    } catch (e) {
      pushToast('err', 'Decision failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const propose = async () => {
    try {
      await liveApi.proposeResponse(kind, epId, title.trim(), detail.trim())
      pushToast('ok', 'Proposal submitted', 'Awaiting a second responder (approval gate)')
      setProposeOpen(false)
      setTitle('')
      setDetail('')
      await refetch()
    } catch (e) {
      pushToast('err', 'Proposal failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const lift = async (id: string) => {
    try {
      await liveApi.liftIsolation(id)
      pushToast('ok', 'Isolation lifted', 'Endpoint flag cleared (simulated)')
      await refetch()
    } catch (e) {
      pushToast('err', 'Lift failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  return (
    <div>
      <PageHead
        title="Response Center"
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> simulated containment · approval-gated · isolate flips the real inventory flag
          </span>
        }
        actions={
          <span className={!canRespond ? 'pointer-events-none opacity-60' : ''}>
            <Button size="sm" variant="primary" onClick={() => { setEpId(eps?.items[0]?.id ?? ''); setProposeOpen(true) }}>
              <Wrench size={12} /> New proposal
            </Button>
          </span>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Awaiting approval" value={pending.length} sub="approval gate" icon={<Clock size={13} />} valueClass={pending.length ? 'text-warn' : undefined} />
        <StatCard label="Executing" value={executing.length} sub="server-side steps" icon={<Wrench size={13} />} />
        <StatCard label="History" value={history.length} sub="completed / rejected" icon={<ShieldCheck size={13} />} />
        <StatCard label="Isolated" value={isolatedEps.length} sub="real inventory flag" icon={<ShieldOff size={13} />} valueClass={isolatedEps.length ? 'text-err' : undefined} />
      </div>

      {isLoading && <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Loading responses…</div>}
      {isError && <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.</div>}

      <div className="grid grid-cols-12 gap-3">
        <div className="col-span-12 xl:col-span-8">
          <div className="rounded-xl border border-border bg-panel">
            <div className="border-b border-border px-3.5 py-2.5 text-[12.5px] font-bold">Approval queue <span className="ml-1.5 rounded-full bg-warn/15 px-2 py-0.5 text-[10px] text-warn">{pending.length} pending</span></div>
            <div className="p-3">
              {pending.length === 0 && <EmptyState title="Nothing awaiting approval" sub="Proposals land here for a second responder." icon={<ShieldCheck size={18} />} />}
              <div className="grid gap-2.5 md:grid-cols-2">
                {pending.map((p) => (
                  <div key={p.id} className="rounded-lg border border-border bg-bg p-3">
                    <div className="flex items-center gap-1.5">
                      <GenericPill className="pill-progress">pending</GenericPill>
                      <Mono className="text-[10px] text-fg-subtle">{p.id.slice(0, 8)}…</Mono>
                      <span className="ml-auto text-[10px] text-fg-subtle">{p.proposedBy} · {ago(new Date(p.createdAt).getTime())}</span>
                    </div>
                    <div className="mt-1 text-[12.5px] font-bold leading-snug">{p.title}</div>
                    <div className="mt-0.5 text-[10.5px] text-fg-subtle">
                      {p.kind} · <button onClick={() => navigate(`/endpoints/${p.endpointId}`)} className="font-mono text-accent hover:underline">{p.hostname}</button>
                    </div>
                    {p.detail && <p className="mt-2 text-[11px] leading-snug text-fg-muted">{p.detail}</p>}
                    <div className="mt-2 flex items-center gap-1.5">
                      <span className={cn('flex-1', !canRespond && 'pointer-events-none opacity-60')}>
                        <Button size="sm" variant="primary" className="w-full" onClick={() => void decide(p.id, 'approve')}><ThumbsUp size={11} /> Approve &amp; execute</Button>
                      </span>
                      <span className={cn(!canRespond && 'pointer-events-none opacity-60')}>
                        <Button size="sm" variant="danger" onClick={() => void decide(p.id, 'reject')}><ThumbsDown size={11} /></Button>
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {executing.length > 0 && (
            <div className="mt-3 rounded-xl border border-accent/40 bg-accent-soft/50 p-3">
              <div className="text-[12.5px] font-bold">Executing now — server-side steps</div>
              {executing.map((p) => (
                <div key={p.id} className="mt-2">
                  <div className="flex items-center gap-2 text-[12px] font-semibold">{p.title}<Mono className="text-[10px] text-fg-subtle">{p.hostname}</Mono></div>
                  <div className="mt-1.5"><Progress value={(p.stepIdx / Math.max(1, p.steps.length)) * 100} /></div>
                  <div className="mt-1.5 space-y-1">
                    {p.steps.map((s, i) => (
                      <div key={i} className="flex items-center gap-1.5 text-[10.5px]">
                        {i < p.stepIdx ? <Check size={11} className="text-ok" /> : <span className="h-2 w-2 rounded-full border border-accent" />}
                        <span className={i < p.stepIdx ? 'text-fg-subtle' : 'text-fg'}>{s}</span>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="mt-3 rounded-xl border border-border bg-panel">
            <div className="border-b border-border px-3.5 py-2.5 text-[12.5px] font-bold">Response history</div>
            <div className="p-3">
              {history.length === 0 && <div className="text-[11px] text-fg-subtle">No completed or rejected proposals yet.</div>}
              {history.map((p) => (
                <div key={p.id} className="flex flex-wrap items-center gap-2 border-b border-border/60 py-1.5 text-[11px] last:border-0">
                  <GenericPill className={p.status === 'completed' ? 'pill-resolved' : 'pill-fp'}>{p.status}</GenericPill>
                  <span className="min-w-0 flex-1 truncate font-semibold">{p.title}</span>
                  <Mono className="text-[9.5px] text-fg-subtle">{p.decidedBy ?? '—'} · {p.decidedAt ? ago(new Date(p.decidedAt).getTime()) : '—'}</Mono>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="col-span-12 xl:col-span-4">
          <div className="rounded-xl border border-border bg-panel">
            <div className="border-b border-border px-3.5 py-2.5 text-[12.5px] font-bold">Currently isolated</div>
            <div className="p-3">
              {isolatedEps.length === 0 && <EmptyState title="No endpoints isolated" sub="Approve an isolate proposal to flip the flag." icon={<ShieldCheck size={18} />} />}
              {isolatedEps.map((e) => (
                <div key={e.id} className="mb-2 rounded-lg border border-err/40 bg-err/5 p-2.5 last:mb-0">
                  <div className="flex items-center gap-2">
                    <ShieldOff size={13} className="text-err" />
                    <button onClick={() => navigate(`/endpoints/${e.id}`)} className="min-w-0 flex-1 truncate text-left text-[12px] font-semibold hover:underline">{e.hostname}</button>
                    <span className={cn(!canRespond && 'pointer-events-none opacity-60')}>
                      <Button size="sm" variant="ghost" className="!px-1.5 !py-0.5 !text-[10px]" onClick={() => void lift(e.id)}>Lift</Button>
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
          <div className="mt-3 rounded-lg border border-dashed border-warn/50 bg-warn/5 p-2.5 text-[10px] leading-snug text-fg-muted">
            Everything here is simulated. No firewall, agent process or identity provider is contacted — the only real state change is the isolated flag in the inventory table.
          </div>
        </div>
      </div>

      <Modal
        open={proposeOpen}
        onClose={() => setProposeOpen(false)}
        title="New response proposal"
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setProposeOpen(false)}>Cancel</Button>
            <Button variant="primary" disabled={!title.trim()} onClick={() => void propose()}>Submit for approval</Button>
          </div>
        }
      >
        <div className="grid grid-cols-2 gap-2">
          <Field label="Action type">
            <Select ariaLabel="Action type" value={kind} onChange={(v) => setKind(v as typeof kind)} options={KINDS.map((k) => ({ value: k, label: k }))} className="w-full" />
          </Field>
          <Field label="Target endpoint">
            <Select ariaLabel="Target endpoint" value={epId} onChange={setEpId} options={(eps?.items ?? []).map((e) => ({ value: e.id, label: `${e.hostname} (${e.id.slice(0, 8)})` }))} className="w-full" />
          </Field>
        </div>
        <Field label="Title">
          <input className={inputCls} placeholder="e.g. Isolate WS-LAB-01" value={title} onChange={(e) => setTitle(e.target.value)} />
        </Field>
        <Field label="Scope / justification">
          <textarea className="h-24 w-full resize-y rounded-lg border border-border bg-bg p-2.5 text-[12px] leading-relaxed text-fg outline-none focus:border-accent" value={detail} onChange={(e) => setDetail(e.target.value)} />
        </Field>
        <div className="rounded-lg border border-dashed border-border p-2.5 text-[10px] text-fg-subtle">
          Starts in <b>pending</b>. Execution is a simulated step list on the server; completion sets the isolated flag for isolate actions.
        </div>
      </Modal>
    </div>
  )
}
