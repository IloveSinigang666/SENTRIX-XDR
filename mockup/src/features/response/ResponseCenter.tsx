import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Check, ChevronRight, Clock, Flame, Plus, ShieldCheck, ShieldOff, ThumbsDown, ThumbsUp, Wrench,
} from 'lucide-react'
import { useData } from '../../stores/data'
import { useUi } from '../../stores/ui'
import { LiveResponseCenter } from './LiveResponseCenter'
import { can } from '../../lib/rbac'
import { PROPOSAL_META } from '../../mock/constants'
import type { ProposalType, ResponseProposal } from '../../mock/types'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import {
  Button, EmptyState, Field, GenericPill, inputCls, Mono, PageHead, Progress, SectionTitle,
  Select, StatCard,
} from '../../components/ui'
import { Modal } from '../../components/ui'

const TYPE_OPTIONS: ProposalType[] = ['isolate', 'quarantine', 'killproc', 'disableacct']

function statusPill(p: ResponseProposal) {
  if (p.status === 'pending') return <GenericPill className="pill-progress">pending approval</GenericPill>
  if (p.status === 'executing') return <GenericPill className="pill-contained">executing</GenericPill>
  if (p.status === 'completed') return <GenericPill className="pill-resolved">completed</GenericPill>
  return <GenericPill className="pill-fp">rejected</GenericPill>
}

export function ResponseCenter() {
  const navigate = useNavigate()
  const proposals = useData((s) => s.proposals)
  const endpoints = useData((s) => s.endpoints)
  const incidents = useData((s) => s.incidents)
  const approve = useData((s) => s.approveProposal)
  const reject = useData((s) => s.rejectProposal)
  const propose = useData((s) => s.proposeResponse)
  const liftIsolation = useData((s) => s.liftIsolation)
  const session = useUi((s) => s.session)

  const [open, setOpen] = useState(false)
  const [type, setType] = useState<ProposalType>('isolate')
  const [epId, setEpId] = useState('EP-101')
  const [detail, setDetail] = useState('')
  const [title, setTitle] = useState('')

  const actor = session?.name ?? 'demo'
  const canRespond = can(session?.role, 'respond')
  const source = useUi((s) => s.session?.source)
  /* Live API session (Phase 5): approval-gated simulated response. */
  if (source === 'live') return <LiveResponseCenter />

  const pending = proposals.filter((p) => p.status === 'pending')
  const executing = proposals.filter((p) => p.status === 'executing')
  const history = proposals.filter((p) => p.status === 'completed' || p.status === 'rejected')
  const isolated = endpoints.filter((e) => e.isolated)

  const epName = (id: string) => endpoints.find((e) => e.id === id)?.hostname ?? id

  const stats = useMemo(() => ({
    pending: pending.length,
    executing: executing.length,
    completed: proposals.filter((p) => p.status === 'completed').length,
    isolated: isolated.length,
  }), [proposals, pending.length, executing.length, isolated.length])

  const resetForm = () => {
    setType('isolate')
    setEpId(endpoints[0]?.id ?? 'EP-101')
    setDetail('')
    setTitle('')
  }

  return (
    <div>
      <PageHead
        title="Response Center"
        sub="Simulated containment workflows with an explicit approval gate · no real endpoint changes"
        actions={
          <Button size="sm" variant="primary" disabled={!canRespond} onClick={() => setOpen(true)} title={!canRespond ? 'Requires analyst or admin' : undefined}>
            <Plus size={12} /> New proposal
          </Button>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Awaiting approval" value={stats.pending} sub="blocked on an approver" icon={<Clock size={13} />} valueClass={stats.pending ? 'text-warn' : undefined} />
        <StatCard label="Executing" value={stats.executing} sub="step-by-step simulation" icon={<Wrench size={13} />} valueClass={stats.executing ? 'text-accent' : undefined} />
        <StatCard label="Completed" value={stats.completed} sub="this session" icon={<ShieldCheck size={13} />} />
        <StatCard label="Isolated endpoints" value={stats.isolated} sub="simulated containment" icon={<ShieldOff size={13} />} valueClass={stats.isolated ? 'text-err' : undefined} />
      </div>

      <div className="grid grid-cols-12 gap-3">
        <div className="col-span-12 xl:col-span-8">
          <div className="rounded-xl border border-border bg-panel">
            <div className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
              <div>
                <div className="text-[12.5px] font-bold">Approval queue</div>
                <div className="text-[10.5px] text-fg-subtle">Response actions require an analyst or admin approval in this mockup</div>
              </div>
              <span className="rounded-full bg-warn/15 px-2 py-0.5 text-[10px] font-bold text-warn">{pending.length} pending</span>
            </div>
            <div className="p-3">
              {pending.length === 0 && (
                <EmptyState title="Nothing awaiting approval" sub="New proposals will appear here for review." icon={<ShieldCheck size={18} />} />
              )}
              <div className="grid gap-2.5 md:grid-cols-2">
                {pending.map((p) => {
                  const ep = endpoints.find((e) => e.id === p.endpointId)
                  const inc = p.incidentId ? incidents.find((i) => i.id === p.incidentId) : undefined
                  return (
                    <div key={p.id} className="rounded-lg border border-border bg-bg p-3">
                      <div className="flex items-start gap-2">
                        <span className="mt-0.5 flex h-7 w-7 flex-none items-center justify-center rounded-md bg-warn/15 text-warn">
                          <Wrench size={13} />
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {statusPill(p)}
                            <Mono className="text-[10px] text-fg-subtle">{p.id}</Mono>
                            {inc && (
                              <button onClick={() => navigate('/incidents')} className="inline-flex items-center gap-1 rounded-full bg-accent-soft px-1.5 py-px text-[9.5px] font-bold text-accent hover:underline">
                                <Flame size={9} /> {inc.id}
                              </button>
                            )}
                          </div>
                          <div className="mt-1 text-[12.5px] font-bold leading-snug">{p.title}</div>
                          <div className="mt-0.5 text-[10.5px] text-fg-subtle">
                            {PROPOSAL_META[p.type]?.label} ·{' '}
                            <button onClick={() => navigate(`/endpoints/${p.endpointId}`)} className="font-mono text-accent hover:underline">
                              {ep?.hostname ?? p.endpointId}
                            </button>
                            {' '}· proposed by {p.by} · {ago(p.ts)}
                          </div>
                        </div>
                      </div>
                      <p className="mt-2 text-[11px] leading-snug text-fg-muted">{p.detail}</p>
                      <div className="mt-2 flex items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="primary"
                          className="flex-1"
                          disabled={!canRespond}
                          onClick={() => approve(p.id, actor)}
                          title={!canRespond ? 'Requires analyst or admin' : undefined}
                        >
                          <ThumbsUp size={11} /> Approve &amp; execute
                        </Button>
                        <Button size="sm" variant="danger" disabled={!canRespond} onClick={() => reject(p.id, actor)}>
                          <ThumbsDown size={11} /> Reject
                        </Button>
                      </div>
                    </div>
                  )
                })}
              </div>
            </div>
          </div>

          {executing.length > 0 && (
            <div className="mt-3 rounded-xl border border-border bg-panel">
              <div className="border-b border-border px-3.5 py-2.5">
                <div className="text-[12.5px] font-bold">Executing now</div>
                <div className="text-[10.5px] text-fg-subtle">Progress continues even if you navigate away from this page</div>
              </div>
              <div className="space-y-2.5 p-3">
                {executing.map((p) => (
                  <div key={p.id} className="rounded-lg border border-accent/40 bg-accent-soft/50 p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-accent" />
                      <span className="text-[12px] font-bold">{p.title}</span>
                      <Mono className="text-[10px] text-fg-subtle">{p.id}</Mono>
                      <span className="ml-auto font-mono text-[10px] text-fg-subtle">{epName(p.endpointId)}</span>
                    </div>
                    <div className="mt-2">
                      <Progress value={(p.stepIdx / Math.max(1, p.steps.length)) * 100} />
                    </div>
                    <div className="mt-2 space-y-1">
                      {p.steps.map((s, i) => (
                        <div key={i} className="flex items-center gap-1.5 text-[10.5px]">
                          {i < p.stepIdx ? <Check size={11} className="flex-none text-ok" /> : i === p.stepIdx ? <span className="h-2 w-2 flex-none animate-pulse rounded-full border border-accent" /> : <span className="h-2 w-2 flex-none rounded-full border border-border" />}
                          <span className={i < p.stepIdx ? 'text-fg-subtle' : i === p.stepIdx ? 'text-fg' : 'text-fg-subtle'}>{s}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="mt-3 rounded-xl border border-border bg-panel">
            <div className="border-b border-border px-3.5 py-2.5 text-[12.5px] font-bold">Response history</div>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    {['Proposal', 'Type', 'Endpoint', 'Decision', 'By', 'When'].map((h) => (
                      <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {history.map((p) => (
                    <tr key={p.id} className="border-b border-border/60 last:border-0">
                      <td className="px-2.5 py-1.5">
                        <div className="text-[11.5px] font-semibold">{p.title}</div>
                        <Mono className="text-[9.5px] text-fg-subtle">{p.id}</Mono>
                      </td>
                      <td className="px-2.5 py-1.5 text-[10.5px] text-fg-muted">{PROPOSAL_META[p.type]?.label}</td>
                      <td className="px-2.5 py-1.5 font-mono text-[10.5px] text-fg-muted">{epName(p.endpointId)}</td>
                      <td className="px-2.5 py-1.5">{statusPill(p)}</td>
                      <td className="px-2.5 py-1.5 text-[10.5px] text-fg-muted">{p.decisionBy ?? '—'}</td>
                      <td className="px-2.5 py-1.5 font-mono text-[10px] text-fg-subtle">{p.decidedTs ? ago(p.decidedTs) : '—'}</td>
                    </tr>
                  ))}
                  {history.length === 0 && (
                    <tr><td colSpan={6} className="px-3 py-6 text-center text-[11px] text-fg-subtle">No completed or rejected proposals yet.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <div className="col-span-12 xl:col-span-4">
          <div className="rounded-xl border border-border bg-panel">
            <div className="border-b border-border px-3.5 py-2.5">
              <div className="text-[12.5px] font-bold">Currently isolated</div>
              <div className="text-[10.5px] text-fg-subtle">Simulated network containment</div>
            </div>
            <div className="p-3">
              {isolated.length === 0 && <EmptyState title="No endpoints isolated" sub="Approve an isolate proposal to simulate containment." icon={<ShieldCheck size={18} />} />}
              {isolated.map((e) => (
                <div key={e.id} className="mb-2 rounded-lg border border-err/40 bg-err/5 p-2.5 last:mb-0">
                  <div className="flex items-center gap-2">
                    <ShieldOff size={13} className="flex-none text-err" />
                    <button onClick={() => navigate(`/endpoints/${e.id}`)} className="min-w-0 flex-1 truncate text-left text-[12px] font-semibold hover:underline">{e.hostname}</button>
                    <Mono className="text-[9.5px] text-fg-subtle">{e.id}</Mono>
                  </div>
                  <div className="mt-1 flex items-center gap-2 text-[10px] text-fg-subtle">
                    <span>{e.ip}</span><span>·</span><span>risk {e.risk}</span>
                    <Button size="sm" variant="ghost" className="ml-auto !px-1.5 !py-0.5 !text-[10px]" disabled={!canRespond} onClick={() => liftIsolation(e.id, actor)}>
                      Lift
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="mt-3 rounded-xl border border-border bg-panel p-3.5">
            <SectionTitle>How this works</SectionTitle>
            <ol className="space-y-2">
              {[
                'Analyst proposes a response action with a scope note.',
                'A second responder approves — no self-execution.',
                'The mock runner advances through fixed steps with realistic delays.',
                'Audit log and notifications capture every transition.',
              ].map((t, i) => (
                <li key={i} className="flex items-start gap-2 text-[11px] leading-snug text-fg-muted">
                  <span className="mt-px flex h-4 w-4 flex-none items-center justify-center rounded-full bg-panel-2 font-mono text-[9px] text-fg-subtle">{i + 1}</span>
                  {t}
                </li>
              ))}
            </ol>
            <div className="mt-3 rounded-lg border border-dashed border-warn/50 bg-warn/5 p-2.5 text-[10px] leading-snug text-fg-muted">
              Everything in this workflow is simulated. No firewall, agent or identity provider is contacted.
            </div>
          </div>

          <div className="mt-3 rounded-xl border border-border bg-panel p-3.5">
            <SectionTitle right={<button onClick={() => navigate('/audit')} className="text-[10px] font-semibold text-accent hover:underline">Audit log</button>}>
              Recent decisions
            </SectionTitle>
            <div className="space-y-1.5">
              {[...proposals].filter((p) => p.decidedTs).sort((a, b) => (b.decidedTs ?? 0) - (a.decidedTs ?? 0)).slice(0, 5).map((p) => (
                <div key={p.id} className="flex items-center gap-2 text-[10.5px]">
                  <span className={cn('h-1.5 w-1.5 rounded-full', p.status === 'rejected' ? 'bg-err' : 'bg-ok')} />
                  <Mono className="text-fg-subtle">{p.id}</Mono>
                  <span className="min-w-0 flex-1 truncate text-fg-muted">{p.title}</span>
                  <span className="text-fg-subtle">{p.decisionBy}</span>
                  <ChevronRight size={10} className="text-fg-subtle" />
                </div>
              ))}
              {proposals.every((p) => !p.decidedTs) && <div className="text-[10.5px] text-fg-subtle">No decisions recorded in this session.</div>}
            </div>
          </div>
        </div>
      </div>

      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="New response proposal"
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button>
            <Button
              variant="primary"
              disabled={!title.trim() || !detail.trim()}
              onClick={() => {
                propose(type, epId, detail.trim(), actor, title.trim())
                setOpen(false)
                resetForm()
              }}
            >
              Submit for approval
            </Button>
          </div>
        }
      >
        <div className="grid grid-cols-2 gap-2">
          <Field label="Action type">
            <Select ariaLabel="Action type" value={type} onChange={(v) => setType(v as ProposalType)} options={TYPE_OPTIONS.map((t) => ({ value: t, label: PROPOSAL_META[t].label }))} className="w-full" />
          </Field>
          <Field label="Target endpoint">
            <Select ariaLabel="Target endpoint" value={epId} onChange={setEpId} options={endpoints.map((e) => ({ value: e.id, label: `${e.hostname} (${e.id})` }))} className="w-full" />
          </Field>
        </div>
        <Field label="Title">
          <input className={inputCls} placeholder="e.g. Isolate WS-LAB-01" value={title} onChange={(e) => setTitle(e.target.value)} />
        </Field>
        <Field label="Scope / justification" hint="Describe exactly what should happen and why. This is shown to the approver.">
          <textarea
            className="h-24 w-full resize-y rounded-lg border border-border bg-bg p-2.5 text-[12px] leading-relaxed text-fg outline-none focus:border-accent"
            placeholder="Contain the endpoint while preserving memory for forensics…"
            value={detail}
            onChange={(e) => setDetail(e.target.value)}
          />
        </Field>
        <div className="rounded-lg border border-dashed border-border p-2.5 text-[10px] text-fg-subtle">
          The proposal starts in <b>pending</b> state and cannot run until an analyst or admin approves it.
        </div>
      </Modal>
    </div>
  )
}
