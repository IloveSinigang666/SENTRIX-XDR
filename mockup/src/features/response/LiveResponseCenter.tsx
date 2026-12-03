/* Response Center on live data (Phase 5): containment workflow with
   an explicit approval gate. The isolate kind flips the endpoint's isolated
   flag in the real inventory — nothing else touches a machine (SIM). */
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Check, ChevronRight, Clock, Lock, ShieldCheck, ShieldOff, ThumbsDown, ThumbsUp, Wrench } from 'lucide-react'
import { liveApi } from '../../lib/liveApi'
import { useUi } from '../../stores/ui'
import { can } from '../../lib/rbac'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import { IS_DESKTOP } from '../../lib/desktop'
import {
  Button, Drawer, EmptyState, Field, GenericPill, inputCls, KV, Modal, Mono, PageHead, Progress,
  SectionTitle, Select, StatCard,
} from '../../components/ui'

const KINDS = ['isolate', 'quarantine', 'killproc', 'disableacct'] as const

const KIND_META: Record<string, { label: string; desc: string }> = {
  isolate: { label: 'Network isolation', desc: 'Blocks endpoint traffic — real: Windows Firewall rules, 4h auto-revert.' },
  quarantine: { label: 'File quarantine', desc: 'Encrypts the file into the Kyo vault (AES-GCM) and removes it from disk.' },
  killproc: { label: 'Terminate process', desc: 'Kills a process after verifying its image path and creation time.' },
  disableacct: { label: 'Disable local account', desc: 'Disables a local account via NetUserSetInfo with admin guards.' },
}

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
  const [openId, setOpenId] = useState<string | null>(null)
  /* kind-specific targets (Phase 5: real execution needs them) */
  const [pPid, setPPid] = useState('')
  const [pImage, setPImage] = useState('')
  const [pCreatedAt, setPCreatedAt] = useState('')
  const [pPath, setPPath] = useState('')
  const [pSha, setPSha] = useState('')
  const [pUser, setPUser] = useState('')
  const [pPicked, setPPicked] = useState('')
  const [pManual, setPManual] = useState(false)
  /* Destructive actions always confirm: the modal restates the target and
     impact before the approval is sent. */
  const [confirmId, setConfirmId] = useState<string | null>(null)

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

  /* Live process picker for killproc: the REAL-TIME process table (not the
     event-history graph) — only processes that exist right now can be picked,
     and the engine re-verifies pid + image path + start time on execution. */
  const { data: liveProcs, isLoading: pickerLoading } = useQuery({
    queryKey: ['live-processes-picker'],
    queryFn: liveApi.processesLive,
    enabled: proposeOpen && kind === 'killproc' && IS_DESKTOP,
    refetchInterval: 10_000,
    retry: 1,
  })
  const procOptions = useMemo(
    () => (liveProcs?.items ?? [])
      .filter((p) => p.image)
      .sort((a, b) => (a.image || '').localeCompare(b.image || '')),
    [liveProcs],
  )

  const pickProcess = (key: string) => {
    setPManual(false)
    setPPicked(key)
    const n = procOptions.find((p) => String(p.pid) === key)
    if (n) {
      setPPid(String(n.pid))
      setPImage(n.image)
      setPCreatedAt(n.started ?? '')
    }
  }

  const items = all?.items ?? []
  const selected = items.find((r) => r.id === openId) ?? null
  const confirmTarget = items.find((r) => r.id === confirmId) ?? null
  const pending = items.filter((r) => r.status === 'pending')
  const executing = items.filter((r) => r.status === 'executing')
  const history = items.filter((r) => r.status === 'completed' || r.status === 'rejected' || r.status === 'failed')
  const isolatedEps = (eps?.items ?? []).filter((e) => e.isolated)

  /* quarantine vault (desktop: real AES-GCM vault on disk) */
  const { data: vault, refetch: refetchVault } = useQuery({
    queryKey: ['quarantine'],
    queryFn: liveApi.quarantine,
    refetchInterval: 8000,
    retry: 1,
    enabled: IS_DESKTOP,
  })
  const vaultItems = vault?.items ?? []

  const restoreItem = async (id: string) => {
    try {
      const out = await liveApi.restoreQuarantine(id)
      pushToast('ok', 'Restored', out.path)
      await Promise.all([refetchVault(), refetch()])
    } catch (e) {
      pushToast('err', 'Restore failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const discardItem = async (id: string) => {
    try {
      await liveApi.discardQuarantine(id)
      pushToast('ok', 'Vault entry deleted', 'The only copy was destroyed')
      await Promise.all([refetchVault(), refetch()])
    } catch (e) {
      pushToast('err', 'Delete failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const decide = async (id: string, decision: 'approve' | 'reject') => {
    try {
      await liveApi.respond(id, decision)
      pushToast('ok', decision === 'approve' ? 'Approved' : 'Rejected', decision === 'approve' ? 'Execution started' : 'Proposal discarded')
      await refetch()
    } catch (e) {
      pushToast('err', 'Decision failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const propose = async () => {
    const params: Record<string, unknown> = {}
    if (kind === 'killproc') {
      const pid = Number(pPid.trim())
      if (!Number.isFinite(pid) || pid <= 0) {
        pushToast('err', 'Invalid PID', 'Pick the process from the live list (or enter a valid PID manually)')
        return
      }
      if (!pImage.trim() || !pCreatedAt.trim()) {
        pushToast('err', 'Missing verification data', 'Termination is verified against the image path and start time — pick the process from the live list or fill both manually.')
        return
      }
      // propose-time pre-check: the PID must exist in the live table right now
      if (IS_DESKTOP && liveProcs && liveProcs.items.length > 0 && !liveProcs.items.some((p) => p.pid === pid)) {
        pushToast('err', 'Process already exited', `${pImage.trim()} (pid ${pid}) is not running anymore — re-pick it from the live list.`)
        return
      }
      params.pid = pid
      params.image = pImage.trim()
      params.createdAt = pCreatedAt.trim()
    } else if (kind === 'quarantine') {
      if (!pPath.trim()) {
        pushToast('err', 'File path required', 'Quarantine needs the absolute path of the file')
        return
      }
      params.path = pPath.trim()
      params.sha256 = pSha.trim()
    } else if (kind === 'disableacct') {
      if (!pUser.trim()) {
        pushToast('err', 'Username required', 'Account disable needs the local account name')
        return
      }
      params.username = pUser.trim()
    }
    try {
      await liveApi.proposeResponse(kind, epId, title.trim(), detail.trim(), params)
      pushToast('ok', 'Proposal submitted', 'Awaiting approval — execution is real and audited')
      setProposeOpen(false)
      setTitle('')
      setDetail('')
      setPPid(''); setPImage(''); setPCreatedAt(''); setPPath(''); setPSha(''); setPUser(''); setPPicked(''); setPManual(false)
      await refetch()
    } catch (e) {
      pushToast('err', 'Proposal failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const lift = async (id: string) => {
    try {
      await liveApi.liftIsolation(id)
      pushToast('ok', 'Isolation lifted', 'Endpoint flag cleared')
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
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> live containment · approval-gated · isolation updates the inventory flag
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
                        <Button size="sm" variant="primary" className="w-full" onClick={() => setConfirmId(p.id)}><ThumbsUp size={11} /> Approve &amp; execute</Button>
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
                    <tr key={p.id} onClick={() => setOpenId(p.id)} className="cursor-pointer border-b border-border/60 last:border-0 hover:bg-panel-2">
                      <td className="px-2.5 py-1.5">
                        <div className="text-[11.5px] font-semibold">{p.title}</div>
                        <Mono className="text-[9.5px] text-fg-subtle">{p.id.slice(0, 8)}…</Mono>
                        {p.error && <div className="mt-0.5 max-w-[280px] truncate text-[10px] text-err" title={p.error}>{p.error}</div>}
                      </td>
                      <td className="px-2.5 py-1.5 text-[10.5px] text-fg-muted">{KIND_META[p.kind]?.label ?? p.kind}</td>
                      <td className="px-2.5 py-1.5 font-mono text-[10.5px] text-fg-muted">{p.hostname}</td>
                      <td className="px-2.5 py-1.5"><GenericPill className={p.status === 'completed' ? 'pill-resolved' : p.status === 'failed' ? 'pill-fp !text-err' : 'pill-fp'}>{p.status}</GenericPill></td>
                      <td className="px-2.5 py-1.5 text-[10.5px] text-fg-muted">{p.decidedBy ?? '—'}</td>
                      <td className="px-2.5 py-1.5 font-mono text-[10px] text-fg-subtle">{p.decidedAt ? ago(new Date(p.decidedAt).getTime()) : '—'}</td>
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
            <div className="border-b border-border px-3.5 py-2.5 text-[12.5px] font-bold">Currently isolated</div>
            <div className="p-3">
              {isolatedEps.length === 0 && <EmptyState title="No endpoints isolated" sub="Approve an isolate proposal to contain this device." icon={<ShieldCheck size={18} />} />}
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

          {IS_DESKTOP && (
            <div className="mt-3 rounded-xl border border-border bg-panel">
              <div className="border-b border-border px-3.5 py-2.5 text-[12.5px] font-bold">Quarantine vault <span className="ml-1.5 rounded-full bg-panel-2 px-2 py-0.5 text-[10px] text-fg-subtle">{vaultItems.length}</span></div>
              <div className="p-3">
                {vaultItems.length === 0 && <EmptyState title="Vault empty" sub="Approved quarantine actions move files here, encrypted (AES-256-GCM)." icon={<Lock size={16} />} />}
                <div className="space-y-2">
                  {vaultItems.map((q) => (
                    <div key={q.id} className="rounded-lg border border-border bg-bg p-2.5">
                      <div className="flex items-center gap-2">
                        <Lock size={12} className="flex-none text-accent" />
                        <span className="min-w-0 flex-1 truncate font-mono text-[10.5px] text-fg" title={q.originalPath}>{q.originalPath}</span>
                        <GenericPill className={q.restoredAt ? 'pill-resolved' : 'pill-contained'}>{q.restoredAt ? 'restored' : 'vaulted'}</GenericPill>
                      </div>
                      <div className="mt-1 flex items-center gap-2 text-[9.5px] text-fg-subtle">
                        <Mono>{q.sha256.slice(0, 16)}…</Mono>
                        <span>· {q.size.toLocaleString()} bytes</span>
                        <span>· {ago(new Date(q.createdAt).getTime())}</span>
                        <span className="ml-auto flex flex-none gap-1">
                          {!q.restoredAt && (
                            <>
                              <Button size="sm" variant="ghost" className="!px-1.5 !py-0.5 !text-[10px]" onClick={() => void restoreItem(q.id)}>Restore</Button>
                              <Button size="sm" variant="ghost" className="!px-1.5 !py-0.5 !text-[10px] !text-err hover:!bg-err/10" onClick={() => void discardItem(q.id)}>Delete</Button>
                            </>
                          )}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          <div className="mt-3 rounded-xl border border-border bg-panel p-3.5">
            <SectionTitle>How this works</SectionTitle>
            <ol className="space-y-2">
              {[
                'An analyst proposes a response action with a scope note.',
                'A second responder approves — no self-execution.',
                'The server walks a fixed step list and writes each action to the audit ledger.',
                'Isolate completions flip the endpoint\'s real isolated flag; lift reverses it.',
              ].map((t, i) => (
                <li key={i} className="flex items-start gap-2 text-[11px] leading-snug text-fg-muted">
                  <span className="mt-px flex h-4 w-4 flex-none items-center justify-center rounded-full bg-panel-2 font-mono text-[9px] text-fg-subtle">{i + 1}</span>
                  {t}
                </li>
              ))}
            </ol>
          </div>

          <div className="mt-3 rounded-xl border border-border bg-panel p-3.5">
            <SectionTitle right={<button onClick={() => navigate('/audit')} className="text-[10px] font-semibold text-accent hover:underline">Audit ledger</button>}>
              Recent decisions
            </SectionTitle>
            <div className="space-y-1.5">
              {[...history].filter((p) => p.decidedAt).sort((a, b) => new Date(b.decidedAt!).getTime() - new Date(a.decidedAt!).getTime()).slice(0, 5).map((p) => (
                <button key={p.id} onClick={() => setOpenId(p.id)} className="flex w-full items-center gap-2 text-left text-[10.5px]">
                  <span className={cn('h-1.5 w-1.5 flex-none rounded-full', p.status === 'rejected' ? 'bg-err' : 'bg-ok')} />
                  <span className="min-w-0 flex-1 truncate text-fg-muted">{p.title}</span>
                  <span className="flex-none text-fg-subtle">{p.decidedBy}</span>
                  <ChevronRight size={10} className="flex-none text-fg-subtle" />
                </button>
              ))}
              {history.every((p) => !p.decidedAt) && <div className="text-[10.5px] text-fg-subtle">No decisions recorded yet.</div>}
            </div>
          </div>
        </div>
      </div>

      {/* Approval confirmation — destructive actions always restate target + impact */}
      <Modal
        open={!!confirmTarget}
        onClose={() => setConfirmId(null)}
        title="Approve response action"
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setConfirmId(null)}>Cancel</Button>
            <Button
              variant="danger"
              onClick={() => {
                if (confirmTarget) void decide(confirmTarget.id, 'approve')
                setConfirmId(null)
              }}
            >
              <ThumbsUp size={11} /> Approve &amp; execute
            </Button>
          </div>
        }
      >
        {confirmTarget && (
          <div>
            <div className="text-[13px] font-bold leading-snug">{confirmTarget.title}</div>
            <div className="mt-0.5 text-[11px] text-fg-subtle">
              {KIND_META[confirmTarget.kind]?.label ?? confirmTarget.kind} · {confirmTarget.hostname}
            </div>
            {confirmTarget.detail && (
              <p className="mt-2 rounded-lg border border-border bg-bg p-2.5 text-[11px] leading-snug text-fg-muted">{confirmTarget.detail}</p>
            )}
            <div className="mt-3 rounded-lg border border-dashed border-warn/50 bg-warn/5 p-2.5 text-[10.5px] leading-snug text-fg-muted">
              <b className="text-fg">Impact:</b> {KIND_META[confirmTarget.kind]?.desc ?? 'Response action on this endpoint.'}{' '}
              The action is audited and {confirmTarget.kind === 'isolate' ? 'the endpoint shows as isolated until lifted' : 'runs as a staged step list'}.
            </div>
            <div className="mt-2 text-[10px] text-fg-subtle">
              Proposed by {confirmTarget.proposedBy} · {ago(new Date(confirmTarget.createdAt).getTime())}
            </div>
          </div>
        )}
      </Modal>

      {/* History / decision detail drawer */}
      <Drawer
        open={!!selected}
        onClose={() => setOpenId(null)}
        width="540px"
        title={selected ? (
          <div className="flex items-center gap-2">
            <GenericPill className={selected.status === 'completed' ? 'pill-resolved' : selected.status === 'rejected' ? 'pill-fp' : 'pill-progress'}>{selected.status}</GenericPill>
            <Mono className="text-[10.5px] text-fg-subtle">{selected.id.slice(0, 8)}…</Mono>
          </div>
        ) : null}
        footer={selected ? (
          <div className="flex items-center justify-between">
            <span className="font-mono text-[10px] text-fg-subtle">proposed by {selected.proposedBy}</span>
            <Button size="sm" variant="ghost" onClick={() => { setOpenId(null); navigate(`/endpoints/${selected.endpointId}`) }}>
              Open endpoint <ChevronRight size={11} />
            </Button>
          </div>
        ) : null}
      >
        {selected && (
          <div>
            <div className="text-[13px] font-bold leading-snug">{selected.title}</div>
            <div className="mt-0.5 text-[11px] text-fg-subtle">
              {KIND_META[selected.kind]?.label ?? selected.kind} · {selected.hostname} · {ago(new Date(selected.createdAt).getTime())}
            </div>
            {selected.detail && <p className="mt-2 rounded-lg border border-border bg-bg p-2.5 text-[11px] leading-snug text-fg-muted">{selected.detail}</p>}
            {selected.status === 'failed' && selected.error && (
              <div className="mt-3 rounded-lg border border-err/40 bg-err/5 p-2.5">
                <div className="text-[10px] font-bold uppercase tracking-wider text-err">Failure reason</div>
                <div className="mt-1 break-words text-[11px] leading-snug text-fg">{selected.error}</div>
              </div>
            )}
            <div className="mt-3 text-[10px] font-bold uppercase tracking-wider text-fg-subtle">Execution steps</div>
            <div className="mt-1.5 space-y-1">
              {selected.steps.map((s, i) => {
                const done = selected.status === 'completed' || (selected.status !== 'rejected' && i < selected.stepIdx)
                return (
                  <div key={i} className="flex items-center gap-1.5 text-[10.5px]">
                    {done ? <Check size={11} className="flex-none text-ok" /> : selected.status === 'rejected' ? <span className="h-2 w-2 flex-none rounded-full border border-border" /> : i === selected.stepIdx ? <span className="h-2 w-2 flex-none animate-pulse rounded-full border border-accent" /> : <span className="h-2 w-2 flex-none rounded-full border border-border" />}
                    <span className={done ? 'text-fg-subtle' : 'text-fg'}>{s}</span>
                  </div>
                )
              })}
            </div>
            <div className="mt-3">
              <KV
                rows={[
                  { k: 'Proposed by', v: selected.proposedBy },
                  { k: 'Decided by', v: selected.decidedBy ?? '—' },
                  { k: 'Decided at', v: selected.decidedAt ? new Date(selected.decidedAt).toISOString() : '—', mono: true },
                  { k: 'Created at', v: new Date(selected.createdAt).toISOString(), mono: true },
                ]}
              />
            </div>
          </div>
        )}
      </Drawer>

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
            <Select ariaLabel="Action type" value={kind} onChange={(v) => setKind(v as typeof kind)} options={KINDS.map((k) => ({ value: k, label: KIND_META[k]?.label ?? k }))} className="w-full" />
          </Field>
          <Field label="Target endpoint">
            <Select ariaLabel="Target endpoint" value={epId} onChange={setEpId} options={(eps?.items ?? []).map((e) => ({ value: e.id, label: `${e.hostname} (${e.id.slice(0, 8)})` }))} className="w-full" />
          </Field>
        </div>
        <Field label="Title">
          <input className={inputCls} placeholder="e.g. Isolate this device" value={title} onChange={(e) => setTitle(e.target.value)} />
        </Field>

        {/* kind-specific targets */}
        {kind === 'killproc' && (
          <div className="space-y-2">
            <Field label="Running process" hint="Live process table — pid, image path and start time are filled in for you (the engine verifies all three at execution)">
              {pickerLoading ? (
                <div className="flex h-9 items-center rounded-lg border border-border bg-bg px-3 text-[11px] text-fg-subtle">Loading live processes…</div>
              ) : (
                <Select
                  ariaLabel="Running process"
                  value={pPicked}
                  onChange={pickProcess}
                  options={[
                    { value: '', label: '— select a running process —' },
                    ...procOptions.map((n) => ({ value: String(n.pid), label: `${n.image} — pid ${n.pid}` })),
                  ]}
                  className="w-full"
                />
              )}
            </Field>
            {procOptions.length === 0 && !pickerLoading && (
              <div className="rounded-lg border border-dashed border-border p-2.5 text-[10px] text-fg-subtle">
                Live process table unavailable — check the Collector page, or enter manually below.
              </div>
            )}
            {!pManual ? (
              <button onClick={() => setPManual(true)} className="text-[10.5px] font-semibold text-accent hover:underline">
                Enter details manually instead
              </button>
            ) : (
              <div className="grid grid-cols-2 gap-2 rounded-lg border border-border bg-bg p-2.5">
                <Field label="PID">
                  <input className={inputCls} placeholder="e.g. 4242" value={pPid} onChange={(e) => setPPid(e.target.value)} />
                </Field>
                <Field label="Image path (verified)">
                  <input className={inputCls} placeholder="C:\...\evil.exe" value={pImage} onChange={(e) => setPImage(e.target.value)} />
                </Field>
                <Field label="Started at (ISO, verified)">
                  <input className={inputCls} placeholder="2026-12-03T09:15:00Z" value={pCreatedAt} onChange={(e) => setPCreatedAt(e.target.value)} />
                </Field>
              </div>
            )}
          </div>
        )}
        {kind === 'quarantine' && (
          <div className="space-y-2">
            <Field label="File path (absolute)">
              <input className={inputCls} placeholder="C:\Users\me\Downloads\tool.exe" value={pPath} onChange={(e) => setPPath(e.target.value)} />
            </Field>
            <Field label="SHA-256 (optional)" hint="If given it must match; otherwise the hash is computed and recorded when vaulting. Windows / Program Files paths are refused.">
              <input className={inputCls} placeholder="8c12c9f4…" value={pSha} onChange={(e) => setPSha(e.target.value)} />
            </Field>
          </div>
        )}
        {kind === 'disableacct' && (
          <Field label="Local account name" hint="Built-ins (RID 500/501), your own account and the last enabled admin are refused">
            <input className={inputCls} placeholder="e.g. throwaway" value={pUser} onChange={(e) => setPUser(e.target.value)} />
          </Field>
        )}

        <Field label="Scope / justification">
          <textarea className="h-20 w-full resize-y rounded-lg border border-border bg-bg p-2.5 text-[12px] leading-relaxed text-fg outline-none focus:border-accent" value={detail} onChange={(e) => setDetail(e.target.value)} />
        </Field>
        <div className={cn('rounded-lg border p-2.5 text-[10px] leading-snug',
          IS_DESKTOP ? 'border-warn/50 bg-warn/5 text-fg-muted' : 'border-border text-fg-subtle')}>
          {IS_DESKTOP
            ? <>Starts in <b>pending</b>. Approval executes <b>real</b> actions on this device (firewall, process, vault, account) — every step is audited. Isolation reverts automatically after 4 hours.</>
            : <>Starts in <b>pending</b>. Execution runs as a staged step list on the server; approval sets the isolated flag for isolate actions.</>}
        </div>
      </Modal>
    </div>
  )
}
