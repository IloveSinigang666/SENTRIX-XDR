/* Agent Management on live data: fleet inventory, enrollment codes, version
   drift, group coverage, real revocation and an ingest benchmark. */
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  Cog, Copy, Download, KeyRound, Monitor, Plus, ShieldCheck, ShieldX, WifiOff,
} from 'lucide-react'
import { liveApi, API_URL, type LiveEndpoint } from '../../lib/liveApi'
import { useUi } from '../../stores/ui'
import { can } from '../../lib/rbac'
import { ago, fmtTime } from '../../lib/time'
import {
  Button, CopyBtn, EmptyState, GenericPill, Modal, Mono, OnlineDot, PageHead, Progress,
  SectionTitle, StatCard, Tabs,
} from '../../components/ui'

export function LiveAgents() {
  const navigate = useNavigate()
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const isAdmin = can(session?.role, 'admin')

  const [tab, setTab] = useState('fleet')
  const [enrollOpen, setEnrollOpen] = useState(false)
  const [code, setCode] = useState<string | null>(null)
  const [revokeTarget, setRevokeTarget] = useState<LiveEndpoint | null>(null)
  const [revoking, setRevoking] = useState(false)
  const [bench, setBench] = useState<{ events: number; durationMs: number; eventsPerSec: number } | null>(null)
  const [benching, setBenching] = useState(false)

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['live-endpoints-agents'],
    queryFn: () => liveApi.endpoints({ limit: 200 }),
    refetchInterval: 6000,
    retry: 1,
  })

  const codes = useQuery({
    queryKey: ['live-enrollment-codes'],
    queryFn: liveApi.enrollmentCodes,
    enabled: isAdmin,
    refetchInterval: 10_000,
    retry: 1,
  })

  const agents = data?.items ?? []
  const online = agents.filter((e) => e.status === 'online').length
  const isolated = agents.filter((e) => e.isolated).length
  const enrollments = codes.data?.items ?? []
  const pending = enrollments.filter((c) => c.status === 'pending' && new Date(c.expiresAt).getTime() > Date.now())

  const versions = useMemo(() => {
    const map = new Map<string, number>()
    for (const e of agents) map.set(e.agentVersion, (map.get(e.agentVersion) ?? 0) + 1)
    return [...map.entries()].sort((a, b) => b[1] - a[1])
  }, [agents])

  const groups = useMemo(() => {
    const map = new Map<string, { total: number; online: number }>()
    for (const e of agents) {
      const cur = map.get(e.group) ?? { total: 0, online: 0 }
      cur.total += 1
      if (e.status === 'online') cur.online += 1
      map.set(e.group, cur)
    }
    return [...map.entries()].sort((a, b) => b[1].total - a[1].total)
  }, [agents])

  const mintCode = async () => {
    try {
      const res = await fetch(`${API_URL}/api/enrollment/codes`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${localStorage.getItem('aegis-live-token') ?? ''}` },
        body: JSON.stringify({ ttlMinutes: 30 }),
      })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const out = (await res.json()) as { code: string }
      setCode(out.code)
      pushToast('ok', 'Enrollment code minted', 'Run: go run ./agent/cmd/aegis-agent -code ' + out.code)
      await Promise.all([refetch(), codes.refetch()])
    } catch (e) {
      pushToast('err', 'Mint failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const revokeCode = async (c: string) => {
    try {
      await liveApi.revokeEnrollment(c)
      pushToast('ok', 'Enrollment revoked', c)
      await codes.refetch()
    } catch (e) {
      pushToast('err', 'Revoke failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const revokeAgent = async () => {
    if (!revokeTarget) return
    setRevoking(true)
    try {
      await liveApi.revokeEndpoint(revokeTarget.id)
      pushToast('ok', 'Agent revoked', `${revokeTarget.hostname} is now offline and its token is invalid`)
      setRevokeTarget(null)
      await refetch()
    } catch (e) {
      pushToast('err', 'Revoke failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setRevoking(false)
    }
  }

  const runBench = async () => {
    setBenching(true)
    try {
      const res = await fetch(`${API_URL}/api/bench?events=10000`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${localStorage.getItem('aegis-live-token') ?? ''}` },
      })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      setBench((await res.json()) as { events: number; durationMs: number; eventsPerSec: number })
      await refetch()
    } catch (e) {
      pushToast('err', 'Bench failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBenching(false)
    }
  }

  return (
    <div>
      <PageHead
        title="Agent Management"
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> live fleet · enrollment codes are single-use, 30-minute TTL
          </span>
        }
        actions={
          <span className={!isAdmin ? 'pointer-events-none opacity-60' : ''}>
            <Button size="sm" variant="primary" onClick={() => { setCode(null); setEnrollOpen(true) }}>
              <Plus size={12} /> Mint enrollment code
            </Button>
          </span>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Agents online" value={online} sub={`${agents.length - online} offline · ${agents.length} enrolled`} icon={<ShieldCheck size={13} />} valueClass="text-ok" />
        <StatCard label="Pending enrollments" value={pending.length} sub={isAdmin ? 'unredeemed, unexpired codes' : 'admin-only'} icon={<KeyRound size={13} />} />
        <StatCard label="Deployment groups" value={groups.length} sub="reporting scopes" icon={<Monitor size={13} />} />
        <StatCard label="Bench" value={bench ? `${Math.round(bench.eventsPerSec)}/s` : '—'} sub="ingest throughput" icon={<Cog size={13} />} />
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'fleet', label: 'Fleet', count: agents.length },
          { id: 'enrollment', label: 'Enrollment codes', count: isAdmin ? enrollments.length : undefined },
        ]}
      />

      {tab === 'fleet' && (
        <>
          {isLoading && <div className="mt-3 rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Loading fleet…</div>}
          {isError && <div className="mt-3 rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.</div>}

          {!isLoading && !isError && (
            <div className="mt-3 grid grid-cols-12 gap-3">
              <div className="col-span-12 overflow-hidden rounded-xl border border-border bg-panel xl:col-span-9">
                {agents.length === 0 ? (
                  <EmptyState title="No agents enrolled" sub="Mint a code and run the agent to onboard a host." icon={<ShieldCheck size={18} />} />
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full border-collapse">
                      <thead>
                        <tr>
                          {['Host', 'Status', 'Health', 'Risk', 'Agent', 'Group', 'Last heartbeat', ''].map((h) => (
                            <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {agents.map((e) => (
                          <tr key={e.id} className="border-b border-border/60 last:border-0 hover:bg-panel-2">
                            <td className="cursor-pointer px-2.5 py-2" onClick={() => navigate(`/endpoints/${e.id}`)}>
                              <div className="flex items-center gap-2">
                                <OnlineDot online={e.status === 'online'} />
                                <div className="min-w-0">
                                  <div className="truncate text-[12.5px] font-semibold">{e.hostname}</div>
                                  <div className="font-mono text-[9.5px] text-fg-subtle">{e.id} · {e.ip ?? 'no ip'}</div>
                                </div>
                                {e.isolated && <span className="rounded bg-err/15 px-1 text-[8.5px] font-bold text-err">ISOLATED</span>}
                              </div>
                            </td>
                            <td className="px-2.5 py-2"><GenericPill className={e.status === 'online' ? 'pill-resolved' : 'pill-fp'}>{e.status}</GenericPill></td>
                            <td className="px-2.5 py-2"><GenericPill className="pill-progress capitalize">{e.health}</GenericPill></td>
                            <td className="px-2.5 py-2"><Mono className="text-[11px]">{e.risk}</Mono></td>
                            <td className="px-2.5 py-2"><Mono className="text-[10.5px]">v{e.agentVersion}</Mono></td>
                            <td className="px-2.5 py-2 text-[11.5px] text-fg-muted">{e.group}</td>
                            <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-subtle">{e.lastHeartbeatAt ? ago(new Date(e.lastHeartbeatAt).getTime()) : 'never'}</Mono></td>
                            <td className="px-2.5 py-2 text-right">
                              <Button
                                size="sm"
                                variant="danger"
                                className="!px-1.5 !py-0.5 !text-[10px]"
                                disabled={!isAdmin || e.status === 'offline'}
                                onClick={() => setRevokeTarget(e)}
                              >
                                Revoke
                              </Button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              <div className="col-span-12 space-y-3 xl:col-span-3">
                <div className="rounded-xl border border-border bg-panel p-3.5">
                  <SectionTitle>Version distribution</SectionTitle>
                  {versions.length === 0 && <div className="text-[11px] text-fg-subtle">No agents.</div>}
                  {versions.map(([v, n]) => (
                    <div key={v} className="mb-2 last:mb-0">
                      <div className="mb-1 flex items-center justify-between text-[10.5px]">
                        <Mono>v{v}</Mono>
                        <span className="text-fg-subtle">{n} agent{n === 1 ? '' : 's'}</span>
                      </div>
                      <Progress value={(n / agents.length) * 100} tone="accent" />
                    </div>
                  ))}
                </div>
                <div className="rounded-xl border border-border bg-panel p-3.5">
                  <SectionTitle>Coverage by group</SectionTitle>
                  {groups.length === 0 && <div className="text-[11px] text-fg-subtle">No groups.</div>}
                  {groups.map(([g, c]) => (
                    <div key={g} className="flex items-center gap-2 border-b border-border/60 py-1.5 text-[11px] last:border-0">
                      <span className="min-w-0 flex-1 truncate text-fg-muted">{g}</span>
                      <Mono className="text-fg">{c.online}/{c.total}</Mono>
                      <span className="text-[9.5px] text-fg-subtle">online</span>
                    </div>
                  ))}
                </div>
                <div className="rounded-xl border border-dashed border-border bg-panel p-3 text-[10px] leading-snug text-fg-subtle">
                  Revoking rotates the agent token and marks the host offline. The agent must be re-enrolled with a fresh code to report again.
                </div>
              </div>
            </div>
          )}
        </>
      )}

      {tab === 'enrollment' && (
        <div className="mt-3">
          {!isAdmin && (
            <div className="rounded-xl border border-warn/40 bg-warn/5 p-4 text-[11.5px] text-fg-muted">
              Enrollment codes are administrator-only. Sign in as an admin to list or revoke them.
            </div>
          )}
          {isAdmin && pending.length > 0 && (
            <div className="mb-3 flex flex-wrap items-center gap-2 rounded-xl border border-accent/40 bg-accent-soft p-3">
              <KeyRound size={14} className="text-accent" />
              <div className="min-w-0 flex-1">
                <div className="text-[12px] font-bold">Latest pending code</div>
                <div className="font-mono text-[11px] text-fg-muted">{pending[0].code} · expires {fmtTime(new Date(pending[0].expiresAt).getTime())}</div>
              </div>
              <CopyBtn text={pending[0].code} />
            </div>
          )}
          {isAdmin && (
            <div className="overflow-hidden rounded-xl border border-border bg-panel">
              <div className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
                <div className="text-[12.5px] font-bold">Enrollment codes</div>
                <span className="text-[10.5px] text-fg-subtle">admin-only · 30-minute TTL</span>
              </div>
              {codes.isLoading && <div className="p-6 text-center text-[11.5px] text-fg-subtle">Loading codes…</div>}
              {codes.isError && <div className="p-4 text-[11.5px] text-fg-muted">Could not load codes: {codes.error instanceof Error ? codes.error.message : 'unknown error'}</div>}
              {!codes.isLoading && !codes.isError && enrollments.length === 0 && (
                <EmptyState title="No enrollment codes" sub="Mint a code to onboard a new device." icon={<KeyRound size={18} />} />
              )}
              {!codes.isLoading && !codes.isError && enrollments.length > 0 && (
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse">
                    <thead>
                      <tr>
                        {['Code', 'Status', 'Created', 'Expires', 'Redeemed by', ''].map((h) => (
                          <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {enrollments.map((c) => {
                        const expired = c.status === 'pending' && new Date(c.expiresAt).getTime() < Date.now()
                        const shown = expired ? 'expired' : c.status
                        return (
                          <tr key={c.code} className="border-b border-border/60 last:border-0">
                            <td className="px-2.5 py-2">
                              <div className="flex items-center gap-1.5">
                                <Mono className="text-[11px] text-fg">{c.code}</Mono>
                                <CopyBtn text={c.code} label="" />
                              </div>
                            </td>
                            <td className="px-2.5 py-2">
                              <GenericPill className={shown === 'pending' ? 'pill-progress' : shown === 'used' ? 'pill-resolved' : 'pill-fp'}>{shown}</GenericPill>
                            </td>
                            <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-subtle">{fmtTime(new Date(c.createdAt).getTime())}</Mono></td>
                            <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-subtle">{expired ? 'expired' : fmtTime(new Date(c.expiresAt).getTime())}</Mono></td>
                            <td className="px-2.5 py-2">{c.redeemedBy ? <Mono className="text-[10.5px] text-fg-muted">{c.redeemedBy}</Mono> : <span className="text-[10px] text-fg-subtle">—</span>}</td>
                            <td className="px-2.5 py-2 text-right">
                              {c.status === 'pending' && !expired && (
                                <Button size="sm" variant="danger" className="!px-1.5 !py-0.5 !text-[10px]" onClick={() => void revokeCode(c.code)}>
                                  Revoke
                                </Button>
                              )}
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
          <div className="mt-2 text-[10.5px] text-fg-subtle">
            Codes are stored in Postgres with a hashed agent token issued on redemption. Revoking a pending code prevents enrollment.
          </div>
        </div>
      )}

      <div className="mt-3 grid grid-cols-12 gap-3">
        <div className="col-span-12 rounded-xl border border-border bg-panel p-3.5 lg:col-span-7">
          <SectionTitle>Ingest benchmark (lab)</SectionTitle>
          <div className="mt-1 flex flex-wrap items-center gap-2">
            <span className={!isAdmin ? 'pointer-events-none opacity-60' : ''}>
              <Button size="sm" variant="ghost" disabled={benching} onClick={() => void runBench()}>
                <Cog size={12} className={benching ? 'animate-spin' : ''} /> {benching ? 'Running…' : 'Run 10k-event benchmark'}
              </Button>
            </span>
            {bench && (
              <span className="text-[11.5px] text-fg-muted">
                <b>{bench.events.toLocaleString()}</b> events in <b>{bench.durationMs.toFixed(0)} ms</b> → <b className="text-ok">{Math.round(bench.eventsPerSec).toLocaleString()} events/s</b>
              </span>
            )}
          </div>
          <div className="mt-2">
            <Progress value={bench ? Math.min(100, bench.eventsPerSec / 400) : 0} tone="accent" />
          </div>
          <div className="mt-2 text-[10px] leading-snug text-fg-subtle">
            Measures CopyFrom batch insert throughput into the events table. The benchmark inserts disposable rows flagged <Mono>is_synthetic</Mono>.
          </div>
        </div>

        <div className="col-span-12 rounded-xl border border-border bg-panel p-3.5 lg:col-span-5">
          <SectionTitle>SIEM exports</SectionTitle>
          <div className="mt-1.5 flex flex-wrap gap-2">
            <Button size="sm" variant="ghost" onClick={() => window.open(`${API_URL}/api/export/events.csv?limit=1000`, '_blank')}>
              <Download size={11} /> events.csv
            </Button>
            <Button size="sm" variant="ghost" onClick={() => window.open(`${API_URL}/api/export/detections.csv`, '_blank')}>
              <Download size={11} /> detections.csv
            </Button>
          </div>
          <div className="mt-2 text-[10px] leading-snug text-fg-subtle">
            Server-side CSV exports (SIEM-friendly). Webhooks push new detections with an HMAC-SHA256 signature header (X-Aegis-Signature) — manage them via the API.
          </div>
        </div>
      </div>

      <Modal
        open={enrollOpen}
        onClose={() => setEnrollOpen(false)}
        title="Mint enrollment code"
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setEnrollOpen(false)}>Close</Button>
          </div>
        }
      >
        {code === null ? (
          <Button variant="primary" className="w-full" onClick={() => void mintCode()}>Generate single-use code</Button>
        ) : (
          <div>
            <div className="flex items-center gap-2 rounded-lg border border-accent/40 bg-accent-soft p-3 font-mono text-[13px] font-bold">
              <span className="min-w-0 flex-1 truncate">{code}</span>
              <CopyBtn text={code} label="" />
            </div>
            <div className="mt-2 rounded-lg border border-border bg-bg p-2.5 font-mono text-[10.5px] leading-relaxed text-fg-muted">
              cd agent
              <br />go run ./cmd/aegis-agent -code {code}
            </div>
            <div className="mt-2 text-[10.5px] text-fg-subtle">Valid for 30 minutes, redeemable once. The agent stores its token in %LOCALAPPDATA%\AegisEDR.</div>
          </div>
        )}
      </Modal>

      <Modal
        open={!!revokeTarget}
        onClose={() => setRevokeTarget(null)}
        title={`Revoke agent on ${revokeTarget?.hostname ?? ''}?`}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setRevokeTarget(null)}>Cancel</Button>
            <Button variant="danger" disabled={revoking} onClick={() => void revokeAgent()}>
              <ShieldX size={12} /> {revoking ? 'Revoking…' : 'Revoke agent'}
            </Button>
          </div>
        }
      >
        <div className="flex items-start gap-2 rounded-lg border border-err/40 bg-err/5 p-3 text-[11.5px] leading-relaxed text-fg-muted">
          <WifiOff size={15} className="mt-0.5 flex-none text-err" />
          <div>
            The API rotates this host's token and marks it offline. The agent will fail authentication until it is re-enrolled with a fresh code.
          </div>
        </div>
        <div className="mt-3 text-[10.5px] text-fg-subtle">
          Target: <Mono>{revokeTarget?.id}</Mono> · {revokeTarget?.os} · last heartbeat {revokeTarget?.lastHeartbeatAt ? ago(new Date(revokeTarget.lastHeartbeatAt).getTime()) : '—'}
        </div>
      </Modal>

      <div className="mt-3 flex items-center gap-2 text-[10px] text-fg-subtle">
        <Copy size={10} /> IDs and codes are safe to copy.
        {isolated > 0 && <span className="ml-auto text-err">{isolated} host(s) network-isolated</span>}
      </div>
    </div>
  )
}
