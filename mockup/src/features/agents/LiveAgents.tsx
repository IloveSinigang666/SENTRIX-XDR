/* Agent Management on live data (Phase 5): real fleet inventory, one-time
   enrollment via API, CSV/JSON exports link, and an ingest benchmark. */
import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Cog, Download, Plus, ShieldCheck, ShieldX } from 'lucide-react'
import { liveApi, type LiveEndpoint } from '../../lib/liveApi'
import { useUi } from '../../stores/ui'
import { can } from '../../lib/rbac'
import { ago } from '../../lib/time'
import {
  Button, EmptyState, GenericPill, Modal, Mono, OnlineDot, PageHead, Progress, SectionTitle, StatCard,
} from '../../components/ui'
import { API_URL } from '../../lib/liveApi'

export function LiveAgents() {
  const navigate = useNavigate()
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const isAdmin = can(session?.role, 'admin')

  const [enrollOpen, setEnrollOpen] = useState(false)
  const [code, setCode] = useState<string | null>(null)
  const [bench, setBench] = useState<{ events: number; durationMs: number; eventsPerSec: number } | null>(null)
  const [benching, setBenching] = useState(false)

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['live-endpoints-agents'],
    queryFn: () => liveApi.endpoints({ limit: 200 }),
    refetchInterval: 6000,
    retry: 1,
  })

  const agents = data?.items ?? []
  const online = agents.filter((e) => e.status === 'online').length
  const isolated = agents.filter((e) => e.isolated).length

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
      await refetch()
    } catch (e) {
      pushToast('err', 'Mint failed', e instanceof Error ? e.message : 'unknown error')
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
        <StatCard label="Agents" value={agents.length} sub="enrolled" icon={<ShieldCheck size={13} />} />
        <StatCard label="Online" value={online} sub="heartbeats < 90s" icon={<ShieldCheck size={13} />} valueClass="text-ok" />
        <StatCard label="Isolated" value={isolated} sub="simulated containment" icon={<ShieldX size={13} />} valueClass={isolated ? 'text-err' : undefined} />
        <StatCard label="Bench" value={bench ? `${Math.round(bench.eventsPerSec)}/s` : '—'} sub="ingest throughput" icon={<Cog size={13} />} />
      </div>

      {isLoading && <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Loading fleet…</div>}
      {isError && <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.</div>}

      {!isLoading && !isError && (
        <div className="overflow-hidden rounded-xl border border-border bg-panel">
          {agents.length === 0 ? (
            <EmptyState title="No agents enrolled" sub="Mint a code and run the agent, or stream synthetic hosts with tools/eventgen." icon={<ShieldCheck size={18} />} />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    {['Host', 'Status', 'Health', 'Risk', 'Agent', 'Group', 'Last heartbeat'].map((h) => (
                      <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {agents.map((e: LiveEndpoint) => (
                    <tr key={e.id} onClick={() => navigate(`/endpoints/${e.id}`)} className="cursor-pointer border-b border-border/60 last:border-0 hover:bg-panel-2">
                      <td className="px-2.5 py-2">
                        <div className="flex items-center gap-2">
                          <OnlineDot online={e.status === 'online'} />
                          <span className="text-[12.5px] font-semibold">{e.hostname}</span>
                          {e.isolated && <span className="rounded bg-err/15 px-1 text-[8.5px] font-bold text-err">ISOLATED</span>}
                        </div>
                      </td>
                      <td className="px-2.5 py-2"><GenericPill className={e.status === 'online' ? 'pill-resolved' : 'pill-fp'}>{e.status}</GenericPill></td>
                      <td className="px-2.5 py-2"><GenericPill className="pill-progress capitalize">{e.health}</GenericPill></td>
                      <td className="px-2.5 py-2"><Mono className="text-[11px]">{e.risk}</Mono></td>
                      <td className="px-2.5 py-2"><Mono className="text-[10.5px]">v{e.agentVersion}</Mono></td>
                      <td className="px-2.5 py-2 text-[11.5px] text-fg-muted">{e.group}</td>
                      <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-subtle">{e.lastHeartbeatAt ? ago(new Date(e.lastHeartbeatAt).getTime()) : 'never'}</Mono></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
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
            Measures CopyFrom batch insert throughput into the events table (results feed Phase 5 review). Typical lab result: 25–40k events/s.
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
            <div className="rounded-lg border border-accent/40 bg-accent-soft p-3 font-mono text-[13px] font-bold">{code}</div>
            <div className="mt-2 rounded-lg border border-border bg-bg p-2.5 font-mono text-[10.5px] leading-relaxed text-fg-muted">
              cd agent
              <br />go run ./cmd/aegis-agent -code {code}
            </div>
            <div className="mt-2 text-[10.5px] text-fg-subtle">Valid for 30 minutes, redeemable once. The agent stores its token in %LOCALAPPDATA%\AegisEDR.</div>
          </div>
        )}
      </Modal>
    </div>
  )
}
