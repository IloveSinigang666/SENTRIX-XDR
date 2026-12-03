/* Endpoints backed by the live Go API (Phase 1): real Postgres inventory,
   enrollment-driven, heartbeats from agents / the synthetic event generator. */
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Monitor, RefreshCw, Search, ShieldOff } from 'lucide-react'
import { liveApi, type LiveEndpoint } from '../../lib/liveApi'
import { IS_DESKTOP } from '../../lib/desktop'
import { HEALTH_CLASS } from '../../mock/constants'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import { Button, EmptyState, GenericPill, inputCls, Mono, OnlineDot, PageHead, StatCard } from '../../components/ui'

function healthPill(h: string) {
  const cls = HEALTH_CLASS[h as keyof typeof HEALTH_CLASS] ?? 'pill-fp'
  return <GenericPill className={cn(cls, 'capitalize')}>{h}</GenericPill>
}

export function LiveEndpoints() {
  const navigate = useNavigate()
  const [q, setQ] = useState('')
  const [status, setStatus] = useState('all')

  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['live-endpoints', q, status],
    queryFn: () => liveApi.endpoints({ q: q || undefined, status: status === 'all' ? undefined : status, limit: 200 }),
    refetchInterval: 6000,
    retry: 1,
  })

  const items = data?.items ?? []
  const online = items.filter((e) => e.status === 'online').length
  const isolated = items.filter((e) => e.isolated).length
  const groups = useMemo(() => new Set(items.map((e) => e.group)).size, [items])

  return (
    <div>
      <PageHead
        title={IS_DESKTOP ? 'This Device' : 'Endpoints'}
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" />
            {IS_DESKTOP
              ? 'this PC · collector telemetry live · heartbeat every 15s'
              : 'live API inventory · enrolled via codes · heartbeats every tick'}
          </span>
        }
        actions={
          <Button size="sm" variant="ghost" onClick={() => void refetch()} disabled={isFetching}>
            <RefreshCw size={12} className={isFetching ? 'animate-spin' : ''} /> Refresh
          </Button>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Enrolled" value={data?.total ?? 0} sub="total inventory" icon={<Monitor size={13} />} />
        <StatCard label="Online" value={online} sub="live heartbeats" icon={<Monitor size={13} />} valueClass="text-ok" />
        <StatCard label="Groups" value={groups} sub="deployment scopes" icon={<Monitor size={13} />} />
        <StatCard label="Isolated" value={isolated} sub="contained hosts" icon={<ShieldOff size={13} />} valueClass={isolated ? 'text-err' : undefined} />
      </div>

      <div className="mb-2 flex flex-wrap items-center gap-2">
        <div className="relative min-w-[220px] flex-1 md:max-w-[340px]">
          <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle" />
          <input className={inputCls + ' pl-8'} placeholder="Search hostname, IP…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <select className={inputCls + ' w-[150px]'} value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status filter">
          <option value="all">All statuses</option>
          <option value="online">Online</option>
          <option value="offline">Offline</option>
        </select>
        <span className="ml-auto text-[11px] text-fg-subtle">{items.length} shown</span>
      </div>

      {isLoading && <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Loading endpoints…</div>}
      {isError && (
        <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">
          Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.
        </div>
      )}

      {!isLoading && !isError && (
        <div className="overflow-hidden rounded-xl border border-border bg-panel">
          {items.length === 0 ? (
            <EmptyState
              title="No endpoints enrolled"
              sub="Mint an enrollment code through the API (admin) and enroll a host, or run tools/eventgen to stream synthetic lab hosts."
              icon={<Monitor size={18} />}
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    {['Host', 'Status', 'Health', 'Risk', 'Agent', 'Group', 'Telemetry', 'Last heartbeat'].map((h) => (
                      <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {items.map((e: LiveEndpoint) => (
                    <tr
                      key={e.id}
                      onClick={() => navigate(`/endpoints/${e.id}`)}
                      className="cursor-pointer border-b border-border/60 last:border-0 hover:bg-panel-2"
                    >
                      <td className="px-2.5 py-2">
                        <div className="flex items-center gap-2">
                          <OnlineDot online={e.status === 'online'} />
                          <div className="min-w-0">
                            <div className="truncate text-[12.5px] font-semibold">{e.hostname}</div>
                            <div className="font-mono text-[10px] text-fg-subtle">{e.ip ?? '—'} · {e.os}</div>
                          </div>
                          {e.isolated && <ShieldOff size={11} className="text-err" />}
                        </div>
                      </td>
                      <td className="px-2.5 py-2"><GenericPill className={e.status === 'online' ? 'pill-resolved' : 'pill-fp'}>{e.status}</GenericPill></td>
                      <td className="px-2.5 py-2">{healthPill(e.health)}</td>
                      <td className="px-2.5 py-2"><Mono className="text-[11px]">{e.risk}</Mono></td>
                      <td className="px-2.5 py-2"><Mono className="text-[10.5px]">v{e.agentVersion}</Mono></td>
                      <td className="px-2.5 py-2 text-[11.5px] text-fg-muted">{e.group}</td>
                      <td className="px-2.5 py-2"><Mono className="text-[10px]">{e.telemetryMode}</Mono></td>
                      <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-subtle">{e.lastHeartbeatAt ? ago(new Date(e.lastHeartbeatAt).getTime()) : 'never'}</Mono></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      <div className="mt-2 text-[10.5px] text-fg-subtle">
        Phase 1 live scope: inventory + heartbeats + raw events. Endpoint detail, detections and response actions on live data arrive with Phases 2-5.
      </div>
    </div>
  )
}
