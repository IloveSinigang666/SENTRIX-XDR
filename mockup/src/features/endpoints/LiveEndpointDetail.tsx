/* Endpoint detail on live data (Phase 2): heartbeat metrics + this host's
   event stream. Detections and response actions attach in Phases 3-5. */
import { useQuery } from '@tanstack/react-query'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { ArrowLeft, Activity, Cpu, HardDrive, MemoryStick, Radio, ShieldOff } from 'lucide-react'
import { liveApi } from '../../lib/liveApi'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import {
  Button, EmptyState, GenericPill, Mono, OnlineDot, PageHead, Progress, SectionTitle, StatCard,
} from '../../components/ui'

export function LiveEndpointDetail() {
  const { id = '' } = useParams()
  const navigate = useNavigate()

  const { data: ep, isLoading, isError, error } = useQuery({
    queryKey: ['live-endpoint', id],
    queryFn: () => liveApi.endpoint(id),
    refetchInterval: 6000,
    retry: 1,
  })

  const { data: evs } = useQuery({
    queryKey: ['live-endpoint-events', id],
    queryFn: () => liveApi.events({ endpointId: id, limit: 30 }),
    refetchInterval: 6000,
    retry: 1,
    enabled: !!ep,
  })

  if (isLoading) return <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Loading endpoint…</div>
  if (isError || !ep) {
    return (
      <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">
        Endpoint not found or API unreachable: {error instanceof Error ? error.message : 'unknown error'}.
        <div className="mt-2"><Button size="sm" variant="ghost" onClick={() => navigate('/endpoints')}>← Back to endpoints</Button></div>
      </div>
    )
  }

  return (
    <div>
      <PageHead
        title={
          <span className="flex items-center gap-2">
            <OnlineDot online={ep.status === 'online'} />
            {ep.hostname}
            {ep.isolated && <GenericPill className="pill-new">isolated</GenericPill>}
          </span>
        }
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> live agent data · {ep.ip ?? 'no ip'} · {ep.os} · group {ep.group}
          </span>
        }
        actions={
          <div className="flex gap-2">
            <Link to="/endpoints"><Button size="sm" variant="ghost"><ArrowLeft size={12} /> Endpoints</Button></Link>
            <Button size="sm" variant="ghost" onClick={() => navigate('/events')}><Radio size={12} /> Event Explorer</Button>
          </div>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Status" value={ep.status} sub={ep.lastHeartbeatAt ? `heartbeat ${ago(new Date(ep.lastHeartbeatAt).getTime())}` : 'no heartbeat'} icon={<Activity size={13} />} valueClass={cn('capitalize', ep.status === 'online' ? 'text-ok' : 'text-warn')} />
        <StatCard label="CPU" value={`${(ep.cpuPct ?? 0).toFixed(0)}%`} sub="latest sample" icon={<Cpu size={13} />} />
        <StatCard label="Memory" value={`${(ep.memPct ?? 0).toFixed(0)}%`} sub="physical" icon={<MemoryStick size={13} />} />
        <StatCard label="Disk" value={`${(ep.diskPct ?? 0).toFixed(0)}%`} sub={ep.osVersion ?? ep.os} icon={<HardDrive size={13} />} />
      </div>

      <div className="grid grid-cols-12 gap-3">
        <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-4">
          <SectionTitle>Agent</SectionTitle>
          <div className="mt-2 space-y-2 text-[11.5px]">
            <div className="flex justify-between border-b border-border/60 py-1.5"><span className="text-fg-subtle">Endpoint ID</span><Mono>{ep.id.slice(0, 8)}…</Mono></div>
            <div className="flex justify-between border-b border-border/60 py-1.5"><span className="text-fg-subtle">Agent version</span><Mono>v{ep.agentVersion}</Mono></div>
            <div className="flex justify-between border-b border-border/60 py-1.5"><span className="text-fg-subtle">Telemetry</span><Mono>{ep.telemetryMode}</Mono></div>
            <div className="flex justify-between border-b border-border/60 py-1.5"><span className="text-fg-subtle">Enrolled</span><Mono>{ago(new Date(ep.enrolledAt).getTime())}</Mono></div>
            <div className="flex justify-between py-1.5"><span className="text-fg-subtle">Uptime</span><Mono>{Math.floor(ep.uptimeSeconds / 3600)}h {Math.floor((ep.uptimeSeconds % 3600) / 60)}m</Mono></div>
          </div>
          <div className="mt-3">
            <div className="mb-1 flex justify-between text-[10px] text-fg-subtle"><span>disk used</span><Mono>{(ep.diskPct ?? 0).toFixed(0)}%</Mono></div>
            <Progress value={ep.diskPct ?? 0} tone={(ep.diskPct ?? 0) > 85 ? 'err' : 'ok'} />
            <div className="mb-1 mt-2 flex justify-between text-[10px] text-fg-subtle"><span>memory used</span><Mono>{(ep.memPct ?? 0).toFixed(0)}%</Mono></div>
            <Progress value={ep.memPct ?? 0} tone={(ep.memPct ?? 0) > 90 ? 'err' : (ep.memPct ?? 0) > 75 ? 'warn' : 'ok'} />
          </div>
        </div>

        <div className="col-span-12 rounded-xl border border-border bg-panel lg:col-span-8">
          <div className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
            <div>
              <div className="text-[12.5px] font-bold">Recent events from this host</div>
              <div className="text-[10.5px] text-fg-subtle">newest first · live poll</div>
            </div>
            {evs && <span className="text-[10.5px] text-fg-subtle">{evs.total.toLocaleString()} total</span>}
          </div>
          {!evs || evs.items.length === 0 ? (
            <EmptyState title="No events yet" sub="The agent's next collection cycle will deliver telemetry." icon={<Radio size={16} />} />
          ) : (
            <div className="max-h-[480px] overflow-y-auto">
              <table className="w-full border-collapse">
                <thead className="sticky top-0 bg-panel">
                  <tr>
                    {['Time', 'Type', 'Detail'].map((h) => (
                      <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {evs.items.map((e) => (
                    <tr key={e.id} className="border-b border-border/60 last:border-0 hover:bg-panel-2">
                      <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[10.5px] text-fg-muted">{ago(new Date(e.ts).getTime())}</td>
                      <td className="whitespace-nowrap px-2.5 py-1.5"><Mono className="text-[10.5px]">{e.type}</Mono></td>
                      <td className="max-w-[380px] truncate px-2.5 py-1.5 text-[11.5px] text-fg-muted">
                        {e.label || '(no label)'}
                        {e.isSynthetic && <ShieldOff size={10} className="ml-1.5 inline text-warn" />}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
