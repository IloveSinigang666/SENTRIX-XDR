/* Endpoint detail on live data: heartbeat metrics, this host's detections,
   telemetry stream and response actions, plus a link into Process Explorer. */
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  Activity, ArrowLeft, ArrowRight, Cpu, Network, Radio, ShieldOff,
} from 'lucide-react'
import { liveApi } from '../../lib/liveApi'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import {
  Button, EmptyState, GenericPill, Mono, OnlineDot, PageHead, Progress, SectionTitle,
  SevBadge, StatCard, Tabs,
} from '../../components/ui'

export function LiveEndpointDetail() {
  const { id = '' } = useParams()
  const navigate = useNavigate()
  const [tab, setTab] = useState('overview')

  const { data: ep, isLoading, isError, error } = useQuery({
    queryKey: ['live-endpoint', id],
    queryFn: () => liveApi.endpoint(id),
    refetchInterval: 6000,
    retry: 1,
  })

  const { data: evs } = useQuery({
    queryKey: ['live-endpoint-events', id],
    queryFn: () => liveApi.events({ endpointId: id, limit: 60 }),
    refetchInterval: 6000,
    retry: 1,
    enabled: !!ep,
  })

  const { data: dets } = useQuery({
    queryKey: ['live-endpoint-detections', id],
    queryFn: () => liveApi.detections({ endpointId: id, limit: 100 }),
    refetchInterval: 8000,
    retry: 1,
    enabled: !!ep,
  })

  const { data: responses } = useQuery({
    queryKey: ['live-endpoint-responses', id],
    queryFn: liveApi.responses,
    refetchInterval: 8000,
    retry: 1,
    enabled: !!ep,
  })

  const { data: graph } = useQuery({
    queryKey: ['live-endpoint-graph', id],
    queryFn: () => liveApi.processGraph(id),
    refetchInterval: 20_000,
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

  const myDets = dets?.items ?? []
  const activeDets = myDets.filter((d) => d.status !== 'resolved' && d.status !== 'false_positive')
  const myResponses = (responses?.items ?? []).filter((r) => r.endpointId === id)
  const pendingResponses = myResponses.filter((r) => r.status === 'pending')
  const nodes = graph?.nodes.length ?? 0
  const edges = graph?.edges.length ?? 0
  const risky = (graph?.nodes ?? []).filter((n) => n.risk && n.risk !== 'low').length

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
            <Button size="sm" variant="ghost" onClick={() => navigate('/process')}><Network size={12} /> Process Explorer</Button>
          </div>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Status" value={ep.status} sub={ep.lastHeartbeatAt ? `heartbeat ${ago(new Date(ep.lastHeartbeatAt).getTime())}` : 'no heartbeat'} icon={<Activity size={13} />} valueClass={cn('capitalize', ep.status === 'online' ? 'text-ok' : 'text-warn')} />
        <StatCard label="Active detections" value={activeDets.length} sub={`${myDets.length} total on host`} icon={<ShieldOff size={13} />} valueClass={activeDets.length ? 'text-warn' : undefined} />
        <StatCard label="Pending responses" value={pendingResponses.length} sub={`${myResponses.length} total actions`} icon={<Activity size={13} />} valueClass={pendingResponses.length ? 'text-accent' : undefined} />
        <StatCard label="Processes" value={nodes} sub={`${edges} parent/child edges · ${risky} flagged`} icon={<Cpu size={13} />} />
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'overview', label: 'Overview' },
          { id: 'detections', label: 'Detections', count: myDets.length },
          { id: 'events', label: 'Events', count: evs?.total },
          { id: 'response', label: 'Response', count: myResponses.length },
          { id: 'processes', label: 'Processes', count: nodes },
        ]}
      />

      {tab === 'overview' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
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
              <div className="mb-1 mt-2 flex justify-between text-[10px] text-fg-subtle"><span>cpu</span><Mono>{(ep.cpuPct ?? 0).toFixed(0)}%</Mono></div>
              <Progress value={ep.cpuPct ?? 0} tone="accent" />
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
            <EventRows items={evs?.items ?? []} />
          </div>

          <div className="col-span-12 rounded-xl border border-border bg-panel p-4">
            <SectionTitle right={<button onClick={() => setTab('detections')} className="text-[11px] font-semibold text-accent hover:underline">All detections <ArrowRight size={10} className="inline" /></button>}>Open detections on this host</SectionTitle>
            {activeDets.length === 0 ? (
              <div className="py-3 text-[11.5px] text-fg-subtle">No active detections on this endpoint.</div>
            ) : (
              <div className="grid gap-x-6 md:grid-cols-2">
                {activeDets.slice(0, 6).map((d) => (
                  <button key={d.id} onClick={() => navigate('/detections')} className="flex items-center gap-2 border-b border-border/60 py-2 text-left last:border-0 hover:bg-panel-2">
                    <SevBadge sev={d.sev} />
                    <span className="min-w-0 flex-1 truncate text-[11.5px] font-medium">{d.title}</span>
                    <Mono className="text-[9.5px] text-fg-subtle">{ago(new Date(d.ts).getTime())}</Mono>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'detections' && (
        <div className="mt-3 overflow-hidden rounded-xl border border-border bg-panel">
          {myDets.length === 0 ? (
            <EmptyState title="No detections" sub="The engine has not matched a rule or IOC on this host." icon={<ShieldOff size={16} />} />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    {['Detection', 'Severity', 'Status', 'ATT&CK', 'Confidence', 'Raised'].map((h) => (
                      <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {myDets.map((d) => (
                    <tr key={d.id} onClick={() => navigate('/detections')} className="cursor-pointer border-b border-border/60 last:border-0 hover:bg-panel-2">
                      <td className="px-2.5 py-2">
                        <div className="text-[12px] font-semibold">{d.title}</div>
                        <Mono className="text-[9.5px] text-fg-subtle">{d.id.slice(0, 8)}…</Mono>
                      </td>
                      <td className="px-2.5 py-2"><SevBadge sev={d.sev} /></td>
                      <td className="px-2.5 py-2"><GenericPill className={d.status === 'resolved' ? 'pill-resolved' : d.status === 'false_positive' ? 'pill-fp' : 'pill-progress'}>{d.status.replace('_', ' ')}</GenericPill></td>
                      <td className="px-2.5 py-2"><Mono className="text-[10.5px] text-fg-muted">{d.mitre}</Mono></td>
                      <td className="px-2.5 py-2"><Mono className="text-[10.5px]">{d.confidence}%</Mono></td>
                      <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-subtle">{ago(new Date(d.ts).getTime())}</Mono></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === 'events' && (
        <div className="mt-3 overflow-hidden rounded-xl border border-border bg-panel">
          <div className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
            <div className="text-[12.5px] font-bold">Event stream</div>
            <Button size="sm" variant="ghost" onClick={() => navigate('/events')}><Radio size={11} /> Open in Explorer</Button>
          </div>
          <EventRows items={evs?.items ?? []} tall />
        </div>
      )}

      {tab === 'response' && (
        <div className="mt-3 overflow-hidden rounded-xl border border-border bg-panel">
          <div className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
            <div className="text-[12.5px] font-bold">Response actions on this host</div>
            <Button size="sm" variant="ghost" onClick={() => navigate('/response')}>Response Center <ArrowRight size={10} /></Button>
          </div>
          {myResponses.length === 0 ? (
            <EmptyState title="No response actions" sub="Propose containment from the Response Center or a detection." icon={<ShieldOff size={16} />} />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    {['Action', 'Kind', 'Status', 'Proposed by', 'Created'].map((h) => (
                      <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {myResponses.map((r) => (
                    <tr key={r.id} className="border-b border-border/60 last:border-0">
                      <td className="px-2.5 py-2 text-[11.5px] font-medium">{r.title}</td>
                      <td className="px-2.5 py-2"><Mono className="text-[10.5px] text-fg-muted">{r.kind}</Mono></td>
                      <td className="px-2.5 py-2"><GenericPill className={r.status === 'completed' ? 'pill-resolved' : r.status === 'rejected' ? 'pill-fp' : 'pill-progress'}>{r.status}</GenericPill></td>
                      <td className="px-2.5 py-2 text-[11px] text-fg-muted">{r.proposedBy}</td>
                      <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-subtle">{ago(new Date(r.createdAt).getTime())}</Mono></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === 'processes' && (
        <div className="mt-3 rounded-xl border border-border bg-panel p-4">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-accent-soft text-accent"><Network size={17} /></div>
            <div className="min-w-0 flex-1">
              <div className="text-[13px] font-bold">Process graph for {ep.hostname}</div>
              <div className="text-[11px] text-fg-subtle">{nodes} nodes · {edges} parent/child edges · {risky} flagged by risk heuristics</div>
            </div>
            <Button size="sm" variant="primary" onClick={() => navigate('/process')}>Open Process Explorer <ArrowRight size={11} /></Button>
          </div>
          {nodes === 0 && <div className="mt-3 rounded-lg border border-dashed border-border p-3 text-[11px] text-fg-subtle">No process telemetry yet. The agent emits a full process-table snapshot every ~5 minutes.</div>}
          {nodes > 0 && (
            <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {(graph?.nodes ?? []).filter((n) => n.risk && n.risk !== 'low').slice(0, 9).map((n) => (
                <div key={n.id} className="rounded-lg border border-border bg-bg p-2.5">
                  <div className="flex items-center gap-2">
                    <Mono className="text-[9.5px] text-fg-subtle">pid {n.pid}</Mono>
                    <GenericPill className={n.risk === 'high' ? 'pill-new' : 'pill-progress'}>{n.risk}</GenericPill>
                    {n.signed === false && <GenericPill className="pill-fp text-[9px]">unsigned</GenericPill>}
                  </div>
                  <div className="mt-1 truncate text-[11.5px] font-semibold">{n.image}</div>
                  <div className="truncate font-mono text-[9.5px] text-fg-subtle">{n.path ?? n.cmdline ?? '-'}</div>
                </div>
              ))}
              {(graph?.nodes ?? []).every((n) => !n.risk || n.risk === 'low') && (
                <div className="col-span-full text-[11px] text-fg-subtle">No processes flagged by the risk heuristics.</div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

function EventRows({ items, tall }: { items: { id: number; ts: string; type: string; label: string; isSynthetic: boolean }[]; tall?: boolean }) {
  if (items.length === 0) {
    return <EmptyState title="No events yet" sub="The agent's next collection cycle will deliver telemetry." icon={<Radio size={16} />} />
  }
  return (
    <div className={cn('overflow-y-auto', tall ? 'max-h-[600px]' : 'max-h-[480px]')}>
      <table className="w-full border-collapse">
        <thead className="sticky top-0 bg-panel">
          <tr>
            {['Time', 'Type', 'Detail'].map((h) => (
              <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {items.map((e) => (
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
  )
}
