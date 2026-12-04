/* Overview on the live API: estate posture, detection trend, severity mix,
   recent telemetry and the endpoints carrying the most active detections. */
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer,
  Tooltip, XAxis, YAxis,
} from 'recharts'
import {
  Activity, ArrowRight, Database, Flame, Monitor, RefreshCw, ShieldAlert, ShieldCheck, WifiOff,
} from 'lucide-react'
import { liveApi } from '../../lib/liveApi'
import { EVENT_TYPE_CLASS, HEALTH_CLASS, SEV_HEX, SEV_LABEL, SEVS } from '../../mock/constants'
import type { Sev } from '../../mock/types'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import { Badge, Button, GenericPill, Mono, PageHead, SectionTitle, StatCard } from '../../components/ui'

type TrendPoint = { label: string; start: number; end: number; critical: number; high: number; medium: number; low: number }

function buildTrend(rows: { ts: string; sev: Sev }[], range: '24h' | '7d' | '30d'): TrendPoint[] {
  const now = Date.now()
  const buckets: TrendPoint[] = []
  if (range === '24h') {
    for (let i = 11; i >= 0; i--) {
      const start = now - (i + 1) * 2 * 3_600_000
      const d = new Date(start)
      buckets.push({ label: `${String(d.getHours()).padStart(2, '0')}:00`, start, end: start + 7_200_000, critical: 0, high: 0, medium: 0, low: 0 })
    }
  } else {
    const days = range === '30d' ? 30 : 7
    for (let i = days - 1; i >= 0; i--) {
      const start = now - (i + 1) * 86_400_000
      const d = new Date(start)
      buckets.push({ label: `${d.getMonth() + 1}/${d.getDate()}`, start, end: start + 86_400_000, critical: 0, high: 0, medium: 0, low: 0 })
    }
  }
  for (const det of rows) {
    const t = new Date(det.ts).getTime()
    const b = buckets.find((x) => t >= x.start && t < x.end)
    if (b) b[det.sev] += 1
  }
  return buckets
}

type TipPayload = { name?: string; value?: number; color?: string; dataKey?: string }

function ChartTip({ active, payload, label }: { active?: boolean; payload?: TipPayload[]; label?: string }) {
  if (!active || !payload?.length) return null
  return (
    <div className="rounded-lg border border-border bg-panel px-2.5 py-2 text-[11px] shadow-xl">
      <div className="mb-1 text-[10px] text-fg-subtle">{label}</div>
      {payload.map((p) => (
        <div key={p.dataKey} className="flex items-center gap-1.5 py-px">
          <span className="h-1.5 w-1.5 rounded-sm" style={{ background: p.color }} />
          <span className="capitalize text-fg-muted">{p.name}</span>
          <span className="ml-auto pl-3 font-mono font-semibold text-fg">{p.value}</span>
        </div>
      ))}
    </div>
  )
}

export function LiveOverview() {
  const navigate = useNavigate()
  const [range, setRange] = useState<'24h' | '7d' | '30d'>('24h')

  const stats = useQuery({
    queryKey: ['live-overview'],
    queryFn: liveApi.overview,
    refetchInterval: 6000,
    retry: 1,
  })
  const dets = useQuery({
    queryKey: ['live-overview-detections'],
    queryFn: () => liveApi.detections({ limit: 200 }),
    refetchInterval: 10_000,
    retry: 1,
  })
  const incs = useQuery({
    queryKey: ['live-overview-incidents'],
    queryFn: () => liveApi.incidents({ limit: 100 }),
    refetchInterval: 15_000,
    retry: 1,
  })
  const events = useQuery({
    queryKey: ['live-overview-events'],
    queryFn: () => liveApi.events({ limit: 12 }),
    refetchInterval: 8000,
    retry: 1,
  })
  const endpoints = useQuery({
    queryKey: ['live-overview-endpoints'],
    queryFn: () => liveApi.endpoints({ limit: 500 }),
    refetchInterval: 15_000,
    retry: 1,
  })

  const data = stats.data
  const detections = dets.data?.items ?? []
  const incidents = incs.data?.items ?? []
  const recent = events.data?.items ?? []
  const eps = endpoints.data?.items ?? []

  const activeDets = detections.filter((d) => d.status !== 'resolved' && d.status !== 'false_positive')
  const newDets = detections.filter((d) => d.status === 'new')
  const criticalDets = activeDets.filter((d) => d.sev === 'critical')
  const criticalIncidents = incidents.filter((i) => i.sev === 'critical' && i.status !== 'closed')

  const trend = useMemo(() => buildTrend(detections, range), [detections, range])
  const sevCounts = SEVS.map((s) => ({ sev: s, count: activeDets.filter((d) => d.sev === s).length }))
  const donutData = sevCounts.filter((c) => c.count > 0)

  const perEndpoint = new Map<string, number>()
  for (const d of activeDets) perEndpoint.set(d.endpointId, (perEndpoint.get(d.endpointId) ?? 0) + 1)
  const topEndpoints = eps
    .map((e) => ({ e, c: perEndpoint.get(e.id) ?? 0 }))
    .sort((a, b) => b.c - a.c || b.e.risk - a.e.risk)
    .slice(0, 6)

  const isFetching = stats.isFetching || dets.isFetching || incs.isFetching || events.isFetching || endpoints.isFetching
  const refreshAll = () => {
    void stats.refetch()
    void dets.refetch()
    void incs.refetch()
    void events.refetch()
    void endpoints.refetch()
  }

  return (
    <div>
      <PageHead
        title="Overview"
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> live API data · Postgres-backed · telemetry from enrolled agents
          </span>
        }
        actions={
          <div className="flex items-center gap-2">
            <div className="flex rounded-lg border border-border bg-panel-2 p-0.5">
              {(['24h', '7d', '30d'] as const).map((r) => (
                <button
                  key={r}
                  onClick={() => setRange(r)}
                  className={cn('rounded-md px-2.5 py-1 text-[11.5px] font-semibold', range === r ? 'bg-accent text-accent-contrast' : 'text-fg-muted hover:text-fg')}
                >
                  {r}
                </button>
              ))}
            </div>
            <Button size="sm" variant="ghost" onClick={refreshAll} disabled={isFetching}>
              <RefreshCw size={12} className={isFetching ? 'animate-spin' : ''} /> Refresh
            </Button>
          </div>
        }
      />

      {stats.isLoading && <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Loading live stats…</div>}
      {stats.isError && (
        <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">
          Live API unreachable: {stats.error instanceof Error ? stats.error.message : 'unknown error'}. Start it with{' '}
          <Mono>server\bin\aegis-api.exe</Mono> (or <Mono>go run ./cmd/aegis-api</Mono>) and Postgres via <Mono>deploy/docker-compose.yml</Mono>.
        </div>
      )}

      {data && (
        <>
          <div className="grid grid-cols-2 gap-2.5 md:grid-cols-3 xl:grid-cols-6">
            <StatCard label="Managed endpoints" value={data.total} sub={`${data.online} online · ${data.offline} offline`} icon={<Monitor size={13} />} onClick={() => navigate('/endpoints')} />
            <StatCard label="Active detections" value={activeDets.length} sub={`${newDets.length} awaiting triage · ${criticalDets.length} critical`} icon={<ShieldAlert size={13} />} onClick={() => navigate('/detections')} valueClass={criticalDets.length ? 'text-err' : undefined} />
            <StatCard label="Critical incidents" value={criticalIncidents.length} sub="open or investigating" icon={<Flame size={13} />} onClick={() => navigate('/incidents')} valueClass={criticalIncidents.length ? 'text-warn' : undefined} />
            <StatCard label="Events · 24h" value={data.events24h} sub="raw ingest pipeline" icon={<Activity size={13} />} onClick={() => navigate('/events')} />
            <StatCard label="Avg risk" value={data.avgRisk.toFixed(1)} sub="estate-wide" icon={<ShieldCheck size={13} />} onClick={() => navigate('/endpoints')} valueClass={data.avgRisk >= 50 ? 'text-warn' : undefined} />
            <StatCard label="Isolated" value={data.isolated} sub="network containment" icon={<WifiOff size={13} />} onClick={() => navigate('/response')} valueClass={data.isolated ? 'text-err' : undefined} />
          </div>

          <div className="mt-3 grid grid-cols-12 gap-3">
            <div className="col-span-12 rounded-xl border border-border bg-panel p-4 xl:col-span-8">
              <div className="mb-3 flex items-start justify-between">
                <div>
                  <div className="text-[12.5px] font-bold">Threat detection trends</div>
                  <div className="text-[11px] text-fg-subtle">Detections per {range === '24h' ? '2-hour bucket' : 'day'} by severity · live detections table</div>
                </div>
                <div className="flex gap-3">
                  {SEVS.map((s) => (
                    <span key={s} className="flex items-center gap-1.5 text-[10.5px] text-fg-muted">
                      <span className="h-2 w-2 rounded-sm" style={{ background: SEV_HEX[s] }} /> {SEV_LABEL[s]}
                    </span>
                  ))}
                </div>
              </div>
              <div className="h-[210px]">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={trend} margin={{ top: 4, right: 4, left: -22, bottom: 0 }}>
                    <CartesianGrid stroke="var(--border)" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="label" tick={{ fontSize: 10, fill: 'var(--fg-subtle)' }} axisLine={false} tickLine={false} interval="preserveStartEnd" />
                    <YAxis tick={{ fontSize: 10, fill: 'var(--fg-subtle)' }} axisLine={false} tickLine={false} allowDecimals={false} />
                    <Tooltip content={<ChartTip />} cursor={{ stroke: 'var(--border)' }} />
                    <Area type="monotone" dataKey="critical" name="Critical" stackId="1" stroke={SEV_HEX.critical} fill={SEV_HEX.critical} fillOpacity={0.28} strokeWidth={1.5} />
                    <Area type="monotone" dataKey="high" name="High" stackId="1" stroke={SEV_HEX.high} fill={SEV_HEX.high} fillOpacity={0.22} strokeWidth={1.5} />
                    <Area type="monotone" dataKey="medium" name="Medium" stackId="1" stroke={SEV_HEX.medium} fill={SEV_HEX.medium} fillOpacity={0.18} strokeWidth={1.5} />
                    <Area type="monotone" dataKey="low" name="Low" stackId="1" stroke={SEV_HEX.low} fill={SEV_HEX.low} fillOpacity={0.16} strokeWidth={1.5} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
              <div className="mt-1 flex items-center justify-between text-[10px] text-fg-subtle">
                <span>{detections.length} most recent detections loaded</span>
                <button onClick={() => navigate('/detections')} className="font-semibold text-accent hover:underline">Detection Center →</button>
              </div>
            </div>

            <div className="col-span-12 rounded-xl border border-border bg-panel p-4 xl:col-span-4">
              <div className="mb-1 flex items-start justify-between">
                <div>
                  <div className="text-[12.5px] font-bold">Severity distribution</div>
                  <div className="text-[11px] text-fg-subtle">Active detections only</div>
                </div>
              </div>
              <div className="relative mx-auto h-[150px] w-[160px]">
                {donutData.length > 0 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie data={donutData} dataKey="count" nameKey="sev" innerRadius={46} outerRadius={62} paddingAngle={2} strokeWidth={0} startAngle={90} endAngle={-270}>
                        {donutData.map((d) => <Cell key={d.sev} fill={SEV_HEX[d.sev]} />)}
                      </Pie>
                      <Tooltip content={<ChartTip />} />
                    </PieChart>
                  </ResponsiveContainer>
                ) : (
                  <div className="flex h-full items-center justify-center text-[11px] text-fg-subtle">No active detections</div>
                )}
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className="font-mono text-[20px] font-bold leading-none">{activeDets.length}</span>
                  <span className="mt-0.5 text-[9px] uppercase tracking-wide text-fg-subtle">active</span>
                </div>
              </div>
              <div className="mt-1 space-y-1">
                {sevCounts.map((c) => (
                  <div key={c.sev} className="flex items-center gap-2 text-[11.5px]">
                    <span className="h-2 w-2 rounded-sm" style={{ background: SEV_HEX[c.sev] }} />
                    <span className="text-fg-muted">{SEV_LABEL[c.sev]}</span>
                    <span className="ml-auto font-mono font-semibold">{c.count}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-7">
              <div className="mb-2 flex items-center justify-between">
                <div>
                  <div className="text-[12.5px] font-bold">Recent security activity</div>
                  <div className="flex items-center gap-1.5 text-[11px] text-fg-subtle">
                    <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-ok" /> newest telemetry from the ingest pipeline
                  </div>
                </div>
                <button onClick={() => navigate('/events')} className="flex items-center gap-1 text-[11.5px] font-semibold text-accent hover:underline">
                  Event Explorer <ArrowRight size={11} />
                </button>
              </div>
              <div className="max-h-[280px] overflow-y-auto">
                {recent.length === 0 && <div className="py-6 text-center text-[11.5px] text-fg-subtle">No events ingested yet.</div>}
                {recent.map((e) => (
                  <button key={e.id} onClick={() => navigate('/events')} className="flex w-full items-center gap-2.5 border-b border-border/60 py-2 text-left last:border-0 hover:bg-panel-2">
                    <Badge className={cn(EVENT_TYPE_CLASS[e.type as keyof typeof EVENT_TYPE_CLASS] ?? 'ev-process', 'w-[112px] flex-none justify-center font-mono text-[9px] normal-case tracking-normal')}>{e.type}</Badge>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate font-mono text-[11.5px] text-fg">{e.label || e.type}</span>
                      <span className="block text-[10px] text-fg-subtle">{e.hostname} · {ago(new Date(e.ts).getTime())}</span>
                    </span>
                  </button>
                ))}
              </div>
            </div>

            <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-5">
              <div className="mb-2 flex items-center justify-between">
                <div>
                  <div className="text-[12.5px] font-bold">Agent health</div>
                  <div className="text-[11px] text-fg-subtle">Heartbeat &amp; collector status</div>
                </div>
                <button onClick={() => navigate('/agents')} className="flex items-center gap-1 text-[11.5px] font-semibold text-accent hover:underline">
                  Manage <ArrowRight size={11} />
                </button>
              </div>
              <div className="max-h-[150px] overflow-y-auto">
                {Object.entries(data.byHealth).length === 0 && <div className="text-[11px] text-fg-subtle">No endpoints enrolled yet.</div>}
                {Object.entries(data.byHealth).map(([k, v]) => (
                  <div key={k} className="flex items-center gap-2 border-b border-border/60 py-1.5 text-[11.5px] last:border-0">
                    <GenericPill className={cn(HEALTH_CLASS[k as keyof typeof HEALTH_CLASS] ?? 'pill-fp', 'capitalize')}>{k}</GenericPill>
                    <Mono className="ml-auto">{v}</Mono>
                  </div>
                ))}
              </div>
              <div className="mt-3"><SectionTitle>Deployment groups</SectionTitle></div>
              <div className="max-h-[110px] overflow-y-auto">
                {data.topGroups.length === 0 && <div className="text-[11px] text-fg-subtle">Generate enrollment codes to onboard hosts.</div>}
                {data.topGroups.map((g) => (
                  <div key={g.group} className="flex items-center gap-2 border-b border-border/60 py-1.5 text-[11.5px] last:border-0">
                    <span className="min-w-0 flex-1 truncate text-fg-muted">{g.group}</span>
                    <Mono>{g.online}/{g.total}</Mono>
                    <span className="text-[9.5px] text-fg-subtle">online</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="col-span-12 rounded-xl border border-border bg-panel p-4">
              <SectionTitle right={<button onClick={() => navigate('/endpoints')} className="text-[11px] font-semibold text-accent hover:underline">All endpoints <ArrowRight size={10} className="inline" /></button>}>
                Most affected endpoints
              </SectionTitle>
              <div className="grid gap-x-6 md:grid-cols-2">
                {topEndpoints.map(({ e, c }) => (
                  <button key={e.id} onClick={() => navigate(`/endpoints/${e.id}`)} className="flex items-center gap-3 border-b border-border/60 py-2 text-left last:border-0 hover:bg-panel-2">
                    <span className={cn('h-1.5 w-1.5 flex-none rounded-full', e.status === 'online' ? 'bg-ok' : 'bg-fg-subtle')} />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[12px] font-semibold">{e.hostname}</span>
                      <span className="block text-[10px] text-fg-subtle">{e.id} · {e.os}</span>
                    </span>
                    <span className={cn('rounded-md px-1.5 py-px font-mono text-[10.5px] font-bold', c ? 'bg-err/12 text-err' : 'bg-panel-2 text-fg-subtle')}>{c}</span>
                    <Mono className="hidden text-[10.5px] text-fg-subtle sm:block">{e.agentVersion}</Mono>
                    <span className={cn('font-mono text-[10.5px] font-semibold', e.risk >= 50 ? 'text-warn' : 'text-fg-muted')}>{e.risk}</span>
                  </button>
                ))}
                {topEndpoints.length === 0 && <div className="col-span-2 py-4 text-center text-[11.5px] text-fg-subtle">No endpoints enrolled yet.</div>}
                {topEndpoints.length > 0 && topEndpoints.every((t) => t.c === 0) && (
                  <div className="col-span-2 pt-2 text-center text-[10.5px] text-fg-subtle">No active detections across the estate.</div>
                )}
              </div>
            </div>

            <div className="col-span-12 rounded-xl border border-border bg-panel p-4">
              <SectionTitle right={<button onClick={() => navigate('/events')} className="text-[11px] font-semibold text-accent hover:underline">Open Event Explorer <ArrowRight size={10} className="inline" /></button>}>
                Event volume · last 24h
              </SectionTitle>
              <div className="mt-2 h-[170px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.eventsByHour} margin={{ top: 4, right: 8, bottom: 0, left: -18 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                    <XAxis dataKey="hour" tick={{ fontSize: 9, fill: 'var(--fg-subtle)' }} interval={3} axisLine={false} tickLine={false} />
                    <YAxis tick={{ fontSize: 9, fill: 'var(--fg-subtle)' }} axisLine={false} tickLine={false} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{ background: 'var(--panel)', border: '1px solid var(--border)', borderRadius: 8, fontSize: 11 }}
                      labelStyle={{ color: 'var(--fg-muted)', fontSize: 10 }}
                      itemStyle={{ color: 'var(--fg)', fontSize: 11 }}
                      cursor={{ fill: 'var(--panel-2)', opacity: 0.5 }}
                    />
                    <Bar dataKey="count" name="events" fill="var(--accent)" radius={[3, 3, 0, 0]} maxBarSize={22} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="mt-3 flex items-start gap-2 rounded-xl border border-dashed border-border bg-panel p-3 text-[10.5px] leading-snug text-fg-subtle">
            <Database size={13} className="mt-px flex-none" />
            Every number on this page is derived from the live Postgres tables: <Mono>endpoints</Mono>, <Mono>events</Mono>, <Mono>detections</Mono> and <Mono>incidents</Mono>. No synthetic data is generated by this view.
          </div>
        </>
      )}
    </div>
  )
}
