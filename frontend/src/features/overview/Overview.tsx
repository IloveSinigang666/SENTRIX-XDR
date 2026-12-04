import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Activity, ArrowRight, Flame, Monitor, RefreshCw, ShieldAlert, ShieldCheck, WifiOff,
} from 'lucide-react'
import {
  Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts'
import { useData } from '../../stores/data'
import { useUi } from '../../stores/ui'
import { simulateTick } from '../../mock/api'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import { LiveOverview } from './LiveOverview'
import { EVENT_TYPE_CLASS, HEALTH_CLASS, SEV_HEX, SEV_LABEL, SEVS } from '../../mock/constants'
import {
  Badge, Button, GenericPill, Mono, OnlineDot, PageHead, RiskBar, SectionTitle, StatCard,
} from '../../components/ui'

type TrendPoint = { label: string; start: number; end: number; critical: number; high: number; medium: number; low: number }

function buildTrend(detections: ReturnType<typeof useData.getState>['detections'], range: '24h' | '7d' | '30d'): TrendPoint[] {
  const now = Date.now()
  const buckets: TrendPoint[] = []
  if (range === '24h') {
    for (let i = 11; i >= 0; i--) {
      const start = now - (i + 1) * 2 * 3_600_000
      const end = start + 2 * 3_600_000
      const d = new Date(start)
      buckets.push({ label: `${String(d.getHours()).padStart(2, '0')}:00`, start, end, critical: 0, high: 0, medium: 0, low: 0 })
    }
  } else {
    const days = range === '30d' ? 30 : 7
    for (let i = days - 1; i >= 0; i--) {
      const start = now - (i + 1) * 86_400_000
      const end = start + 86_400_000
      const d = new Date(start)
      buckets.push({ label: `${d.getMonth() + 1}/${d.getDate()}`, start, end, critical: 0, high: 0, medium: 0, low: 0 })
    }
  }
  for (const det of detections) {
    const b = buckets.find((x) => det.ts >= x.start && det.ts < x.end)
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

export function Overview() {
  const navigate = useNavigate()
  const range = useUi((s) => s.range)
  const setRange = useUi((s) => s.setRange)
  const pushToast = useUi((s) => s.pushToast)
  const source = useUi((s) => s.session?.source)

  const endpoints = useData((s) => s.endpoints)
  const detections = useData((s) => s.detections)
  const incidents = useData((s) => s.incidents)
  const events = useData((s) => s.events)
  const applyTick = useData((s) => s.applyTick)

  const [busy, setBusy] = useState(false)

  const online = endpoints.filter((e) => e.status === 'online')
  const offline = endpoints.filter((e) => e.status === 'offline')
  const activeDets = detections.filter((d) => d.status !== 'resolved' && d.status !== 'false_positive')
  const newDets = detections.filter((d) => d.status === 'new')
  const criticalIncidents = incidents.filter((i) => i.sev === 'critical' && i.status !== 'closed')
  const isolated = endpoints.filter((e) => e.isolated)
  const avgRisk = Math.round(endpoints.reduce((a, e) => a + e.risk, 0) / Math.max(1, endpoints.length))
  const events24h = events.filter((e) => e.ts > Date.now() - 86_400_000).length

  const trend = useMemo(() => buildTrend(detections, range), [detections, range])
  const sevCounts = SEVS.map((s) => ({ sev: s, count: activeDets.filter((d) => d.sev === s).length }))
  const donutData = sevCounts.filter((c) => c.count > 0)

  /* Live API session (Phase 1): render the server-backed overview. The branch
     sits after every hook so the hook order is identical in both modes. */
  if (source === 'live') return <LiveOverview />

  const detCount = (id: string) => activeDets.filter((d) => d.endpointId === id).length
  const topEndpoints = [...endpoints].map((e) => ({ e, c: detCount(e.id) })).sort((a, b) => b.c - a.c).slice(0, 5)

  const manualTick = async () => {
    setBusy(true)
    const store = useData.getState()
    const tick = await simulateTick(store.endpoints.filter((e) => e.status === 'online' && !e.isolated), store.tickCount + 1)
    applyTick(tick)
    setBusy(false)
    pushToast('ok', 'Telemetry tick ingested', `${tick.events.length} events processed (simulated)`)
  }

  return (
    <div>
      <PageHead
        title="Overview"
        sub={`Security posture across ${endpoints.length} managed endpoints · synthetic data, live-simulated`}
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
            <Button size="sm" variant="ghost" onClick={manualTick} disabled={busy} title="Force one ingest cycle">
              <RefreshCw size={12} className={busy ? 'animate-spin' : ''} /> {busy ? 'Ingesting…' : 'Simulate tick'}
            </Button>
          </div>
        }
      />

      <div className="grid grid-cols-2 gap-2.5 md:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Managed endpoints" value={endpoints.length} sub={`${online.length} online · ${offline.length} offline`} icon={<Monitor size={13} />} onClick={() => navigate('/endpoints')} />
        <StatCard label="Active detections" value={activeDets.length} sub={`${newDets.length} awaiting triage`} icon={<ShieldAlert size={13} />} onClick={() => navigate('/detections')} />
        <StatCard label="Critical incidents" value={criticalIncidents.length} sub="open or investigating" icon={<Flame size={13} />} onClick={() => navigate('/incidents')} />
        <StatCard label="Events · 24h" value={events24h} sub="est. from synthetic stream" icon={<Activity size={13} />} onClick={() => navigate('/events')} />
        <StatCard label="Avg risk score" value={avgRisk} sub="estate-wide average" icon={<ShieldCheck size={13} />} onClick={() => navigate('/endpoints')} valueClass={avgRisk >= 50 ? 'text-warn' : undefined} />
        <StatCard label="Isolated" value={isolated.length} sub="simulated containment" icon={<WifiOff size={13} />} onClick={() => navigate('/response')} valueClass={isolated.length ? 'text-err' : undefined} />
      </div>

      <div className="mt-3 grid grid-cols-12 gap-3">
        <div className="col-span-12 rounded-xl border border-border bg-panel p-4 xl:col-span-8">
          <div className="mb-3 flex items-start justify-between">
            <div>
              <div className="text-[12.5px] font-bold">Threat detection trends</div>
              <div className="text-[11px] text-fg-subtle">Detections per {range === '24h' ? '2-hour bucket' : 'day'} by severity · derived from store</div>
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
          <div className="mt-1 text-right text-[10px] text-fg-subtle">Estimate - seeded synthetic detections, refreshed live (SIM)</div>
        </div>

        <div className="col-span-12 rounded-xl border border-border bg-panel p-4 xl:col-span-4">
          <div className="mb-1 flex items-start justify-between">
            <div>
              <div className="text-[12.5px] font-bold">Severity distribution</div>
              <div className="text-[11px] text-fg-subtle">Active detections only</div>
            </div>
          </div>
          <div className="relative mx-auto h-[150px] w-[160px]">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={donutData} dataKey="count" nameKey="sev" innerRadius={46} outerRadius={62} paddingAngle={2} strokeWidth={0} startAngle={90} endAngle={-270}>
                  {donutData.map((d) => (
                    <Cell key={d.sev} fill={SEV_HEX[d.sev]} />
                  ))}
                </Pie>
                <Tooltip content={<ChartTip />} />
              </PieChart>
            </ResponsiveContainer>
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
                <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-ok" /> updates live every ~6s from the simulated ingest
              </div>
            </div>
            <button onClick={() => navigate('/events')} className="flex items-center gap-1 text-[11.5px] font-semibold text-accent hover:underline">
              Event Explorer <ArrowRight size={11} />
            </button>
          </div>
          <div className="max-h-[280px] overflow-y-auto">
            {events.slice(0, 9).map((e) => (
              <button key={e.id} onClick={() => navigate('/events')} className="flex w-full items-center gap-2.5 border-b border-border/60 py-2 text-left last:border-0 hover:bg-panel-2">
                <Badge className={cn(EVENT_TYPE_CLASS[e.type], 'w-[112px] flex-none justify-center font-mono text-[9px] normal-case tracking-normal')}>{e.type}</Badge>
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-mono text-[11.5px] text-fg">{e.summary}</span>
                  <span className="block text-[10px] text-fg-subtle">{e.endpointId} · {ago(e.ts)}{e.sim ? ' · sim' : ''}</span>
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
          <div className="max-h-[280px] overflow-y-auto">
            {[...online, ...offline].slice(0, 8).map((e) => (
              <button key={e.id} onClick={() => navigate(`/endpoints/${e.id}`)} className="flex w-full items-center gap-2 border-b border-border/60 py-2 text-left last:border-0 hover:bg-panel-2">
                <OnlineDot online={e.status === 'online'} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[12px] font-semibold">{e.hostname}</span>
                  <span className="block text-[10px] text-fg-subtle">{e.status === 'online' ? `heartbeat ${ago(e.lastHeartbeat)}` : 'offline'}</span>
                </span>
                {e.isolated && <GenericPill className="pill-new text-[9px]">isolated</GenericPill>}
                <GenericPill className={cn(HEALTH_CLASS[e.health], 'text-[9px]')}>{e.health}</GenericPill>
              </button>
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
                <OnlineDot online={e.status === 'online'} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[12px] font-semibold">{e.hostname}</span>
                  <span className="block text-[10px] text-fg-subtle">{e.id} · {e.os}</span>
                </span>
                <span className={cn('rounded-md px-1.5 py-px font-mono text-[10.5px] font-bold', c ? 'bg-err/12 text-err' : 'bg-panel-2 text-fg-subtle')}>{c}</span>
                <Mono className="hidden text-[10.5px] text-fg-subtle sm:block">{e.agentVersion}</Mono>
                <RiskBar v={e.risk} width="w-10" />
              </button>
            ))}
            {topEndpoints.every((t) => t.c === 0) && (
              <div className="col-span-2 py-4 text-center text-[11.5px] text-fg-subtle">No active detections across the estate.</div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
