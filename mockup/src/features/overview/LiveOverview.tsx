/* Overview backed by the live Go API (Phase 1). Detections and incidents
   arrive in Phases 3-4 and read as zeros until then. */
import { useQuery } from '@tanstack/react-query'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Activity, Database, Monitor, RefreshCw, ShieldCheck, WifiOff } from 'lucide-react'
import { liveApi } from '../../lib/liveApi'
import { HEALTH_CLASS } from '../../mock/constants'
import { cn } from '../../lib/cn'
import { Button, GenericPill, Mono, PageHead, SectionTitle, StatCard } from '../../components/ui'

export function LiveOverview() {
  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['live-overview'],
    queryFn: liveApi.overview,
    refetchInterval: 6000,
    retry: 1,
  })

  return (
    <div>
      <PageHead
        title="Overview"
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> live API data · Postgres-backed · Phase 1 scope
          </span>
        }
        actions={
          <Button size="sm" variant="ghost" onClick={() => void refetch()} disabled={isFetching}>
            <RefreshCw size={12} className={isFetching ? 'animate-spin' : ''} /> Refresh
          </Button>
        }
      />

      {isLoading && <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Loading live stats…</div>}
      {isError && (
        <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">
          Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}. Start it with{' '}
          <Mono>server\bin\aegis-api.exe</Mono> (or <Mono>go run ./cmd/aegis-api</Mono>) and Postgres via <Mono>deploy/docker-compose.yml</Mono>.
        </div>
      )}

      {data && (
        <>
          <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-3 xl:grid-cols-6">
            <StatCard label="Managed endpoints" value={data.total} sub={`${data.online} online · ${data.offline} offline`} icon={<Monitor size={13} />} />
            <StatCard label="Online now" value={data.online} sub="heartbeats < 90s" icon={<ShieldCheck size={13} />} valueClass="text-ok" />
            <StatCard label="Offline" value={data.offline} sub="stale agents" icon={<WifiOff size={13} />} valueClass={data.offline ? 'text-warn' : undefined} />
            <StatCard label="Events · 24h" value={data.events24h} sub="raw ingest pipeline" icon={<Activity size={13} />} />
            <StatCard label="Avg risk" value={data.avgRisk.toFixed(1)} sub="estate-wide" icon={<ShieldCheck size={13} />} />
            <StatCard label="Isolated" value={data.isolated} sub="simulated containment" icon={<WifiOff size={13} />} valueClass={data.isolated ? 'text-err' : undefined} />
          </div>

          <div className="grid grid-cols-12 gap-3">
            <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-8">
              <SectionTitle right={<span className="text-[10.5px] text-fg-subtle">events ingested per hour (UTC)</span>}>
                Event volume · last 24h
              </SectionTitle>
              <div className="mt-2 h-[220px]">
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

            <div className="col-span-12 space-y-3 lg:col-span-4">
              <div className="rounded-xl border border-border bg-panel p-4">
                <SectionTitle>Agent health</SectionTitle>
                {Object.keys(data.byHealth).length === 0 && <div className="text-[11px] text-fg-subtle">No endpoints enrolled yet.</div>}
                <div className="mt-1 space-y-1.5">
                  {Object.entries(data.byHealth).map(([k, v]) => (
                    <div key={k} className="flex items-center gap-2 border-b border-border/60 py-1.5 text-[11.5px] last:border-0">
                      <GenericPill className={cn(HEALTH_CLASS[k as keyof typeof HEALTH_CLASS] ?? 'pill-fp', 'capitalize')}>{k}</GenericPill>
                      <Mono className="ml-auto">{v}</Mono>
                    </div>
                  ))}
                </div>
              </div>

              <div className="rounded-xl border border-border bg-panel p-4">
                <SectionTitle>Deployment groups</SectionTitle>
                {data.topGroups.length === 0 && <div className="text-[11px] text-fg-subtle">Generate enrollment codes to onboard hosts.</div>}
                {data.topGroups.map((g) => (
                  <div key={g.group} className="flex items-center gap-2 border-b border-border/60 py-1.5 text-[11.5px] last:border-0">
                    <span className="min-w-0 flex-1 truncate text-fg-muted">{g.group}</span>
                    <Mono>{g.online}/{g.total}</Mono>
                    <span className="text-[9.5px] text-fg-subtle">online</span>
                  </div>
                ))}
              </div>

              <div className="flex items-start gap-2 rounded-xl border border-dashed border-border bg-panel p-3 text-[10.5px] leading-snug text-fg-subtle">
                <Database size={13} className="mt-px flex-none" />
                Detections ({data.detections}) and incidents ({data.incidents}) arrive with Phases 3-4. Telemetry here comes from the synthetic event generator, flagged <b className="text-fg-muted">is_synthetic</b> in Postgres.
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  )
}
