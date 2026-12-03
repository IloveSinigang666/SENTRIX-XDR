/* Collector page (desktop): the local telemetry pipeline for this device —
   Windows Event Log channels, process/network snapshots, storage health. */
import { useQuery } from '@tanstack/react-query'
import {
  Activity, Database, HardDrive, Radio, RefreshCw, Server, Zap,
} from 'lucide-react'
import { liveApi } from '../../lib/liveApi'
import { useUi } from '../../stores/ui'
import { IS_DESKTOP } from '../../lib/desktop'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import { EmptyState, Mono, PageHead, StatCard } from '../../components/ui'

function humanBytes(n: number): string {
  if (n < 1024) return `${n} B`
  const units = ['KiB', 'MiB', 'GiB', 'TiB']
  let v = n
  let i = -1
  do {
    v /= 1024
    i++
  } while (v >= 1024 && i < units.length - 1)
  return `${v.toFixed(1)} ${units[i]}`
}

export function Collector() {
  const session = useUi((s) => s.session)

  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['collector-status'],
    queryFn: liveApi.collectorStatus,
    refetchInterval: 4000,
    retry: 1,
    enabled: session?.source === 'live',
  })

  if (session?.source !== 'live') {
    return (
      <div>
        <PageHead title="Collector" sub="Local telemetry pipeline for this device" />
        <div className="rounded-xl border border-border bg-panel p-10">
          <EmptyState
            title="Collector runs on live data"
            sub="Switch back to the live session in Settings to see this device's real telemetry pipeline."
            icon={<Radio size={18} />}
          />
        </div>
      </div>
    )
  }

  return (
    <div>
      <PageHead
        title="Collector"
        sub={
          <span className="flex items-center gap-1.5">
            <span className={cn('h-1.5 w-1.5 rounded-full', data?.running ? 'bg-ok' : 'bg-warn')} />
            {data?.running ? 'collecting this device · real Windows telemetry' : 'collector state unknown'}
          </span>
        }
        actions={
          <button
            onClick={() => void refetch()}
            className="flex h-8 items-center gap-1.5 rounded-lg border border-border bg-bg px-2.5 text-[11.5px] font-semibold text-fg-muted hover:border-fg-subtle hover:text-fg"
          >
            <RefreshCw size={12} className={isFetching ? 'animate-spin' : undefined} /> Refresh
          </button>
        }
      />

      {isLoading && <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Reading collector state…</div>}
      {isError && (
        <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">
          Live service unreachable: {error instanceof Error ? error.message : 'unknown error'}.
        </div>
      )}

      {data && (
        <>
          <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
            <StatCard
              label="Collector"
              value={data.running ? 'Running' : 'Stopped'}
              sub={`v${data.version} · uptime ${Math.floor(data.uptimeSec / 60)}m`}
              icon={<Zap size={13} />}
              valueClass={data.running ? 'text-ok' : 'text-warn'}
            />
            <StatCard label="Events stored" value={data.events.toLocaleString()} sub={`${data.eventsPerMin.toFixed(0)}/min (last 5m)`} icon={<Activity size={13} />} />
            <StatCard label="Database size" value={humanBytes(data.dbBytes)} sub="SQLite · 14d / 2 GiB cap" icon={<Database size={13} />} />
            <StatCard
              label="Last event"
              value={data.lastEvent ? ago(new Date(data.lastEvent).getTime()) : '—'}
              sub={data.lastEvent ? new Date(data.lastEvent).toLocaleTimeString() : 'waiting for telemetry'}
              icon={<HardDrive size={13} />}
            />
          </div>

          <div className="grid grid-cols-12 gap-3">
            <div className="col-span-12 rounded-xl border border-border bg-panel lg:col-span-7">
              <div className="border-b border-border px-3.5 py-2.5 text-[12.5px] font-bold">Windows Event Log channels</div>
              <div className="p-3">
                {data.channels.length === 0 && (
                  <EmptyState title="No readable channels" sub="Install Sysmon for the richest telemetry: process, network, registry and file events." icon={<Radio size={16} />} />
                )}
                <div className="space-y-1.5">
                  {data.channels.map((ch) => (
                    <div key={ch} className="flex items-center gap-2.5 rounded-lg border border-border bg-bg px-3 py-2">
                      <span className="h-1.5 w-1.5 flex-none rounded-full bg-ok" />
                      <Mono className="min-w-0 flex-1 truncate text-[11px] text-fg">{ch}</Mono>
                      <span className="flex-none rounded-full bg-ok/15 px-2 py-0.5 text-[9.5px] font-bold uppercase tracking-wide text-ok">collecting</span>
                    </div>
                  ))}
                </div>
                <div className="mt-3 rounded-lg border border-dashed border-border p-2.5 text-[10.5px] leading-snug text-fg-subtle">
                  Channels the local account cannot read (e.g. Security without admin rights) are skipped
                  automatically; the collector keeps heartbeats and process/network snapshots running.
                </div>
              </div>
            </div>

            <div className="col-span-12 rounded-xl border border-border bg-panel lg:col-span-5">
              <div className="border-b border-border px-3.5 py-2.5 text-[12.5px] font-bold">Pipeline</div>
              <div className="p-3">
                <ol className="space-y-2.5">
                  {[
                    'Windows Event Log + process table + TCP table are read every 15 seconds.',
                    'New records are bookmarked by EventRecordID, so restarts resume exactly where they stopped.',
                    'Events land in the local SQLite store as real telemetry (never flagged synthetic).',
                    'The detection engine evaluates them within 10 seconds; correlated detections open incidents.',
                    'Retention prunes events older than 14 days and keeps the database under 2 GiB.',
                  ].map((t, i) => (
                    <li key={i} className="flex items-start gap-2 text-[11px] leading-snug text-fg-muted">
                      <span className="mt-px flex h-4 w-4 flex-none items-center justify-center rounded-full bg-panel-2 font-mono text-[9px] text-fg-subtle">{i + 1}</span>
                      {t}
                    </li>
                  ))}
                </ol>
                <div className="mt-3 flex items-center gap-1.5 rounded-lg border border-dashed border-border p-2.5 text-[10px] text-fg-subtle">
                  <Server size={11} className="flex-none" />
                  <Mono className="truncate">{data.dbPath}</Mono>
                </div>
              </div>
            </div>
          </div>
        </>
      )}
      {!IS_DESKTOP && (
        <div className="mt-3 text-center text-[10px] text-fg-subtle">
          This page is part of the desktop app; the lab deployment uses Agent Management instead.
        </div>
      )}
    </div>
  )
}
