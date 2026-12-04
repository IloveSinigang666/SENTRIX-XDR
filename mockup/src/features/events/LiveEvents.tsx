/* Event Explorer on live data (Phase 2): the raw ingest stream from
   Windows agents (Sysmon/Security/System/Application) + synthetic eventgen. */
import { useMemo, useState } from 'react'
import { useQuery, keepPreviousData } from '@tanstack/react-query'
import { Download, Pause, Play, Radio, Search, Star, Trash2, Wifi } from 'lucide-react'
import { liveApi } from '../../lib/liveApi'
import { toCsv } from '../../lib/csv'
import { download } from '../../lib/download'
import { saveText, IS_DESKTOP } from '../../lib/desktop'
import { ago } from '../../lib/time'
import { can } from '../../lib/rbac'
import { useUi } from '../../stores/ui'
import { cn } from '../../lib/cn'
import {
  Button, CopyBtn, Drawer, EmptyState, GenericPill, inputCls, JsonView, Mono, PageHead, StatCard,
} from '../../components/ui'

const PAGE = 100

// Generic WEL types ("security_event" & co) hide which Event ID arrived -
// surface it, e.g. "security_event·5156", when the payload carries one.
function typeLabel(e: { type: string; payload: Record<string, unknown> }): string {
  const eid = e.payload?.eventId
  if (typeof eid === 'number' && /^(security|sysmon|system|app)_event$/.test(e.type)) {
    return `${e.type}·${eid}`
  }
  return e.type
}

const WINDOWS = [
  { value: 'all', label: 'Any time' },
  { value: '15m', label: 'Last 15 minutes' },
  { value: '1h', label: 'Last hour' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
] as const

const WINDOW_MS: Record<string, number> = {
  '15m': 15 * 60_000,
  '1h': 3_600_000,
  '24h': 86_400_000,
  '7d': 7 * 86_400_000,
}

function loadBookmarks(): number[] {
  try {
    const raw = localStorage.getItem('aegis-live-event-bookmarks')
    if (raw) return JSON.parse(raw) as number[]
  } catch { /* ignore */ }
  return []
}

export function LiveEvents() {
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const canPurge = can(session?.role, 'admin')

  const [q, setQ] = useState('')
  const [type, setType] = useState('all')
  const [endpointId, setEndpointId] = useState('all')
  const [windowKey, setWindowKey] = useState<string>('all')
  const [paused, setPaused] = useState(false)
  const [bookmarks, setBookmarks] = useState<number[]>(loadBookmarks)
  const [onlyBookmarked, setOnlyBookmarked] = useState(false)
  const [page, setPage] = useState(0)
  const [openId, setOpenId] = useState<number | null>(null)
  const [purgeOpen, setPurgeOpen] = useState(false)
  const [purgeScope, setPurgeScope] = useState<'all' | 'stale' | 'synthetic'>('stale')
  const [purging, setPurging] = useState(false)

  const { data: eps } = useQuery({
    queryKey: ['live-endpoints-lite'],
    queryFn: () => liveApi.endpoints({ limit: 200 }),
    staleTime: 30_000,
  })

  const { data, isLoading, isError, error, isFetching, refetch } = useQuery({
    queryKey: ['live-events', q, type, endpointId, windowKey, page],
    queryFn: () => liveApi.events({
      q: q || undefined,
      type: type === 'all' ? undefined : type,
      endpointId: endpointId === 'all' ? undefined : endpointId,
      since: windowKey === 'all' ? undefined : new Date(Date.now() - WINDOW_MS[windowKey]).toISOString(),
      limit: PAGE,
      offset: page * PAGE,
    }),
    placeholderData: keepPreviousData,
    refetchInterval: paused ? false : 6000,
    retry: 1,
  })

  const toggleBookmark = (id: number) => {
    setBookmarks((prev) => {
      const next = prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
      try { localStorage.setItem('aegis-live-event-bookmarks', JSON.stringify(next)) } catch { /* ignore */ }
      return next
    })
  }

  const allItems = data?.items ?? []
  const items = onlyBookmarked ? allItems.filter((e) => bookmarks.includes(e.id)) : allItems
  const total = data?.total ?? 0
  const pages = Math.max(1, Math.ceil(total / PAGE))
  const synthetic = items.filter((e) => e.isSynthetic).length

  const types = useMemo(() => {
    const set = new Set<string>()
    for (const e of items) set.add(e.type)
    return [...set].sort()
  }, [items])

  const selected = items.find((e) => e.id === openId) ?? null

  const exportCsv = async () => {
    const rows = items.map((e) => [
      e.ts, e.hostname, e.type, e.label.replace(/[\r\n]+/g, ' '),
      e.isSynthetic ? 'synthetic' : 'real', JSON.stringify(e.payload),
    ])
    const name = `aegis-events-${new Date().toISOString().slice(0, 10)}.csv`
    const csv = toCsv(['ts', 'hostname', 'type', 'label', 'origin', 'payload'], rows)
    if (IS_DESKTOP) {
      // native save dialog through the Tauri shell
      const path = await saveText(name, csv)
      if (path) pushToast('ok', 'Events exported', path)
      return
    }
    download(name, csv, 'text/csv;charset=utf-8')
  }

  const doPurge = async () => {
    setPurging(true)
    try {
      const scope = purgeScope === 'synthetic'
        ? { syntheticOnly: true }
        : purgeScope === 'stale'
          ? { before: new Date(Date.now() - 7 * 86_400_000).toISOString() }
          : {}
      const out = await liveApi.purgeEvents(scope)
      pushToast('ok', 'Events purged', `${out.deleted.toLocaleString()} rows deleted (audit-logged).`)
      setPurgeOpen(false)
      setPage(0)
      void refetch()
    } catch (e) {
      pushToast('err', 'Purge failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setPurging(false)
    }
  }

  return (
    <div>
      <PageHead
        title="Event Explorer"
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> live ingest stream · Windows agent + eventgen · {total.toLocaleString()} events match
          </span>
        }
        actions={
          <div className="flex gap-2">
            <Button size="sm" variant="ghost" onClick={() => setPaused((p) => !p)} title={paused ? 'Resume polling' : 'Pause polling'}>
              {paused ? <Play size={12} /> : <Pause size={12} />} {paused ? 'Resume' : 'Pause'}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => void refetch()} disabled={isFetching}>
              {isFetching ? <Radio size={12} className="animate-pulse" /> : <Radio size={12} />} Live
            </Button>
            <Button size="sm" variant="ghost" onClick={() => void exportCsv()} disabled={items.length === 0}>
              <Download size={12} /> Export page
            </Button>
            {canPurge && (
              <Button size="sm" variant="ghost" onClick={() => setPurgeOpen(true)} title="Delete events (admin)">
                <Trash2 size={12} /> Purge
              </Button>
            )}
          </div>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Matching events" value={total.toLocaleString()} sub="server-side filter" icon={<Wifi size={13} />} />
        <StatCard label="On this page" value={items.length} sub={`${synthetic} synthetic · ${items.length - synthetic} real`} icon={<Radio size={13} />} />
        <StatCard label="Page" value={`${page + 1} / ${pages}`} sub={`${PAGE} rows per page`} icon={<Search size={13} />} />
        <StatCard label="Distinct types" value={types.length} sub="on this page" icon={<Radio size={13} />} />
      </div>

      <div className="mb-2 flex flex-wrap items-center gap-2">
        <div className="relative min-w-[220px] flex-1 md:max-w-[340px]">
          <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle" />
          <input className={inputCls + ' pl-8'} placeholder="Search label or payload…" value={q} onChange={(e) => { setQ(e.target.value); setPage(0) }} />
        </div>
        <select className={inputCls + ' w-[180px]'} value={type} onChange={(e) => { setType(e.target.value); setPage(0) }} aria-label="Event type">
          <option value="all">All types</option>
          {types.map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
        <select className={inputCls + ' w-[210px]'} value={endpointId} onChange={(e) => { setEndpointId(e.target.value); setPage(0) }} aria-label="Endpoint">
          <option value="all">All endpoints</option>
          {(eps?.items ?? []).map((e) => <option key={e.id} value={e.id}>{e.hostname}</option>)}
        </select>
        <select className={inputCls + ' w-[165px]'} value={windowKey} onChange={(e) => { setWindowKey(e.target.value); setPage(0) }} aria-label="Time window">
          {WINDOWS.map((w) => <option key={w.value} value={w.value}>{w.label}</option>)}
        </select>
        <button
          onClick={() => setOnlyBookmarked((v) => !v)}
          className={cn('flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-semibold', onlyBookmarked ? 'border-warn/50 bg-warn/10 text-warn' : 'border-border text-fg-muted hover:text-fg')}
        >
          <Star size={11} fill={onlyBookmarked ? 'currentColor' : 'none'} /> Bookmarked ({bookmarks.length})
        </button>
        <span className="ml-auto text-[11px] text-fg-subtle">{paused ? 'paused' : isFetching ? 'refreshing…' : 'polling every 6s'}</span>
      </div>

      {isLoading && <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Loading events…</div>}
      {isError && (
        <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">
          Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.
        </div>
      )}

      {!isLoading && !isError && (
        <div className="overflow-hidden rounded-xl border border-border bg-panel">
          {items.length === 0 ? (
            <EmptyState title="No events match" sub="Adjust the filters, or run the agent / eventgen to produce telemetry." icon={<Radio size={18} />} />
          ) : (
            <div className="max-h-[600px] overflow-y-auto">
              <table className="w-full border-collapse">
                <thead className="sticky top-0 bg-panel">
                  <tr>
                    {['Time', 'Host', 'Type', 'Detail', 'Origin', ''].map((h) => (
                      <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {items.map((e) => (
                    <tr
                      key={e.id}
                      onClick={() => setOpenId(e.id)}
                      className={cn('cursor-pointer border-b border-border/60 last:border-0 hover:bg-panel-2', openId === e.id && 'bg-accent-soft')}
                    >
                      <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[10.5px] text-fg-muted">{ago(new Date(e.ts).getTime())}</td>
                      <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[11px] text-fg">{e.hostname}</td>
                      <td className="whitespace-nowrap px-2.5 py-1.5"><Mono className="text-[10.5px] text-fg-muted">{typeLabel(e)}</Mono></td>
                      <td className="max-w-[420px] truncate px-2.5 py-1.5 text-[11.5px] text-fg-muted">{e.label}</td>
                      <td className="whitespace-nowrap px-2.5 py-1.5">
                        <GenericPill className={e.isSynthetic ? 'pill-progress' : 'pill-resolved'}>{e.isSynthetic ? 'SIM' : 'agent'}</GenericPill>
                      </td>
                      <td className="px-1.5 py-1.5">
                        <button
                          aria-label={bookmarks.includes(e.id) ? 'Remove bookmark' : 'Bookmark event'}
                          onClick={(ev) => { ev.stopPropagation(); toggleBookmark(e.id) }}
                          className={cn('rounded p-0.5', bookmarks.includes(e.id) ? 'text-warn' : 'text-fg-subtle hover:text-fg')}
                        >
                          <Star size={11} fill={bookmarks.includes(e.id) ? 'currentColor' : 'none'} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="flex items-center justify-between border-t border-border px-3 py-2">
            <Button size="sm" variant="ghost" disabled={page === 0} onClick={() => setPage((p) => Math.max(0, p - 1))}>← Prev</Button>
            <span className="text-[10.5px] text-fg-subtle">page {page + 1} of {pages}</span>
            <Button size="sm" variant="ghost" disabled={page + 1 >= pages} onClick={() => setPage((p) => p + 1)}>Next →</Button>
          </div>
        </div>
      )}

      <Drawer
        open={!!selected}
        onClose={() => setOpenId(null)}
        width="820px"
        title={selected ? (
          <div className="flex items-center gap-2">
            <Mono className="text-[10.5px] text-fg-subtle">evt-{selected.id}</Mono>
            <Mono className="text-[12px] font-semibold">{typeLabel(selected)}</Mono>
            <GenericPill className={selected.isSynthetic ? 'pill-progress' : 'pill-resolved'}>{selected.isSynthetic ? 'synthetic' : 'agent'}</GenericPill>
          </div>
        ) : null}
        footer={selected ? (
          <div className="flex items-center justify-between">
            <CopyBtn text={JSON.stringify(selected.payload, null, 2)} label="Copy payload" />
            <span className="font-mono text-[10px] text-fg-subtle">{new Date(selected.ts).toISOString()}</span>
          </div>
        ) : null}
      >
        {selected && (
          <div>
            <div className="text-[12.5px] font-semibold leading-snug text-fg">{selected.label}</div>
            <div className="mt-1 font-mono text-[10.5px] text-fg-subtle">{selected.hostname} · {new Date(selected.ts).toISOString()}</div>
            <div className="mt-3">
              <JsonView value={selected.payload} className="max-h-[75vh]" wrap />
            </div>
          </div>
        )}
      </Drawer>

      <Drawer
        open={purgeOpen}
        onClose={() => !purging && setPurgeOpen(false)}
        width="440px"
        title={<span className="text-[13px] font-semibold">Purge events</span>}
      >
        <div className="space-y-3 text-[12px] text-fg-muted">
          <div className="rounded-lg border border-warn/40 bg-warn/10 p-3 text-[11.5px] text-fg">
            Deletes telemetry permanently. Detections keep their evidence copies, but the
            process graph and report history rebuild from events - purging everything
            empties them until the next agent cycle.
          </div>
          <div className="space-y-1.5">
            {([
              ['stale', 'Older than 7 days', 'keeps the recent live window'],
              ['synthetic', 'Synthetic only', 'eventgen lab data (is_synthetic)'],
              ['all', 'Everything', `${total.toLocaleString()} matching rows`],
            ] as const).map(([value, label, sub]) => (
              <label
                key={value}
                className={cn(
                  'flex cursor-pointer items-start gap-2 rounded-lg border p-2.5',
                  purgeScope === value ? 'border-accent bg-accent-soft' : 'border-border hover:bg-panel-2',
                )}
              >
                <input
                  type="radio"
                  name="purge-scope"
                  className="mt-0.5"
                  checked={purgeScope === value}
                  onChange={() => setPurgeScope(value)}
                />
                <span>
                  <span className="block text-[12px] font-semibold text-fg">{label}</span>
                  <span className="block text-[10.5px] text-fg-subtle">{sub}</span>
                </span>
              </label>
            ))}
          </div>
          <div className="flex justify-end gap-2 pt-1">
            <Button size="sm" variant="ghost" onClick={() => setPurgeOpen(false)} disabled={purging}>Cancel</Button>
            <Button size="sm" variant="danger" onClick={() => void doPurge()} disabled={purging}>
              <Trash2 size={12} /> {purging ? 'Purging…' : 'Delete events'}
            </Button>
          </div>
        </div>
      </Drawer>
    </div>
  )
}
