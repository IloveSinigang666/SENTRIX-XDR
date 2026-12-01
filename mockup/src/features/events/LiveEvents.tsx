/* Event Explorer on live data (Phase 2): the raw ingest stream from
   Windows agents (Sysmon/Security/System/Application) + synthetic eventgen. */
import { useMemo, useState } from 'react'
import { useQuery, keepPreviousData } from '@tanstack/react-query'
import { Download, Radio, Search, Wifi } from 'lucide-react'
import { liveApi } from '../../lib/liveApi'
import { toCsv } from '../../lib/csv'
import { download } from '../../lib/download'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import {
  Button, CopyBtn, Drawer, EmptyState, GenericPill, inputCls, JsonView, Mono, PageHead, StatCard,
} from '../../components/ui'

const PAGE = 100

export function LiveEvents() {
  const [q, setQ] = useState('')
  const [type, setType] = useState('all')
  const [endpointId, setEndpointId] = useState('all')
  const [page, setPage] = useState(0)
  const [openId, setOpenId] = useState<number | null>(null)

  const { data: eps } = useQuery({
    queryKey: ['live-endpoints-lite'],
    queryFn: () => liveApi.endpoints({ limit: 200 }),
    staleTime: 30_000,
  })

  const { data, isLoading, isError, error, isFetching, refetch } = useQuery({
    queryKey: ['live-events', q, type, endpointId, page],
    queryFn: () => liveApi.events({
      q: q || undefined,
      type: type === 'all' ? undefined : type,
      endpointId: endpointId === 'all' ? undefined : endpointId,
      limit: PAGE,
      offset: page * PAGE,
    }),
    placeholderData: keepPreviousData,
    refetchInterval: 6000,
    retry: 1,
  })

  const items = data?.items ?? []
  const total = data?.total ?? 0
  const pages = Math.max(1, Math.ceil(total / PAGE))
  const synthetic = items.filter((e) => e.isSynthetic).length

  const types = useMemo(() => {
    const set = new Set<string>()
    for (const e of items) set.add(e.type)
    return [...set].sort()
  }, [items])

  const selected = items.find((e) => e.id === openId) ?? null

  const exportCsv = () => {
    const rows = items.map((e) => [
      e.ts, e.hostname, e.type, e.label.replace(/[\r\n]+/g, ' '),
      e.isSynthetic ? 'synthetic' : 'real', JSON.stringify(e.payload),
    ])
    download(`aegis-events-${new Date().toISOString().slice(0, 10)}.csv`,
      toCsv(['ts', 'hostname', 'type', 'label', 'origin', 'payload'], rows),
      'text/csv;charset=utf-8')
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
            <Button size="sm" variant="ghost" onClick={() => void refetch()} disabled={isFetching}>
              {isFetching ? <Radio size={12} className="animate-pulse" /> : <Radio size={12} />} Live
            </Button>
            <Button size="sm" variant="ghost" onClick={exportCsv} disabled={items.length === 0}>
              <Download size={12} /> Export page
            </Button>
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
        <span className="ml-auto text-[11px] text-fg-subtle">{isFetching ? 'refreshing…' : 'polling every 6s'}</span>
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
                    {['Time', 'Host', 'Type', 'Detail', 'Origin'].map((h) => (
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
                      <td className="whitespace-nowrap px-2.5 py-1.5"><Mono className="text-[10.5px] text-fg-muted">{e.type}</Mono></td>
                      <td className="max-w-[420px] truncate px-2.5 py-1.5 text-[11.5px] text-fg-muted">{e.label}</td>
                      <td className="whitespace-nowrap px-2.5 py-1.5">
                        <GenericPill className={e.isSynthetic ? 'pill-progress' : 'pill-resolved'}>{e.isSynthetic ? 'SIM' : 'agent'}</GenericPill>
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
        width="560px"
        title={selected ? (
          <div className="flex items-center gap-2">
            <Mono className="text-[10.5px] text-fg-subtle">evt-{selected.id}</Mono>
            <Mono className="text-[12px] font-semibold">{selected.type}</Mono>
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
              <JsonView value={selected.payload} />
            </div>
          </div>
        )}
      </Drawer>
    </div>
  )
}
