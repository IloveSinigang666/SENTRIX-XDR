import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Bookmark, Download, Pause, Play, Search, Trash2 } from 'lucide-react'
import { useData } from '../../stores/data'
import { LiveEvents } from './LiveEvents'
import { useUi } from '../../stores/ui'
import { DataTable, type Column } from '../../components/DataTable'
import {
  Badge, Button, CopyBtn, Drawer, EmptyState, inputCls, JsonView, KV, Mono, PageHead,
  Select, SectionTitle,
} from '../../components/ui'
import { EVENT_TYPES, EVENT_TYPE_CLASS } from '../../mock/constants'
import type { EdrEvent, SavedSearch } from '../../mock/types'
import { ago, fmtTime, iso } from '../../lib/time'
import { cn } from '../../lib/cn'
import { toCsv } from '../../lib/csv'
import { download } from '../../lib/download'

const WINDOWS: { id: string; label: string; ms: number }[] = [
  { id: '15m', label: 'Last 15 minutes', ms: 15 * 60_000 },
  { id: '1h', label: 'Last hour', ms: 3_600_000 },
  { id: '24h', label: 'Last 24 hours', ms: 86_400_000 },
  { id: '7d', label: 'Last 7 days', ms: 7 * 86_400_000 },
]

export function EventExplorer() {
  const navigate = useNavigate()
  const events = useData((s) => s.events)
  const endpoints = useData((s) => s.endpoints)
  const savedSearches = useData((s) => s.savedSearches)
  const addSavedSearch = useData((s) => s.addSavedSearch)
  const deleteSavedSearch = useData((s) => s.deleteSavedSearch)
  const auditAction = useData((s) => s.auditAction)
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)

  const [q, setQ] = useState('')
  const [type, setType] = useState('all')
  const [ep, setEp] = useState('all')
  const [win, setWin] = useState('24h')
  const [paused, setPaused] = useState(false)
  const [frozenAt, setFrozenAt] = useState<number | null>(null)
  const [selected, setSelected] = useState<EdrEvent | null>(null)
  const [saveOpen, setSaveOpen] = useState(false)
  const [saveName, setSaveName] = useState('')

  const windowMs = WINDOWS.find((w) => w.id === win)?.ms ?? 86_400_000

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase()
    const cutoff = Date.now() - windowMs
    return events.filter((e) => {
      if (frozenAt && e.ts > frozenAt) return false
      if (e.ts < cutoff) return false
      if (type !== 'all' && e.type !== type) return false
      if (ep !== 'all' && e.endpointId !== ep) return false
      if (!needle) return true
      return (
        `${e.id} ${e.type} ${e.endpointId} ${e.summary}`.toLowerCase().includes(needle) ||
        JSON.stringify(e.payload).toLowerCase().includes(needle)
      )
    })
  }, [events, q, type, ep, win, windowMs, frozenAt])

  const source = useUi((s) => s.session?.source)
  /* Live API session (Phase 2): real ingest stream instead of mock events. */
  if (source === 'live') return <LiveEvents />

  const actor = session?.name ?? 'demo'

  const exportCsv = () => {
    const rows = filtered.map((e) => [
      e.id, new Date(e.ts).toISOString(), e.type, e.endpointId, e.summary, JSON.stringify(e.payload), String(e.sim),
    ])
    download(
      `aegis-events-${new Date().toISOString().slice(0, 10)}.csv`,
      toCsv(['id', 'timestamp', 'type', 'endpoint', 'summary', 'payload', 'simulated'], rows),
      'text/csv;charset=utf-8',
    )
    auditAction('EXPORT_EVENTS', `csv · ${rows.length} rows`, actor)
    pushToast('ok', 'Events exported', `${rows.length} rows written to CSV`)
  }

  const applySaved = (s: SavedSearch) => {
    setQ(s.q)
    setType(s.type || 'all')
    setEp(s.ep || 'all')
    const match = WINDOWS.find((w) => Math.abs(w.ms - s.windowMs) < 60_000)
    setWin(match?.id ?? '7d')
    pushToast('info', 'Saved search applied', s.name)
  }

  const togglePause = () => {
    if (paused) {
      setPaused(false)
      setFrozenAt(null)
      pushToast('info', 'Live tail resumed', 'Showing new simulated events again')
    } else {
      setPaused(true)
      setFrozenAt(Date.now())
      pushToast('info', 'View paused', 'New events are still ingested but hidden from this view')
    }
  }

  const cols: Column<EdrEvent>[] = [
    { key: 'ts', header: 'Time', sortValue: (e) => e.ts, render: (e) => <Mono className="whitespace-nowrap text-[10.5px] text-fg-muted">{fmtTime(e.ts)}</Mono> },
    {
      key: 'type', header: 'Event type', sortValue: (e) => e.type,
      render: (e) => <Badge className={cn(EVENT_TYPE_CLASS[e.type], 'justify-center font-mono text-[9px] normal-case tracking-normal')}>{e.type}</Badge>,
    },
    {
      key: 'ep', header: 'Endpoint', sortValue: (e) => e.endpointId,
      render: (e) => {
        const endpoint = endpoints.find((x) => x.id === e.endpointId)
        return <span className="whitespace-nowrap font-mono text-[10.5px] text-fg-muted">{endpoint?.hostname ?? e.endpointId}</span>
      },
    },
    {
      key: 'summary', header: 'Summary',
      render: (e) => (
        <div className="flex min-w-0 items-center gap-1.5">
          {e.sim && <span className="rounded bg-accent-soft px-1 text-[8.5px] font-bold uppercase tracking-wide text-accent">sim</span>}
          <span className="truncate font-mono text-[11px] text-fg">{e.summary}</span>
        </div>
      ),
    },
    { key: 'id', header: 'Event ID', sortValue: (e) => e.id, render: (e) => <Mono className="text-[10px] text-fg-subtle">{e.id}</Mono> },
  ]

  return (
    <div>
      <PageHead
        title="Event Explorer"
        sub={`${events.length} retained telemetry events · synthetic Windows-introspection schema (SIM)`}
        actions={
          <div className="flex items-center gap-2">
            <Button size="sm" variant="ghost" onClick={togglePause}>
              {paused ? <Play size={12} /> : <Pause size={12} />} {paused ? 'Resume live tail' : 'Pause view'}
            </Button>
            <Button size="sm" variant="ghost" onClick={exportCsv}><Download size={12} /> Export CSV</Button>
          </div>
        }
      />

      <div className="mb-3 rounded-xl border border-border bg-panel p-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[240px] flex-1 md:max-w-[360px]">
            <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle" />
            <input className={inputCls + ' pl-8'} placeholder="Search summary, payload, event ID… (e.g. rsash, 185.220)" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <Select ariaLabel="Event type" value={type} onChange={setType} options={[{ value: 'all', label: 'All event types' }, ...EVENT_TYPES.map((t) => ({ value: t, label: t }))]} />
          <Select ariaLabel="Endpoint" value={ep} onChange={setEp} options={[{ value: 'all', label: 'All endpoints' }, ...endpoints.map((e) => ({ value: e.id, label: e.hostname }))]} />
          <Select ariaLabel="Window" value={win} onChange={setWin} options={WINDOWS.map((w) => ({ value: w.id, label: w.label }))} />
          <Button size="sm" variant="ghost" onClick={() => setSaveOpen(true)}><Bookmark size={12} /> Save search</Button>
          <span className="ml-auto flex items-center gap-2 text-[11px] text-fg-subtle">
            {paused ? (
              <><span className="h-1.5 w-1.5 rounded-full bg-warn" /> paused at {frozenAt ? fmtTime(frozenAt) : '—'}</>
            ) : (
              <><span className="pulse-dot h-1.5 w-1.5 rounded-full bg-ok" /> live tail</>
            )}
            <span className="font-mono text-fg-muted">{filtered.length}</span> results
          </span>
        </div>

        <div className="mt-2 flex flex-wrap items-center gap-1.5 border-t border-border/60 pt-2">
          <span className="mr-1 text-[10px] font-bold uppercase tracking-wider text-fg-subtle">Saved</span>
          {savedSearches.length === 0 && <span className="text-[10.5px] text-fg-subtle">No saved searches yet.</span>}
          {savedSearches.map((s) => (
            <span key={s.id} className="inline-flex items-center gap-1 rounded-full border border-border bg-panel-2 py-0.5 pl-2 pr-1 text-[10.5px]">
              <button onClick={() => applySaved(s)} className="font-semibold text-fg-muted hover:text-accent">{s.name}</button>
              <button onClick={() => deleteSavedSearch(s.id)} className="rounded-full p-0.5 text-fg-subtle hover:bg-err/10 hover:text-err" title="Delete saved search"><Trash2 size={9} /></button>
            </span>
          ))}
        </div>
      </div>

      <div className="rounded-xl border border-border bg-panel p-1.5">
        <DataTable
          columns={cols}
          rows={filtered}
          rowKey={(e) => e.id}
          onRowClick={(e) => setSelected(e)}
          initialSortKey="ts"
          maxHeightClass="max-h-[600px]"
          emptyText="No events match the filters in this time window."
        />
      </div>

      <div className="mt-2 flex items-center justify-between text-[10.5px] text-fg-subtle">
        <span>Rows update as the simulated ingest appends new events every ~6 seconds.</span>
        <span>Times shown in local timezone</span>
      </div>

      <Drawer
        open={!!selected}
        onClose={() => setSelected(null)}
        width="620px"
        title={
          selected ? (
            <div>
              <div className="flex items-center gap-1.5">
                <Badge className={cn(EVENT_TYPE_CLASS[selected.type], 'font-mono text-[9px] normal-case tracking-normal')}>{selected.type}</Badge>
                <Mono className="text-[11px] text-fg-subtle">{selected.id}</Mono>
              </div>
              <div className="mt-1 truncate font-mono text-[12px] font-semibold">{selected.summary}</div>
            </div>
          ) : null
        }
        footer={
          selected ? (
            <div className="flex items-center justify-between">
              <CopyBtn text={selected.id} label="Copy event ID" />
              <div className="flex gap-2">
                <Button size="sm" variant="ghost" onClick={() => navigate(`/endpoints/${selected.endpointId}`)}>Open endpoint</Button>
                <Button size="sm" variant="ghost" onClick={() => navigate('/detections')}>Detection Center</Button>
              </div>
            </div>
          ) : null
        }
      >
        {selected && (
          <div>
            <KV
              rows={[
                { k: 'Event ID', v: selected.id, mono: true },
                { k: 'Timestamp', v: iso(selected.ts), mono: true },
                { k: 'Relative', v: ago(selected.ts) },
                { k: 'Type', v: selected.type, mono: true },
                { k: 'Endpoint', v: endpoints.find((e) => e.id === selected.endpointId)?.hostname ?? selected.endpointId },
                { k: 'Source', v: selected.sim ? 'Live simulation tick' : 'Seeded historical stream' },
              ]}
            />
            <div className="mt-4">
              <SectionTitle right={<CopyBtn text={JSON.stringify(selected.payload, null, 2)} label="Copy JSON" />}>Payload</SectionTitle>
              <JsonView value={selected.payload} />
            </div>
            <div className="mt-4 rounded-lg border border-dashed border-border p-2.5 text-[10.5px] leading-snug text-fg-subtle">
              Schema note: fields mirror a normalized EDR event envelope (Windows Event Log + Sysmon + agent telemetry). Real API would add enrichment, tenant and ingest metadata.
            </div>
          </div>
        )}
      </Drawer>

      <Drawer
        open={saveOpen}
        onClose={() => setSaveOpen(false)}
        width="420px"
        title={<span className="text-[13px] font-bold">Save current search</span>}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setSaveOpen(false)}>Cancel</Button>
            <Button
              variant="primary"
              disabled={!saveName.trim()}
              onClick={() => {
                addSavedSearch(saveName.trim(), q, type === 'all' ? '' : type, ep === 'all' ? '' : ep, windowMs, actor)
                setSaveOpen(false)
                setSaveName('')
              }}
            >
              Save search
            </Button>
          </div>
        }
      >
        <label className="block">
          <span className="mb-1 block text-[11.5px] font-semibold text-fg-muted">Name</span>
          <input className={inputCls} autoFocus placeholder="e.g. Beacon destination hunt" value={saveName} onChange={(e) => setSaveName(e.target.value)} />
        </label>
        <div className="mt-3 rounded-lg border border-border bg-bg p-2.5 text-[11px] text-fg-muted">
          <div><span className="text-fg-subtle">Query:</span> <span className="font-mono">{q || '(empty)'}</span></div>
          <div><span className="text-fg-subtle">Type:</span> {type === 'all' ? 'any' : type}</div>
          <div><span className="text-fg-subtle">Endpoint:</span> {ep === 'all' ? 'all' : ep}</div>
          <div><span className="text-fg-subtle">Window:</span> {WINDOWS.find((w) => w.id === win)?.label}</div>
        </div>
        {savedSearches.length >= 2 && (
          <div className="mt-2 text-[10px] text-fg-subtle">Saved searches appear as quick chips above the results table.</div>
        )}
        {savedSearches.length === 0 && <EmptyState title="No saved searches" sub="Save this one to reuse it later." icon={<Bookmark size={16} />} />}
      </Drawer>
    </div>
  )
}
