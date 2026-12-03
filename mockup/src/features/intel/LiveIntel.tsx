/* Threat Intelligence on live data: the real IOC table, real provider
   configuration (env-keyed), MITRE coverage derived from live rules, and an
   enrichment lookup. Observations in the detail drawer query the real event
   and detection stores. */
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  ArrowRight, CheckCircle2, Database, Download, Globe, HelpCircle, Plus, RefreshCw, Search,
  ShieldAlert, Upload, XCircle, Zap,
} from 'lucide-react'
import { liveApi, type IocProvider, type LiveIoc } from '../../lib/liveApi'
import { useUi } from '../../stores/ui'
import { can } from '../../lib/rbac'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import { download } from '../../lib/download'
import { toCsv } from '../../lib/csv'
import {
  Button, CopyBtn, Drawer, EmptyState, Field, GenericPill, inputCls, KV, Modal, Mono, PageHead,
  Progress, SectionTitle, Select, SevBadge, StatCard, Tabs,
} from '../../components/ui'

const VERDICT_CLASS: Record<string, string> = {
  malicious: 'sev-critical',
  suspicious: 'sev-medium',
  clean: 'sev-low',
  unknown: 'pill-fp',
}

type EnrichResult = {
  value: string
  type: string
  verdict: string
  confidence: number
  sources: string[]
  context: string
  simulated: boolean
}

/* Parse pasted bulk content: one indicator per line, or CSV with the value in
   the first column. Quotes and header rows are tolerated. */
function parseBulk(text: string): string[] {
  const out: string[] = []
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim()
    if (!line || /^(value|indicator)$/i.test(line)) continue
    const first = line.includes(',') ? line.split(',')[0].trim() : line
    if (first && !out.includes(first)) out.push(first)
  }
  return out
}

export function LiveIntel() {
  const navigate = useNavigate()
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const canWrite = can(session?.role, 'write')
  const isAdmin = session?.role === 'admin'

  const [tab, setTab] = useState('indicators')
  const [q, setQ] = useState('')
  const [verdict, setVerdict] = useState('all')
  const [type, setType] = useState('all')
  const [selected, setSelected] = useState<LiveIoc | null>(null)
  const [addOpen, setAddOpen] = useState(false)
  const [newValue, setNewValue] = useState('')
  const [importOpen, setImportOpen] = useState(false)
  const [bulkText, setBulkText] = useState('')
  const [importing, setImporting] = useState(false)
  const [lookup, setLookup] = useState('')
  const [looking, setLooking] = useState(false)
  const [result, setResult] = useState<EnrichResult | null>(null)

  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['live-iocs'],
    queryFn: liveApi.iocs,
    retry: 1,
  })

  // self-healing: boot-time pipe races must recover without a page revisit
  const { data: providers, error: providersErr } = useQuery({
    queryKey: ['live-ioc-providers'],
    queryFn: liveApi.iocProviders,
    retry: 2,
    refetchInterval: 30_000,
    enabled: isAdmin,
  })

  const { data: rules } = useQuery({
    queryKey: ['live-ioc-rules'],
    queryFn: liveApi.rules,
    retry: 1,
  })

  const iocs = data?.items ?? []
  const malicious = iocs.filter((i) => i.verdict === 'malicious').length
  const suspicious = iocs.filter((i) => i.verdict === 'suspicious').length

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return iocs.filter((i) => {
      if (verdict !== 'all' && i.verdict !== verdict) return false
      if (type !== 'all' && i.type !== type) return false
      if (!needle) return true
      return `${i.value} ${i.context} ${i.source}`.toLowerCase().includes(needle)
    })
  }, [iocs, q, verdict, type])

  /* Real coverage: group live rules by their ATT&CK technique field. */
  const coverage = useMemo(() => {
    const map = new Map<string, { total: number; enabled: number; names: string[] }>()
    for (const r of rules?.items ?? []) {
      const id = (r.mitre || 'unmapped').trim()
      const cur = map.get(id) ?? { total: 0, enabled: 0, names: [] }
      cur.total++
      if (r.enabled) cur.enabled++
      cur.names.push(r.name)
      map.set(id, cur)
    }
    return [...map.entries()].sort((a, b) => b[1].total - a[1].total)
  }, [rules])

  const runLookup = async () => {
    if (!lookup.trim()) return
    setLooking(true)
    setResult(null)
    try {
      const res = await liveApi.enrich(lookup.trim())
      setResult(res)
    } catch (e) {
      pushToast('err', 'Enrich failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setLooking(false)
    }
  }

  const addIoc = async (value: string) => {
    try {
      await liveApi.addIoc(value)
      pushToast('ok', 'IOC added', `${value} stored in the live feed`)
      await refetch()
    } catch (e) {
      pushToast('err', 'Add failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const addFromDrawer = async () => {
    if (!newValue.trim()) return
    await addIoc(newValue.trim())
    setNewValue('')
    setAddOpen(false)
    setTab('indicators')
  }

  const bulkImport = async () => {
    const values = parseBulk(bulkText)
    if (values.length === 0) return
    setImporting(true)
    let ok = 0
    let fail = 0
    for (const v of values) {
      try {
        await liveApi.addIoc(v)
        ok++
      } catch {
        fail++
      }
    }
    setImporting(false)
    pushToast(
      fail > 0 ? 'err' : 'ok',
      'Bulk import finished',
      `${ok} indicator${ok === 1 ? '' : 's'} added${fail ? `, ${fail} failed` : ''} (duplicates refresh last_seen)`,
    )
    setBulkText('')
    setImportOpen(false)
    await refetch()
  }

  const exportCsv = () => {
    const rows = filtered.map((i) => [
      i.value, i.type, i.verdict, String(i.confidence), i.source, i.context, i.firstSeen,
    ])
    download(
      `aegis-iocs-${new Date().toISOString().slice(0, 10)}.csv`,
      toCsv(['value', 'type', 'verdict', 'confidence', 'source', 'context', 'firstSeen'], rows),
      'text/csv;charset=utf-8',
    )
    pushToast('ok', 'IOC export ready', `${rows.length} indicators written to CSV`)
  }

  return (
    <div>
      <PageHead
        title="Threat Intelligence"
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> live IOC table · env-keyed providers · observations from real telemetry
          </span>
        }
        actions={
          <div className="flex gap-2">
            <Button size="sm" variant="ghost" onClick={exportCsv} disabled={filtered.length === 0}>
              <Download size={12} /> Export
            </Button>
            <Button size="sm" variant="ghost" disabled={!canWrite} onClick={() => setImportOpen(true)}>
              <Upload size={12} /> Bulk import
            </Button>
            <Button size="sm" variant="ghost" onClick={() => void refetch()} disabled={isFetching}>
              <RefreshCw size={12} className={isFetching ? 'animate-spin' : ''} /> Refresh
            </Button>
            <Button size="sm" variant="primary" disabled={!canWrite} onClick={() => setAddOpen(true)} title={!canWrite ? 'Requires analyst or admin' : undefined}>
              <Plus size={12} /> Add indicator
            </Button>
          </div>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="IOCs in feed" value={iocs.length} sub="live iocs table" icon={<ShieldAlert size={13} />} />
        <StatCard label="Malicious" value={malicious} sub="high confidence" icon={<ShieldAlert size={13} />} valueClass={malicious ? 'text-err' : undefined} />
        <StatCard label="Suspicious" value={suspicious} sub="needs analyst validation" icon={<HelpCircle size={13} />} valueClass={suspicious ? 'text-warn' : undefined} />
        <StatCard
          label="Providers keyed"
          value={providers ? `${providers.items.filter((p) => p.enabled).length}/${providers.items.length}` : isAdmin ? '—' : 'admin'}
          sub="env: ABUSEIPDB_API_KEY · OTX_API_KEY · …"
          icon={<Zap size={13} />}
        />
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'indicators', label: 'Indicators', count: iocs.length },
          { id: 'providers', label: 'Feed providers', count: providers?.items.length ?? (isAdmin ? 0 : undefined) },
          { id: 'coverage', label: 'MITRE coverage', count: coverage.length || undefined },
          { id: 'lookup', label: 'Enrichment lookup' },
        ]}
      />

      {tab === 'indicators' && (
        <div className="mt-3">
          <div className="mb-2 flex flex-wrap items-center gap-2">
            <div className="relative min-w-[220px] flex-1 md:max-w-[340px]">
              <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle" />
              <input className={inputCls + ' pl-8'} placeholder="Search indicator, context, source…" value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
            <Select ariaLabel="Verdict" value={verdict} onChange={setVerdict} options={[{ value: 'all', label: 'All verdicts' }, { value: 'malicious', label: 'Malicious' }, { value: 'suspicious', label: 'Suspicious' }, { value: 'clean', label: 'Clean' }]} />
            <Select ariaLabel="Type" value={type} onChange={setType} options={[{ value: 'all', label: 'All types' }, { value: 'ip', label: 'IP address' }, { value: 'domain', label: 'Domain' }, { value: 'url', label: 'URL' }, { value: 'sha256', label: 'SHA-256' }]} />
            <span className="ml-auto text-[11px] text-fg-subtle">{filtered.length} shown</span>
          </div>

          <div className="overflow-hidden rounded-xl border border-border bg-panel">
            {isLoading && <div className="p-8 text-center text-[12px] text-fg-subtle">Loading indicators…</div>}
            {isError && <div className="p-4 text-[12px] text-fg-muted">Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.</div>}
            {!isLoading && !isError && filtered.length === 0 && (
              <div className="p-4"><EmptyState title="No indicators match" sub="Add one, or import a bulk list." icon={<ShieldAlert size={18} />} /></div>
            )}
            {!isLoading && !isError && filtered.length > 0 && (
              <div className="max-h-[520px] overflow-y-auto">
                <table className="w-full border-collapse">
                  <thead className="sticky top-0 bg-panel">
                    <tr>
                      {['Indicator', 'Type', 'Verdict', 'Confidence', 'Source', 'Added'].map((h) => (
                        <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {filtered.map((i) => (
                      <tr key={i.id} onClick={() => setSelected(i)} className="cursor-pointer border-b border-border/60 last:border-0 hover:bg-panel-2">
                        <td className="px-2.5 py-2">
                          <div className="truncate font-mono text-[11.5px]">{i.value}</div>
                          {i.context && <div className="mt-0.5 truncate text-[10px] text-fg-subtle">{i.context}</div>}
                        </td>
                        <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-muted">{i.type}</Mono></td>
                        <td className="px-2.5 py-2"><GenericPill className={cn(VERDICT_CLASS[i.verdict], 'capitalize')}>{i.verdict}</GenericPill></td>
                        <td className="px-2.5 py-2">
                          <span className="flex items-center gap-2">
                            <Progress value={i.confidence} className="!w-12" tone={i.confidence >= 80 ? 'err' : i.confidence >= 60 ? 'warn' : 'accent'} />
                            <Mono className="text-[10px]">{i.confidence}%</Mono>
                          </span>
                        </td>
                        <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-muted">{i.source}</Mono></td>
                        <td className="px-2.5 py-2"><Mono className="text-[9.5px] text-fg-subtle">{ago(new Date(i.firstSeen).getTime())}</Mono></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
          <div className="mt-2 text-[10.5px] text-fg-subtle">Click an indicator to inspect its context and real telemetry observations (event + detection matches).</div>
        </div>
      )}

      {tab === 'providers' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          {isAdmin && providers && providers.items.map((p) => <ProviderCard key={p.envKey} p={p} />)}
          {isAdmin && providers && (
            <div className="col-span-12 flex items-center gap-2 rounded-xl border border-dashed border-border bg-panel p-3 text-[10.5px] text-fg-subtle">
              <Database size={13} className="flex-none" />
              A provider is operational only when its API key is present in the API process environment. Without keys, enrichment falls back to the local IOC feed and responses are flagged SIM.
            </div>
          )}
          {!isAdmin && (
            <div className="col-span-12 rounded-xl border border-border bg-panel p-6 text-center text-[12px] text-fg-subtle">
              Provider configuration is admin-only. <button onClick={() => navigate('/settings')} className="font-semibold text-accent hover:underline">Manage in Settings →</button>
            </div>
          )}
          {isAdmin && providersErr && (
            <div className="col-span-12 rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">Provider query failed: {providersErr instanceof Error ? providersErr.message : 'unknown error'}.</div>
          )}
        </div>
      )}

      {tab === 'coverage' && (
        <div className="mt-3 rounded-xl border border-border bg-panel p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-[12.5px] font-bold">MITRE ATT&CK coverage</div>
              <div className="text-[10.5px] text-fg-subtle">Derived from the mitre field of real detection rules in Postgres</div>
            </div>
            <div className="flex gap-3 text-[10.5px]">
              <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-sm bg-ok" /> enabled</span>
              <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-sm bg-warn" /> disabled only</span>
            </div>
          </div>
          {coverage.length === 0 ? (
            <EmptyState title="No rules mapped yet" sub="Create a rule with an ATT&CK technique in Detection Rules." icon={<Globe size={16} />} />
          ) : (
            <div className="grid gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
              {coverage.map(([id, c]) => (
                <div key={id} className="rounded-lg border border-border bg-bg p-2.5">
                  <div className="flex items-center gap-1.5">
                    <Mono className="text-[9.5px] text-fg-subtle">{id}</Mono>
                    <span className={cn('ml-auto rounded px-1 py-px text-[8.5px] font-bold uppercase', c.enabled > 0 ? 'atk-covered' : 'atk-partial')}>
                      {c.enabled}/{c.total}
                    </span>
                  </div>
                  <div className="mt-1.5 space-y-0.5">
                    {c.names.slice(0, 3).map((n) => <div key={n} className="truncate text-[10.5px] text-fg-muted">{n}</div>)}
                    {c.names.length > 3 && <div className="text-[9.5px] text-fg-subtle">+{c.names.length - 3} more</div>}
                  </div>
                </div>
              ))}
            </div>
          )}
          <div className="mt-3 flex items-center gap-2 rounded-lg border border-dashed border-border p-2.5 text-[10.5px] text-fg-subtle">
            <Zap size={13} className="flex-none" />
            Coverage gaps are candidates for new Sigma rules — use Detection Rules to create and enable them.
          </div>
        </div>
      )}

      {tab === 'lookup' && (
        <div className="grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-6">
            <SectionTitle>Indicator enrichment</SectionTitle>
            <p className="text-[11.5px] leading-relaxed text-fg-muted">
              Look up an IP, domain or SHA-256 against the local IOC table first; keyed providers add real verdict data. Without keys the response is flagged SIM.
            </p>
            <div className="mt-3 flex gap-2">
              <input
                className={inputCls}
                placeholder="185.220.101.47 · cdn-updates-service.net · sha256…"
                value={lookup}
                onChange={(e) => setLookup(e.target.value)}
                onKeyDown={(e) => { if (e.key === 'Enter') void runLookup() }}
              />
              <Button variant="primary" disabled={looking || !lookup.trim()} onClick={() => void runLookup()}>
                {looking ? <RefreshCw size={12} className="animate-spin" /> : <Search size={12} />} Enrich
              </Button>
            </div>
            <div className="mt-4">
              <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-fg-subtle">Try a known indicator</div>
              <div className="flex flex-wrap gap-1.5">
                {iocs.slice(0, 6).map((i) => (
                  <button key={i.value} onClick={() => setLookup(i.value)} className="max-w-full truncate rounded-full border border-border bg-panel-2 px-2 py-0.5 font-mono text-[9.5px] text-fg-muted hover:border-accent hover:text-accent">
                    {i.value}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-6">
            <SectionTitle>Result</SectionTitle>
            {!result && !looking && <EmptyState title="No lookup yet" sub="Submit an indicator to query the local feed + providers." icon={<Search size={18} />} />}
            {looking && (
              <div className="flex items-center gap-2 py-6 text-[11.5px] text-fg-muted">
                <RefreshCw size={14} className="animate-spin text-accent" /> Fanning out to local feed and keyed providers…
              </div>
            )}
            {result && !looking && (
              <div>
                <div className="flex items-center gap-2">
                  {result.verdict === 'clean' ? <CheckCircle2 size={15} className="text-ok" />
                    : result.verdict === 'unknown' ? <HelpCircle size={15} className="text-fg-subtle" />
                    : <XCircle size={15} className={result.verdict === 'malicious' ? 'text-err' : 'text-warn'} />}
                  <span className="break-all font-mono text-[11.5px] font-semibold">{result.value}</span>
                  <GenericPill className={cn(VERDICT_CLASS[result.verdict], 'capitalize', 'ml-auto')}>{result.verdict}</GenericPill>
                </div>
                <div className="mt-2"><Progress value={result.confidence} tone={result.confidence >= 80 ? 'err' : result.confidence >= 40 ? 'warn' : 'accent'} /></div>
                <div className="mt-3">
                  <KV
                    rows={[
                      { k: 'Type', v: result.type, mono: true },
                      { k: 'Confidence', v: `${result.confidence}%` },
                      { k: 'Sources', v: result.sources.length ? result.sources.join(', ') : 'none' },
                      { k: 'Context', v: result.context || '—' },
                    ]}
                  />
                </div>
                <div className="mt-2 flex items-center gap-1.5">
                  <GenericPill className={result.simulated ? 'pill-progress' : 'pill-resolved'}>{result.simulated ? 'local heuristic' : 'live provider data'}</GenericPill>
                  <Button size="sm" variant="ghost" className="ml-auto" onClick={() => navigate('/events')}>
                    Hunt in Event Explorer <ArrowRight size={11} />
                  </Button>
                </div>
                {canWrite && (
                  <Button size="sm" className="mt-3" disabled={iocs.some((i) => i.value === result.value)} onClick={() => void addIoc(result.value)}>
                    <Plus size={11} /> Add to feed
                  </Button>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* IOC detail drawer — observations are real queries */}
      <Drawer
        open={!!selected}
        onClose={() => setSelected(null)}
        width="560px"
        title={selected ? <span className="break-all font-mono text-[12px] font-semibold">{selected.value}</span> : null}
        footer={selected ? (
          <div className="flex items-center justify-between">
            <CopyBtn text={selected.value} label="Copy indicator" />
            <Button size="sm" variant="ghost" onClick={() => navigate('/events')}>Hunt in Event Explorer <ArrowRight size={11} /></Button>
          </div>
        ) : null}
      >
        {selected && <IocDetail ioc={selected} onNavigate={navigate} />}
      </Drawer>

      {/* Add indicator drawer */}
      <Drawer
        open={addOpen}
        onClose={() => setAddOpen(false)}
        width="440px"
        title={<span className="text-[13px] font-bold">Add internal indicator</span>}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setAddOpen(false)}>Cancel</Button>
            <Button variant="primary" disabled={!newValue.trim() || iocs.some((i) => i.value === newValue.trim())} onClick={() => void addFromDrawer()}>
              Add indicator
            </Button>
          </div>
        }
      >
        <Field label="Indicator value">
          <input className={inputCls} autoFocus placeholder="IP, domain, URL or SHA-256" value={newValue} onChange={(e) => setNewValue(e.target.value)} />
        </Field>
        <div className="text-[10.5px] text-fg-subtle">
          The type is inferred server-side. New internal indicators are stored with verdict <Mono>suspicious</Mono> at 50% confidence until an analyst validates them.
        </div>
        {iocs.some((i) => i.value === newValue.trim()) && <div className="mt-2 rounded-md bg-err/10 px-2 py-1 text-[10.5px] text-err">This indicator already exists in the feed.</div>}
      </Drawer>

      {/* Bulk import modal */}
      <Modal open={importOpen} onClose={() => setImportOpen(false)} title="Bulk import indicators">
        <Field label="Indicators" hint="One per line, or CSV with the value in the first column. Duplicates refresh last_seen instead of failing.">
          <textarea
            className="h-40 w-full resize-y rounded-lg border border-border bg-bg p-2.5 font-mono text-[11px] leading-relaxed text-fg outline-none focus:border-accent"
            placeholder={'185.220.101.47\ncdn-updates-service.net,bulletproof host\n<sha256>'}
            value={bulkText}
            onChange={(e) => setBulkText(e.target.value)}
          />
        </Field>
        <div className="text-[10.5px] text-fg-subtle">{parseBulk(bulkText).length} unique value(s) detected.</div>
        <div className="mt-3 flex justify-end gap-2">
          <Button variant="ghost" onClick={() => setImportOpen(false)}>Cancel</Button>
          <Button variant="primary" disabled={!parseBulk(bulkText).length || importing || !canWrite} onClick={() => void bulkImport()}>
            <Upload size={12} /> {importing ? 'Importing…' : 'Import into feed'}
          </Button>
        </div>
      </Modal>
    </div>
  )
}

function ProviderCard({ p }: { p: IocProvider }) {
  return (
    <div className="col-span-12 rounded-xl border border-border bg-panel p-4 md:col-span-6">
      <div className="flex items-start gap-2.5">
        <span className={cn('flex h-9 w-9 flex-none items-center justify-center rounded-lg text-[11px] font-bold', p.enabled ? 'bg-ok/15 text-ok' : 'bg-panel-2 text-fg-subtle')}>
          {p.name.slice(0, 2).toUpperCase()}
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span className="truncate text-[13px] font-bold">{p.name}</span>
            <GenericPill className={p.enabled ? 'pill-resolved' : 'pill-progress'}>{p.enabled ? 'keyed · operational' : 'no key · SIM fallback'}</GenericPill>
          </div>
          <div className="text-[10.5px] text-fg-subtle">{p.kind} enrichment</div>
        </div>
      </div>
      <div className="mt-3 grid grid-cols-2 gap-2 text-[10.5px]">
        <div><div className="text-fg-subtle">Environment key</div><Mono className="text-fg-muted">{p.envKey}</Mono></div>
        <div><div className="text-fg-subtle">Status</div><div className={p.enabled ? 'text-ok' : 'text-warn'}>{p.enabled ? 'real provider calls enabled' : 'disabled — enrich flags SIM'}</div></div>
      </div>
    </div>
  )
}

/* Real observations: events whose label/payload contains the indicator
   (server-side ILIKE) plus detections whose evidence mentions it. */
function IocDetail({ ioc, onNavigate }: { ioc: LiveIoc; onNavigate: (path: string) => void }) {
  const [obsTab, setObsTab] = useState<'events' | 'detections'>('events')

  const { data: evData, isLoading: evLoading } = useQuery({
    queryKey: ['live-ioc-events', ioc.value],
    queryFn: () => liveApi.events({ q: ioc.value, limit: 50 }),
    retry: 1,
  })
  const { data: detData, isLoading: detLoading } = useQuery({
    queryKey: ['live-ioc-detections', ioc.value],
    queryFn: () => liveApi.detections({ limit: 200 }),
    retry: 1,
  })

  const needle = ioc.value.toLowerCase()
  const detMatches = (detData?.items ?? []).filter((d) => {
    if (d.title.toLowerCase().includes(needle)) return true
    try { return JSON.stringify(d.evidence ?? {}).toLowerCase().includes(needle) } catch { return false }
  })

  const events = evData?.items ?? []
  const detections = detMatches

  return (
    <div>
      <div className="flex items-center gap-2">
        <GenericPill className={cn(VERDICT_CLASS[ioc.verdict], 'capitalize')}>{ioc.verdict}</GenericPill>
        <Mono className="text-[10.5px] text-fg-subtle">{ioc.type}</Mono>
        <span className="ml-auto font-mono text-[11px] font-semibold">{ioc.confidence}%</span>
      </div>
      <Progress value={ioc.confidence} className="mt-2" tone={ioc.confidence >= 80 ? 'err' : ioc.confidence >= 60 ? 'warn' : 'accent'} />
      <div className="mt-4">
        <KV
          rows={[
            { k: 'Context', v: ioc.context || '—' },
            { k: 'Source', v: ioc.source, mono: true },
            { k: 'First seen', v: ioc.firstSeen, mono: true },
          ]}
        />
      </div>

      <div className="mt-4">
        <div className="mb-1.5 text-[10px] font-bold uppercase tracking-wider text-fg-subtle">Local observations (real queries)</div>
        <div className="mb-2 flex gap-1.5">
          <button onClick={() => setObsTab('events')} className={cn('rounded-full border px-2.5 py-1 text-[10.5px] font-semibold', obsTab === 'events' ? 'border-accent bg-accent-soft text-accent' : 'border-border text-fg-muted')}>
            Events ({events.length})
          </button>
          <button onClick={() => setObsTab('detections')} className={cn('rounded-full border px-2.5 py-1 text-[10.5px] font-semibold', obsTab === 'detections' ? 'border-accent bg-accent-soft text-accent' : 'border-border text-fg-muted')}>
            Detections ({detections.length})
          </button>
        </div>

        {obsTab === 'events' && (
          evLoading ? <div className="py-3 text-[11px] text-fg-subtle">Searching events…</div>
            : events.length === 0 ? <div className="rounded-lg border border-dashed border-border p-2.5 text-[10.5px] text-fg-subtle">No events reference this indicator.</div>
            : (
              <div className="max-h-[240px] overflow-y-auto rounded-lg border border-border">
                {events.map((e) => (
                  <div key={e.id} className="flex items-center gap-2 border-b border-border/60 px-2 py-1.5 text-[10.5px] last:border-0">
                    <Mono className="flex-none text-fg-subtle">{ago(new Date(e.ts).getTime())}</Mono>
                    <span className="flex-none font-mono text-fg">{e.hostname}</span>
                    <span className="min-w-0 flex-1 truncate text-fg-muted">{e.label}</span>
                  </div>
                ))}
              </div>
            )
        )}

        {obsTab === 'detections' && (
          detLoading ? <div className="py-3 text-[11px] text-fg-subtle">Searching detections…</div>
            : detections.length === 0 ? <div className="rounded-lg border border-dashed border-border p-2.5 text-[10.5px] text-fg-subtle">No detection evidence references this indicator.</div>
            : (
              <div className="max-h-[240px] overflow-y-auto rounded-lg border border-border">
                {detections.map((d) => (
                  <button key={d.id} onClick={() => onNavigate('/detections')} className="flex w-full items-center gap-2 border-b border-border/60 px-2 py-1.5 text-left text-[10.5px] last:border-0 hover:bg-panel-2">
                    <SevBadge sev={d.sev} />
                    <span className="min-w-0 flex-1 truncate text-fg-muted">{d.title}</span>
                    <Mono className="flex-none text-fg-subtle">{d.hostname}</Mono>
                  </button>
                ))}
              </div>
            )
        )}
      </div>
    </div>
  )
}
