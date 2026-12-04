import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  ArrowRight, CheckCircle2, Crosshair, Database, Download, Globe, HelpCircle, Plus,
  RefreshCw, Search, ShieldAlert, ShieldCheck, XCircle, Zap,
} from 'lucide-react'
import { useData } from '../../stores/data'
import { useUi } from '../../stores/ui'
import { LiveIntel } from './LiveIntel'
import { can } from '../../lib/rbac'
import { enrichIoc, lastSyncMinutes } from '../../mock/api'
import { MITRE_TACTICS } from '../../mock/constants'
import type { Ioc, TIProvider } from '../../mock/types'
import { ago, fmtTime } from '../../lib/time'
import { cn } from '../../lib/cn'
import { toCsv } from '../../lib/csv'
import { download } from '../../lib/download'
import { DataTable, type Column } from '../../components/DataTable'
import {
  Button, CopyBtn, Drawer, EmptyState, GenericPill, inputCls, KV, Mono, PageHead,
  Progress, SectionTitle, Select, StatCard, Tabs,
} from '../../components/ui'

const VERDICT_CLASS: Record<Ioc['verdict'], string> = {
  malicious: 'sev-critical',
  suspicious: 'sev-medium',
  clean: 'sev-low',
}

const PROVIDER_STATUS: Record<TIProvider['status'], { cls: string; label: string }> = {
  ok: { cls: 'pill-resolved', label: 'operational' },
  degraded: { cls: 'pill-progress', label: 'degraded' },
  down: { cls: 'pill-new', label: 'down' },
  syncing: { cls: 'pill-contained', label: 'syncing' },
}

export function ThreatIntel() {
  const navigate = useNavigate()
  const iocs = useData((s) => s.iocs)
  const providers = useData((s) => s.providers)
  const addInternalIoc = useData((s) => s.addInternalIoc)
  const syncProvider = useData((s) => s.syncProvider)
  const auditAction = useData((s) => s.auditAction)
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)

  const [tab, setTab] = useState('indicators')
  const [q, setQ] = useState('')
  const [verdict, setVerdict] = useState('all')
  const [type, setType] = useState('all')
  const [selected, setSelected] = useState<Ioc | null>(null)
  const [addOpen, setAddOpen] = useState(false)
  const [newValue, setNewValue] = useState('')
  const [lookup, setLookup] = useState('')
  const [looking, setLooking] = useState(false)
  const [lookupResult, setLookupResult] = useState<{ hit: Ioc | null; ms: number } | null>(null)

  const actor = session?.name ?? 'demo'
  const canWrite = can(session?.role, 'write')

  const source = useUi((s) => s.session?.source)
  /* Live API session (Phase 5): live IOC feed + enrichment. */
  if (source === 'live') return <LiveIntel />
  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return iocs.filter((i) => {
      if (verdict !== 'all' && i.verdict !== verdict) return false
      if (type !== 'all' && i.type !== type) return false
      if (!needle) return true
      return `${i.value} ${i.context} ${i.sources.join(' ')}`.toLowerCase().includes(needle)
    })
  }, [iocs, q, verdict, type])

  const malicious = iocs.filter((i) => i.verdict === 'malicious').length
  const suspicious = iocs.filter((i) => i.verdict === 'suspicious').length
  const healthyProviders = providers.filter((p) => p.status === 'ok').length

  const runLookup = async () => {
    if (!lookup.trim()) return
    setLooking(true)
    setLookupResult(null)
    const r = await enrichIoc(lookup.trim())
    setLookupResult(r)
    setLooking(false)
    auditAction('TI_ENRICH_LOOKUP', lookup.trim(), actor)
    pushToast(r.hit ? 'ok' : 'info', r.hit ? 'Indicator found' : 'No matching indicator', r.hit ? `${r.hit.verdict} · ${r.hit.confidence}% confidence` : 'Query not present in cached feed')
  }

  const exportCsv = () => {
    const rows = filtered.map((i) => [
      i.value, i.type, i.verdict, String(i.confidence), i.sources.join('; '), i.context,
      new Date(i.firstSeen).toISOString(), new Date(i.lastSeen).toISOString(),
    ])
    download(`aegis-iocs-${new Date().toISOString().slice(0, 10)}.csv`, toCsv(['value', 'type', 'verdict', 'confidence', 'sources', 'context', 'firstSeen', 'lastSeen'], rows), 'text/csv;charset=utf-8')
    auditAction('EXPORT_IOCS', `csv · ${rows.length} rows`, actor)
    pushToast('ok', 'IOC export ready', `${rows.length} indicators written to CSV`)
  }

  const cols: Column<Ioc>[] = [
    {
      key: 'value', header: 'Indicator', sortValue: (i) => i.value,
      render: (i) => (
        <div className="min-w-0">
          <div className="truncate font-mono text-[11.5px] text-fg">{i.value}</div>
          <div className="mt-0.5 truncate text-[10px] text-fg-subtle">{i.context}</div>
        </div>
      ),
    },
    { key: 'type', header: 'Type', sortValue: (i) => i.type, render: (i) => <Mono className="text-[10px] text-fg-muted">{i.type}</Mono> },
    { key: 'verdict', header: 'Verdict', sortValue: (i) => i.verdict, render: (i) => <GenericPill className={cn(VERDICT_CLASS[i.verdict], 'capitalize')}>{i.verdict}</GenericPill> },
    {
      key: 'conf', header: 'Confidence', align: 'right', sortValue: (i) => i.confidence,
      render: (i) => <span className="flex items-center justify-end gap-2"><Progress value={i.confidence} className="!w-12" tone={i.confidence >= 80 ? 'err' : i.confidence >= 60 ? 'warn' : 'accent'} /><Mono>{i.confidence}%</Mono></span>,
    },
    { key: 'sources', header: 'Sources', sortValue: (i) => i.sources.join(','), render: (i) => <span className="text-[11px] text-fg-muted">{i.sources.join(', ')}</span> },
    { key: 'last', header: 'Last seen', sortValue: (i) => i.lastSeen, render: (i) => <Mono className="text-[10px] text-fg-subtle">{ago(i.lastSeen)}</Mono> },
  ]

  return (
    <div>
      <PageHead
        title="Threat Intelligence"
        sub={`${iocs.length} cached indicators · ${providers.length} feed providers · synthetic enrichment pipeline (SIM)`}
        actions={
          <div className="flex gap-2">
            <Button size="sm" variant="ghost" onClick={exportCsv} disabled={tab !== 'indicators'}><Download size={12} /> Export</Button>
            <Button size="sm" variant="primary" onClick={() => setAddOpen(true)} disabled={!canWrite} title={!canWrite ? 'Requires analyst or admin' : undefined}>
              <Plus size={12} /> Add indicator
            </Button>
          </div>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Malicious IOCs" value={malicious} sub="high-confidence block candidates" icon={<ShieldAlert size={13} />} valueClass="text-err" />
        <StatCard label="Suspicious IOCs" value={suspicious} sub="needs analyst validation" icon={<HelpCircle size={13} />} valueClass="text-warn" />
        <StatCard label="Providers healthy" value={`${healthyProviders}/${providers.length}`} sub="feed sync status" icon={<Globe size={13} />} />
        <StatCard label="Enrichment cache" value="TLS 1.3" sub="simulated lookup latency < 1.2s" icon={<Zap size={13} />} />
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'indicators', label: 'Indicators', count: iocs.length },
          { id: 'providers', label: 'Feed providers', count: providers.length },
          { id: 'coverage', label: 'MITRE coverage' },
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
          <div className="rounded-xl border border-border bg-panel p-1.5">
            <DataTable columns={cols} rows={filtered} rowKey={(i) => i.value} onRowClick={(i) => setSelected(i)} initialSortKey="conf" maxHeightClass="max-h-[520px]" emptyText="No indicators match the filters." />
          </div>
          <div className="mt-2 text-[10.5px] text-fg-subtle">Click an indicator to inspect sources, confidence and local context. Indicators are synthetic and safe.</div>
        </div>
      )}

      {tab === 'providers' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          {providers.map((p) => {
            const st = PROVIDER_STATUS[p.status]
            return (
              <div key={p.id} className="col-span-12 rounded-xl border border-border bg-panel p-4 md:col-span-6">
                <div className="flex items-start gap-2.5">
                  <span className="flex h-9 w-9 flex-none items-center justify-center rounded-lg font-mono text-[11px] font-bold text-white" style={{ background: p.color }}>
                    {p.abbr}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-[13px] font-bold">{p.name}</span>
                      <GenericPill className={cn(st.cls, 'text-[9.5px]')}>{st.label}</GenericPill>
                    </div>
                    <div className="text-[10.5px] text-fg-subtle">{p.kinds}</div>
                  </div>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={!canWrite || p.status === 'syncing'}
                    onClick={() => syncProvider(p.id, actor)}
                  >
                    <RefreshCw size={11} className={p.status === 'syncing' ? 'animate-spin' : ''} /> {p.status === 'syncing' ? 'Syncing' : 'Sync'}
                  </Button>
                </div>
                <div className="mt-3 grid grid-cols-3 gap-2 text-[10.5px]">
                  <div><div className="text-fg-subtle">Quota used</div><div className="mt-1 flex items-center gap-1.5"><Progress value={p.quotaPct} tone={p.quotaPct > 85 ? 'err' : p.quotaPct > 65 ? 'warn' : 'ok'} /><Mono>{p.quotaPct}%</Mono></div></div>
                  <div><div className="text-fg-subtle">Latency</div><div className="mt-1 font-mono text-fg-muted">{p.latency}</div></div>
                  <div><div className="text-fg-subtle">Last sync</div><div className="mt-1 font-mono text-fg-muted">{lastSyncMinutes(p.lastSync)}m ago</div></div>
                </div>
              </div>
            )
          })}
          <div className="col-span-12 flex items-center gap-2 rounded-xl border border-dashed border-border bg-panel p-3 text-[10.5px] text-fg-subtle">
            <Database size={13} className="flex-none" />
            Feed syncs are simulated: the provider status may drop to degraded to mirror quota exhaustion and partial indicator refreshes.
          </div>
        </div>
      )}

      {tab === 'coverage' && (
        <div className="mt-3 rounded-xl border border-border bg-panel p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-[12.5px] font-bold">MITRE ATT&CK coverage</div>
              <div className="text-[10.5px] text-fg-subtle">Mapped from enabled detection rules in this mockup</div>
            </div>
            <div className="flex gap-3 text-[10.5px]">
              <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-sm bg-ok" /> covered</span>
              <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-sm bg-warn" /> partial</span>
              <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-sm bg-fg-subtle" /> gap</span>
            </div>
          </div>
          <div className="grid gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
            {MITRE_TACTICS.map((t) => (
              <div key={t.tactic} className="rounded-lg border border-border bg-bg p-2.5">
                <div className="mb-2 text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{t.tactic}</div>
                <div className="space-y-1">
                  {t.items.map((it) => (
                    <div key={it.id} className="flex items-center gap-1.5 rounded-md border border-border/70 px-1.5 py-1">
                      <Mono className="flex-none text-[9.5px] text-fg-subtle">{it.id}</Mono>
                      <span className="min-w-0 flex-1 truncate text-[10.5px] text-fg-muted">{it.n}</span>
                      <span className={cn('flex-none rounded px-1 py-px text-[8.5px] font-bold uppercase', it.c === 'covered' ? 'atk-covered' : it.c === 'partial' ? 'atk-partial' : 'atk-none')}>{it.c}</span>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
          <div className="mt-3 flex items-center gap-2 rounded-lg border border-dashed border-border p-2.5 text-[10.5px] text-fg-subtle">
            <Crosshair size={13} className="flex-none" />
            Coverage gaps are candidates for new Sigma rules - use Detection Rules to create and enable them.
          </div>
        </div>
      )}

      {tab === 'lookup' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-6">
            <SectionTitle>Indicator enrichment</SectionTitle>
            <p className="text-[11.5px] leading-relaxed text-fg-muted">Look up an IP, domain, URL or SHA-256 against the cached synthetic feed. Latency simulates a multi-provider fan-out.</p>
            <div className="mt-3 flex gap-2">
              <input
                className={inputCls}
                placeholder="185.220.101.47 · cdn-updates-service.net · sha256…"
                value={lookup}
                onChange={(e) => setLookup(e.target.value)}
                onKeyDown={(e) => { if (e.key === 'Enter') void runLookup() }}
              />
              <Button variant="primary" disabled={looking || !lookup.trim()} onClick={() => void runLookup()}>
                {looking ? <RefreshCw size={12} className="animate-spin" /> : <Search size={12} />} {looking ? 'Querying' : 'Enrich'}
              </Button>
            </div>
            <div className="mt-2 text-[10px] text-fg-subtle">Try a known IOC from the list, or type a random value to see a “no match” response.</div>
            <div className="mt-4">
              <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-fg-subtle">Recent examples</div>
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
            {!lookupResult && !looking && (
              <EmptyState title="No lookup yet" sub="Submit an indicator to see the simulated verdict." icon={<Search size={18} />} />
            )}
            {looking && (
              <div className="flex items-center gap-2 py-6 text-[11.5px] text-fg-muted">
                <RefreshCw size={14} className="animate-spin text-accent" /> Fanning out to OTX, AbuseIPDB, ThreatFox, VirusTotal…
              </div>
            )}
            {lookupResult && !looking && (
              <div>
                <div className="flex items-center gap-2">
                  {lookupResult.hit ? (
                    lookupResult.hit.verdict === 'clean' ? <CheckCircle2 size={16} className="text-ok" /> : <XCircle size={16} className={lookupResult.hit.verdict === 'malicious' ? 'text-err' : 'text-warn'} />
                  ) : <HelpCircle size={16} className="text-fg-subtle" />}
                  <span className="font-mono text-[12px] font-semibold">{lookup.trim()}</span>
                  <span className="ml-auto font-mono text-[10px] text-fg-subtle">{lookupResult.ms} ms</span>
                </div>
                {lookupResult.hit ? (
                  <>
                    <div className="mt-3 flex items-center gap-2">
                      <GenericPill className={cn(VERDICT_CLASS[lookupResult.hit.verdict], 'capitalize')}>{lookupResult.hit.verdict}</GenericPill>
                      <Mono className="text-[10.5px] text-fg-subtle">{lookupResult.hit.type}</Mono>
                      <span className="ml-auto text-[10.5px] text-fg-subtle">confidence {lookupResult.hit.confidence}%</span>
                    </div>
                    <div className="mt-3">
                      <KV
                        rows={[
                          { k: 'Sources', v: lookupResult.hit.sources.join(', ') },
                          { k: 'Context', v: lookupResult.hit.context },
                          { k: 'First seen', v: fmtTime(lookupResult.hit.firstSeen) },
                          { k: 'Last seen', v: ago(lookupResult.hit.lastSeen) },
                        ]}
                      />
                    </div>
                    <div className="mt-3 flex gap-2">
                      <Button size="sm" variant="ghost" onClick={() => navigate('/events')}>Find related events <ArrowRight size={11} /></Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={!canWrite || iocs.some((i) => i.value === lookupResult.hit!.value)}
                        onClick={() => { addInternalIoc(lookupResult.hit!.value, actor); setLookupResult(null) }}
                      >
                        <Plus size={11} /> Add internal copy
                      </Button>
                    </div>
                  </>
                ) : (
                  <div className="mt-3">
                    <p className="text-[11.5px] leading-relaxed text-fg-muted">The cached feed has no record of this value. You can store it as an internal indicator for future monitoring.</p>
                    <Button
                      size="sm"
                      className="mt-3"
                      disabled={!canWrite}
                      onClick={() => { addInternalIoc(lookup.trim(), actor); setLookupResult(null); setLookup('') }}
                    >
                      <Plus size={11} /> Save as internal indicator
                    </Button>
                  </div>
                )}
              </div>
            )}
            <div className="mt-4 rounded-lg border border-dashed border-border p-2.5 text-[10px] leading-snug text-fg-subtle">
              <ShieldCheck size={11} className="mr-1 inline" /> Enrichment is fully local and simulated; no external network calls are made.
            </div>
          </div>
        </div>
      )}

      <Drawer
        open={!!selected}
        onClose={() => setSelected(null)}
        width="520px"
        title={selected ? <span className="break-all font-mono text-[12px] font-semibold">{selected.value}</span> : null}
        footer={selected ? (
          <div className="flex items-center justify-between">
            <CopyBtn text={selected.value} label="Copy indicator" />
            <Button size="sm" variant="ghost" onClick={() => navigate('/events')}>Hunt in Event Explorer <ArrowRight size={11} /></Button>
          </div>
        ) : null}
      >
        {selected && (
          <div>
            <div className="flex items-center gap-2">
              <GenericPill className={cn(VERDICT_CLASS[selected.verdict], 'capitalize')}>{selected.verdict}</GenericPill>
              <Mono className="text-[10.5px] text-fg-subtle">{selected.type}</Mono>
              <span className="ml-auto font-mono text-[11px] font-semibold">{selected.confidence}%</span>
            </div>
            <Progress value={selected.confidence} className="mt-2" tone={selected.confidence >= 80 ? 'err' : 'warn'} />
            <div className="mt-4">
              <KV
                rows={[
                  { k: 'Context', v: selected.context },
                  { k: 'Sources', v: selected.sources.join(', ') },
                  { k: 'First seen', v: fmtTime(selected.firstSeen), mono: true },
                  { k: 'Last seen', v: ago(selected.lastSeen) },
                  { k: 'Confidence', v: `${selected.confidence}%` },
                ]}
              />
            </div>
            <div className="mt-4 rounded-lg border border-border bg-bg p-3">
              <div className="text-[10px] font-bold uppercase tracking-wider text-fg-subtle">Local observations</div>
              <div className="mt-1.5 text-[11.5px] leading-relaxed text-fg-muted">
                This indicator is referenced by seeded detection evidence and appears in the synthetic event stream. In a production deployment this panel would list every matching telemetry record with pivot links.
              </div>
            </div>
          </div>
        )}
      </Drawer>

      <Drawer
        open={addOpen}
        onClose={() => setAddOpen(false)}
        width="440px"
        title={<span className="text-[13px] font-bold">Add internal indicator</span>}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setAddOpen(false)}>Cancel</Button>
            <Button
              variant="primary"
              disabled={!newValue.trim() || iocs.some((i) => i.value === newValue.trim())}
              onClick={() => {
                addInternalIoc(newValue.trim(), actor)
                setNewValue('')
                setAddOpen(false)
                setTab('indicators')
              }}
            >
              Add indicator
            </Button>
          </div>
        }
      >
        <label className="block">
          <span className="mb-1 block text-[11.5px] font-semibold text-fg-muted">Indicator value</span>
          <input className={inputCls} autoFocus placeholder="IP, domain, URL or SHA-256" value={newValue} onChange={(e) => setNewValue(e.target.value)} />
        </label>
        <div className="mt-2 text-[10.5px] text-fg-subtle">
          Type is inferred automatically. Internal indicators are marked suspicious with 50% confidence until an analyst validates them.
        </div>
        {iocs.some((i) => i.value === newValue.trim()) && <div className="mt-2 rounded-md bg-err/10 px-2 py-1 text-[10.5px] text-err">This indicator already exists in the feed.</div>}
      </Drawer>
    </div>
  )
}
