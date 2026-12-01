/* Threat Intelligence on live data (Phase 5): local IOC feed + real provider
   lookups when API keys are configured, clearly flagged otherwise. */
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { CheckCircle2, HelpCircle, Plus, RefreshCw, Search, ShieldAlert, XCircle, Zap } from 'lucide-react'
import { liveApi, type LiveIoc } from '../../lib/liveApi'
import { useUi } from '../../stores/ui'
import { can } from '../../lib/rbac'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import {
  Button, EmptyState, GenericPill, inputCls, Mono, PageHead, Progress, SectionTitle, StatCard,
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

export function LiveIntel() {
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const canWrite = can(session?.role, 'write')

  const [lookup, setLookup] = useState('')
  const [looking, setLooking] = useState(false)
  const [result, setResult] = useState<EnrichResult | null>(null)

  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['live-iocs'],
    queryFn: liveApi.iocs,
    retry: 1,
  })

  const iocs = data?.items ?? []
  const malicious = iocs.filter((i) => i.verdict === 'malicious').length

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

  return (
    <div>
      <PageHead
        title="Threat Intelligence"
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> live IOC feed · provider lookups real when keyed, SIM otherwise
          </span>
        }
        actions={
          <span className={!canWrite ? 'pointer-events-none opacity-60' : ''}>
            <Button size="sm" variant="ghost" onClick={() => void refetch()} disabled={isFetching}>
              <RefreshCw size={12} className={isFetching ? 'animate-spin' : ''} /> Refresh
            </Button>
          </span>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="IOCs in feed" value={iocs.length} sub="live table" icon={<ShieldAlert size={13} />} />
        <StatCard label="Malicious" value={malicious} sub="high confidence" icon={<ShieldAlert size={13} />} valueClass={malicious ? 'text-err' : undefined} />
        <StatCard label="Providers" value="4" sub="AbuseIPDB · OTX · ThreatFox · VT" icon={<Zap size={13} />} />
        <StatCard label="Keys configured" value={result?.simulated === false ? 'yes' : 'no'} sub="env: ABUSEIPDB_API_KEY / OTX_API_KEY" icon={<Zap size={13} />} valueClass={result?.simulated === false ? 'text-ok' : 'text-warn'} />
      </div>

      <div className="grid grid-cols-12 gap-3">
        <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-7">
          <SectionTitle right={<span className="text-[10px] text-fg-subtle">{iocs.length} indicators</span>}>Local IOC feed</SectionTitle>
          {isLoading && <div className="py-6 text-center text-[11.5px] text-fg-subtle">Loading…</div>}
          {isError && <div className="text-[11.5px] text-fg-muted">Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.</div>}
          <div className="mt-1 max-h-[420px] overflow-y-auto">
            <table className="w-full border-collapse">
              <thead className="sticky top-0 bg-panel">
                <tr>
                  {['Indicator', 'Type', 'Verdict', 'Confidence', 'Added'].map((h) => (
                    <th key={h} className="border-b border-border px-2 py-1.5 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {iocs.map((i: LiveIoc) => (
                  <tr key={i.id} className="border-b border-border/60 last:border-0">
                    <td className="px-2 py-1.5 font-mono text-[11px]">{i.value}</td>
                    <td className="px-2 py-1.5"><Mono className="text-[10px] text-fg-muted">{i.type}</Mono></td>
                    <td className="px-2 py-1.5"><GenericPill className={cn(VERDICT_CLASS[i.verdict], 'capitalize')}>{i.verdict}</GenericPill></td>
                    <td className="px-2 py-1.5"><Mono className="text-[10px]">{i.confidence}%</Mono></td>
                    <td className="px-2 py-1.5"><Mono className="text-[9.5px] text-fg-subtle">{ago(new Date(i.firstSeen).getTime())}</Mono></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-5">
          <SectionTitle>Enrichment lookup</SectionTitle>
          <div className="mt-1 flex gap-2">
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

          {!result && !looking && <div className="mt-4"><EmptyState title="No lookup yet" sub="Query the local feed + configured providers." icon={<Search size={16} />} /></div>}
          {looking && <div className="flex items-center gap-2 py-6 text-[11.5px] text-fg-muted"><RefreshCw size={14} className="animate-spin text-accent" /> Fanning out to local feed and providers…</div>}

          {result && !looking && (
            <div className="mt-3">
              <div className="flex items-center gap-2">
                {result.verdict === 'clean' ? <CheckCircle2 size={15} className="text-ok" />
                  : result.verdict === 'unknown' ? <HelpCircle size={15} className="text-fg-subtle" />
                  : <XCircle size={15} className={result.verdict === 'malicious' ? 'text-err' : 'text-warn'} />}
                <span className="font-mono text-[11.5px] font-semibold">{result.value}</span>
                <GenericPill className={cn(VERDICT_CLASS[result.verdict], 'capitalize', 'ml-auto')}>{result.verdict}</GenericPill>
              </div>
              <div className="mt-2"><Progress value={result.confidence} tone={result.confidence >= 80 ? 'err' : result.confidence >= 40 ? 'warn' : 'accent'} /></div>
              <div className="mt-2 text-[10.5px] leading-snug text-fg-muted">{result.context}</div>
              <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[10px] text-fg-subtle">
                sources: {result.sources.map((s) => <Mono key={s} className="text-[9.5px]">{s}</Mono>)}
                <GenericPill className={result.simulated ? 'pill-progress' : 'pill-resolved'}>{result.simulated ? 'SIM' : 'live'}</GenericPill>
              </div>
              {canWrite && (
                <Button size="sm" className="mt-3" disabled={iocs.some((i) => i.value === result.value)} onClick={() => void addIoc(result.value)}>
                  <Plus size={11} /> Add to feed
                </Button>
              )}
            </div>
          )}

          <div className="mt-4 rounded-lg border border-dashed border-border p-2.5 text-[10px] leading-snug text-fg-subtle">
            Real provider calls happen only when keys are set in the environment (ABUSEIPDB_API_KEY, OTX_API_KEY, …). Without keys the response is flagged SIM.
          </div>
        </div>
      </div>
    </div>
  )
}
