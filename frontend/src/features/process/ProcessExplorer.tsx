import { useMemo, useState, type ReactNode } from 'react'
import { useNavigate } from 'react-router-dom'
import { Cpu, ExternalLink, GitBranch, Network, Search, ShieldAlert, ShieldOff, Wrench } from 'lucide-react'
import { useData } from '../../stores/data'
import { useUi } from '../../stores/ui'
import { LiveProcessExplorer } from './LiveProcessExplorer'
import { ProcessTree } from '../../components/ProcessTree'
import { Button, EmptyState, inputCls, KV, Mono, PageHead, SectionTitle, SevBadge, Select } from '../../components/ui'
import type { ProcessNode } from '../../mock/types'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import { can } from '../../lib/rbac'

function findNode(root: ProcessNode, pid: number): ProcessNode | null {
  if (root.pid === pid) return root
  for (const k of root.kids) {
    const hit = findNode(k, pid)
    if (hit) return hit
  }
  return null
}

function walk(root: ProcessNode): ProcessNode[] {
  return [root, ...root.kids.flatMap(walk)]
}

export function ProcessExplorer() {
  const navigate = useNavigate()
  const endpoints = useData((s) => s.endpoints)
  const events = useData((s) => s.events)
  const detections = useData((s) => s.detections)
  const treeFor = useData((s) => s.treeFor)
  const proposeResponse = useData((s) => s.proposeResponse)
  const setFocusDetection = useData((s) => s.setFocusDetection)
  const session = useUi((s) => s.session)

  const [epId, setEpId] = useState(endpoints[0]?.id ?? '')
  const [selectedPid, setSelectedPid] = useState<number | null>(null)
  const [q, setQ] = useState('')

  const tree = useMemo(() => treeFor(epId), [treeFor, epId])
  const nodes = useMemo(() => walk(tree), [tree])
  const selected = selectedPid ? findNode(tree, selectedPid) : null
  const endpoint = endpoints.find((e) => e.id === epId)
  const relatedEvents = useMemo(
    () => events.filter((e) => e.endpointId === epId).slice(0, 12),
    [events, epId],
  )
  const procDets = selected?.dets?.map((id) => detections.find((d) => d.id === id)).filter((d) => !!d) ?? []

  const unsigned = nodes.filter((n) => n.sig === 'unsigned').length
  const highRisk = nodes.filter((n) => n.risk === 'high').length
  const withDets = nodes.filter((n) => !!n.dets?.length).length
  const actor = session?.name ?? 'demo'
  const canRespond = can(session?.role, 'respond')
  const source = useUi((s) => s.session?.source)
  /* Live API session (Phase 4): graph from stored process_create events. */
  if (source === 'live') return <LiveProcessExplorer />

  return (
    <div>
      <PageHead
        title="Process Explorer"
        sub="Inspect live process ancestry and flag suspicious execution chains · synthetic snapshots (SIM)"
        actions={
          <div className="flex items-center gap-2">
            <Select
              ariaLabel="Endpoint"
              value={epId}
              onChange={(v) => { setEpId(v); setSelectedPid(null); setQ('') }}
              options={endpoints.map((e) => ({ value: e.id, label: `${e.hostname} (${e.id})` }))}
            />
            <Button size="sm" variant="ghost" onClick={() => navigate(`/endpoints/${epId}`)}>Endpoint detail <ExternalLink size={11} /></Button>
          </div>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <MiniStat label="Processes in tree" value={nodes.length} icon={<GitBranch size={13} />} />
        <MiniStat label="Unsigned binaries" value={unsigned} tone={unsigned ? 'warn' : undefined} icon={<ShieldAlert size={13} />} />
        <MiniStat label="High-risk nodes" value={highRisk} tone={highRisk ? 'err' : undefined} icon={<Cpu size={13} />} />
        <MiniStat label="With detections" value={withDets} tone={withDets ? 'err' : undefined} icon={<ShieldOff size={13} />} />
      </div>

      <div className="grid grid-cols-12 gap-3">
        <div className="col-span-12 rounded-xl border border-border bg-panel p-3 lg:col-span-7">
          <div className="mb-2 flex items-center gap-2">
            <div className="relative flex-1">
              <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle" />
              <input className={inputCls + ' pl-8'} placeholder="Filter process name, PID, path, user…" value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
            <span className="flex-none text-[10.5px] text-fg-subtle">snapshot {ago(Date.now() - 20_000)}</span>
          </div>
          <div className="max-h-[620px] overflow-auto rounded-lg border border-border/60 p-1">
            <ProcessTree root={tree} onSelect={(n) => setSelectedPid(n.pid)} selectedPid={selectedPid} filter={q} />
          </div>
          <div className="mt-2 flex flex-wrap gap-3 text-[10px] text-fg-subtle">
            <span className="flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-ok" /> normal</span>
            <span className="flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-info" /> low</span>
            <span className="flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-warn" /> medium</span>
            <span className="flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-err" /> high</span>
            <span className="ml-auto">orange “unsigned” badge = no valid signature</span>
          </div>
        </div>

        <div className="col-span-12 lg:col-span-5">
          <div className="rounded-xl border border-border bg-panel p-4">
            {!selected && (
              <>
                <SectionTitle>Process inspector</SectionTitle>
                <EmptyState title="No process selected" sub="Pick any node from the tree to inspect its command line, network activity and related detections." icon={<GitBranch size={18} />} />
                <div className="rounded-lg border border-dashed border-border p-2.5 text-[10.5px] leading-snug text-fg-subtle">
                  Tip: select <span className="font-mono text-warn">rsash.exe</span> on WS-LAB-01 to see the live incident chain from initial execution to C2 beaconing.
                </div>
              </>
            )}
            {selected && (
              <>
                <div className="flex items-start gap-2">
                  <span className={cn('mt-1.5 h-2 w-2 flex-none rounded-full', selected.risk === 'high' ? 'bg-err' : selected.risk === 'medium' ? 'bg-warn' : selected.risk === 'low' ? 'bg-info' : 'bg-ok')} />
                  <div className="min-w-0 flex-1">
                    <div className="break-all font-mono text-[13px] font-semibold">{selected.n}</div>
                    <div className="mt-0.5 flex items-center gap-1.5 text-[10.5px] text-fg-subtle">
                      <Mono>PID {selected.pid}</Mono> · parent {selected.ppid} · {selected.sig} · risk {selected.risk}
                    </div>
                  </div>
                  {selected.n.toLowerCase().includes('rsash') && <span className="rounded bg-err/15 px-1.5 py-0.5 text-[9px] font-bold uppercase text-err">payload</span>}
                </div>

                <div className="mt-3">
                  <KV
                    rows={[
                      { k: 'Image path', v: selected.path, mono: true },
                      { k: 'User', v: selected.user, mono: true },
                      { k: 'Started', v: selected.created ?? 'at boot' },
                      { k: 'SHA-256', v: selected.hash ?? 'not captured', mono: true },
                      { k: 'Signature', v: selected.sig === 'signed' ? 'Valid signature' : 'Unsigned / untrusted' },
                    ]}
                  />
                </div>

                {selected.note && (
                  <div className={cn('mt-3 rounded-lg border p-2.5 text-[11.5px] leading-snug', selected.risk === 'high' ? 'border-err/40 bg-err/5 text-fg-muted' : 'border-warn/40 bg-warn/5 text-fg-muted')}>
                    {selected.note}
                  </div>
                )}

                {!!selected.net?.length && (
                  <div className="mt-3">
                    <SectionTitle>Network activity</SectionTitle>
                    {selected.net.map((n) => (
                      <div key={n.d} className="flex items-center gap-2 border-b border-border/60 py-1.5 font-mono text-[11px] last:border-0">
                        <Network size={11} className="flex-none text-fg-subtle" />
                        <span className="truncate">{n.d}</span>
                        <span className="ml-auto flex-none text-[10px] text-fg-subtle">{n.p}</span>
                      </div>
                    ))}
                  </div>
                )}

                {procDets.length > 0 && (
                  <div className="mt-3">
                    <SectionTitle>Related detections</SectionTitle>
                    {procDets.map((d) => d && (
                      <button
                        key={d.id}
                        onClick={() => { setFocusDetection(d.id); navigate('/detections') }}
                        className="flex w-full items-center gap-2 border-b border-border/60 py-1.5 text-left last:border-0 hover:bg-panel-2"
                      >
                        <SevBadge sev={d.sev} />
                        <Mono className="text-[10px] text-fg-subtle">{d.id}</Mono>
                        <span className="min-w-0 flex-1 truncate text-[11.5px] font-semibold">{d.title}</span>
                        <ExternalLink size={10} className="flex-none text-fg-subtle" />
                      </button>
                    ))}
                  </div>
                )}

                <div className="mt-3 flex gap-2">
                  <Button
                    size="sm"
                    variant="danger"
                    className="flex-1"
                    disabled={!canRespond}
                    onClick={() => proposeResponse('killproc', epId, `Terminate ${selected.n} (PID ${selected.pid}) and descendants on ${endpoint?.hostname ?? epId} (simulated).`, actor, `Terminate process tree (${selected.n} ${selected.pid})`)}
                  >
                    <Wrench size={12} /> Propose termination
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => navigate(`/endpoints/${epId}`)}>Host view</Button>
                </div>
              </>
            )}
          </div>

          <div className="mt-3 rounded-xl border border-border bg-panel p-4">
            <SectionTitle right={<button onClick={() => navigate('/events')} className="text-[10.5px] font-semibold text-accent hover:underline">Event Explorer</button>}>
              Recent process-adjacent telemetry
            </SectionTitle>
            {relatedEvents.filter((e) => e.type.startsWith('process') || e.type === 'net.connect').slice(0, 7).map((e) => (
              <div key={e.id} className="flex items-center gap-2 border-b border-border/60 py-1.5 last:border-0">
                <Mono className="flex-none text-[9.5px] text-fg-subtle">{ago(e.ts)}</Mono>
                <span className="min-w-0 flex-1 truncate font-mono text-[10.5px] text-fg-muted">{e.summary}</span>
                <span className="flex-none text-[9px] uppercase text-fg-subtle">{e.type}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}

function MiniStat({ label, value, icon, tone }: { label: string; value: number; icon: ReactNode; tone?: 'warn' | 'err' }) {
  return (
    <div className="rounded-xl border border-border bg-panel px-3 py-2.5">
      <div className="flex items-center gap-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-fg-subtle">{icon}{label}</div>
      <div className={cn('mt-1 font-mono text-[20px] font-semibold leading-none', tone === 'err' ? 'text-err' : tone === 'warn' ? 'text-warn' : 'text-fg')}>{value}</div>
    </div>
  )
}
