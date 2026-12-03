/* Process Explorer on live data: per-PID parent/child tree built from
   process_create events, with the same inspector as the design mock —
   image path, user, start time, SHA-256, signature, network activity,
   related detections and a proposed-termination action. */
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  ChevronRight, ExternalLink, GitBranch, Lock, Network, Radio, Search, ShieldAlert, ShieldOff, Wrench,
} from 'lucide-react'
import {
  liveApi, type LiveEvent, type LiveProcessGraph, type LiveProcessNode,
} from '../../lib/liveApi'
import { useUi } from '../../stores/ui'
import { can } from '../../lib/rbac'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import { IS_DESKTOP } from '../../lib/desktop'
import {
  Button, EmptyState, inputCls, KV, Mono, PageHead, SectionTitle, SevBadge, StatCard,
} from '../../components/ui'

type TreeNode = LiveProcessNode & { children: TreeNode[] }

function buildTree(graph: LiveProcessGraph): TreeNode[] {
  const byId = new Map<string, TreeNode>()
  for (const n of graph.nodes) byId.set(n.id, { ...n, children: [] })

  // One parent per child, and drop self-edges. PID reuse can otherwise make a
  // node its own ancestor and send the recursive render into a loop.
  const kids = new Map<string, string[]>()
  const hasParent = new Set<string>()
  for (const e of graph.edges) {
    if (e.from === e.to) continue
    if (!byId.has(e.from) || !byId.has(e.to)) continue
    if (hasParent.has(e.to)) continue
    hasParent.add(e.to)
    const list = kids.get(e.from)
    if (list) list.push(e.to)
    else kids.set(e.from, [e.to])
  }

  // DFS with a global visited set: every node is attached exactly once and
  // cycles (A → B → A) terminate instead of recursing.
  const visited = new Set<string>()
  const roots: TreeNode[] = []
  const attach = (id: string, parent: TreeNode | null) => {
    if (visited.has(id)) return
    const node = byId.get(id)
    if (!node) return
    visited.add(id)
    if (parent) parent.children.push(node)
    for (const child of kids.get(id) ?? []) attach(child, node)
  }
  for (const [id] of byId) {
    if (hasParent.has(id)) continue
    roots.push(byId.get(id)!)
    attach(id, null)
  }
  // Anything left is part of a cycle with no root — surface it as a root too.
  for (const [id] of byId) {
    if (visited.has(id)) continue
    roots.push(byId.get(id)!)
    attach(id, null)
  }
  return roots
}

function flatten(nodes: TreeNode[]): TreeNode[] {
  const out: TreeNode[] = []
  const walk = (n: TreeNode) => {
    out.push(n)
    n.children.forEach(walk)
  }
  nodes.forEach(walk)
  return out
}

function nodeVisible(n: TreeNode, needle: string): boolean {
  if (!needle) return true
  const hay = `${n.image} ${n.pid} ${n.path ?? ''} ${n.user ?? ''} ${n.cmdline ?? ''}`.toLowerCase()
  return hay.includes(needle) || n.children.some((c) => nodeVisible(c, needle))
}

function signatureLabel(n: LiveProcessNode): string {
  if (n.signed === true) return 'Valid signature'
  if (n.signed === false) return 'Unsigned / untrusted'
  return 'not captured'
}

function startedLabel(iso?: string): string {
  if (!iso) return 'not captured'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString()
}

function Node({
  node, depth, selectedId, collapsed, needle, onToggle, onPick,
}: {
  node: TreeNode
  depth: number
  selectedId: string | null
  collapsed: Set<string>
  needle: string
  onToggle: (id: string) => void
  onPick: (id: string) => void
}) {
  if (!nodeVisible(node, needle)) return null
  const hasKids = node.children.length > 0
  const open = needle ? true : !collapsed.has(node.id)
  return (
    <div>
      <div
        onClick={() => onPick(node.id)}
        className={cn(
          'group flex cursor-pointer items-center gap-1.5 rounded-md border border-transparent px-1.5 py-[5px] font-mono text-[12px] hover:bg-panel-2',
          selectedId === node.id && 'border-accent bg-accent-soft',
        )}
      >
        <button
          onClick={(e) => { e.stopPropagation(); if (hasKids) onToggle(node.id) }}
          className={cn(
            'flex h-4 w-4 flex-none items-center justify-center rounded text-fg-subtle hover:bg-panel-2 hover:text-fg',
            !hasKids && 'invisible',
          )}
          aria-label={open ? 'Collapse' : 'Expand'}
          tabIndex={-1}
        >
          <ChevronRight size={12} className={cn('transition-transform', open && 'rotate-90')} />
        </button>
        <span
          className={cn('h-1.5 w-1.5 flex-none rounded-full', node.risk === 'high' ? 'bg-err' : hasKids ? 'bg-ok' : 'bg-fg-subtle')}
          title={node.risk === 'high' ? 'high risk' : 'normal'}
        />
        <span className={cn('truncate font-semibold', node.risk === 'high' && 'text-err')}>{node.image || (node.count === 0 ? `exited parent (pid ${node.pid})` : 'unknown')}</span>
        <span className="flex-none text-[10px] text-fg-subtle">{node.pid}</span>
        {node.count > 1 && <span className="flex-none text-[9.5px] text-fg-subtle">×{node.count}</span>}
        {node.user && <span className="hidden truncate text-[10.5px] text-fg-subtle sm:inline">{node.user}</span>}
        {node.signed === false && (
          <span className="flex-none rounded bg-warn/15 px-1 text-[9px] font-bold uppercase text-warn">unsigned</span>
        )}
        {!!node.detections?.length && (
          <span className="flex-none rounded bg-err/15 px-1 text-[9px] font-bold text-err">{node.detections.length}</span>
        )}
      </div>
      {hasKids && open && (
        <div className="ml-[13px] border-l border-dashed border-border pl-2">
          {node.children.map((c) => (
            <Node
              key={c.id}
              node={c}
              depth={depth + 1}
              selectedId={selectedId}
              collapsed={collapsed}
              needle={needle}
              onToggle={onToggle}
              onPick={onPick}
            />
          ))}
        </div>
      )}
    </div>
  )
}

export function LiveProcessExplorer() {
  const navigate = useNavigate()
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const canRespond = can(session?.role, 'respond')

  const [endpointId, setEndpointId] = useState<string | null>(null)
  const [pickedId, setPickedId] = useState<string | null>(null)
  const [q, setQ] = useState('')
  const [collapsed, setCollapsed] = useState<Set<string>>(() => new Set())
  const [busy, setBusy] = useState(false)

  const { data: eps } = useQuery({
    queryKey: ['live-endpoints-lite'],
    queryFn: () => liveApi.endpoints({ limit: 200 }),
    staleTime: 30_000,
  })

  const activeId = endpointId ?? eps?.items[0]?.id ?? ''
  const activeHost = eps?.items.find((e) => e.id === activeId)?.hostname ?? activeId

  const { data: graph, isLoading, isError, error } = useQuery({
    queryKey: ['live-process-graph', activeId],
    queryFn: () => liveApi.processGraph(activeId),
    refetchInterval: 10_000,
    retry: 1,
    enabled: !!activeId,
  })

  const { data: events } = useQuery({
    queryKey: ['live-process-events', activeId],
    queryFn: () => liveApi.events({ endpointId: activeId, limit: 200 }),
    refetchInterval: 15_000,
    retry: 1,
    enabled: !!activeId,
  })

  /* Real-time process table: the graph is history, this is "running now".
     Desktop-only route — the lab build skips it (graph-only UI there). */
  const { data: live } = useQuery({
    queryKey: ['live-process-table'],
    queryFn: liveApi.processesLive,
    refetchInterval: 15_000,
    retry: 1,
    enabled: !!activeId && IS_DESKTOP,
  })
  const livePids = useMemo(() => {
    const m = new Map<number, string>()
    for (const p of live?.items ?? []) m.set(p.pid, p.image)
    return m
  }, [live])

  const roots = useMemo(() => (graph ? buildTree(graph) : []), [graph])
  const all = useMemo(() => flatten(roots), [roots])
  const byId = useMemo(() => new Map(all.map((n) => [n.id, n])), [all])
  const picked = pickedId ? byId.get(pickedId) ?? null : null
  // web/lab build: no live table — the simulated stepper ignores params anyway
  const runningNow = picked ? (IS_DESKTOP ? livePids.has(Number(picked.pid)) : true) : false

  const needle = q.trim().toLowerCase()
  const processes = all.filter((n) => n.count > 0).length
  const executions = all.reduce((a, n) => a + n.count, 0)
  const unsigned = all.filter((n) => n.signed === false).length
  const risky = all.filter((n) => n.risk === 'high').length
  const withDets = all.filter((n) => !!n.detections?.length).length

  const recent = useMemo(
    () => (events?.items ?? []).filter((e: LiveEvent) => e.type === 'process_create' || e.type === 'net_connect').slice(0, 7),
    [events],
  )

  const toggle = (id: string) => {
    setCollapsed((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  /* Verified kill: the engine re-checks image path + creation time against the
     live process before terminating, so we send exactly what the graph saw. */
  const proposeTermination = async () => {
    if (!picked || !activeId) return
    const image = picked.path || picked.image
    if (!picked.pid || !image || !picked.started) {
      pushToast('err', 'Missing process details', 'This node lacks pid / image path / start time — the engine verifies all three before terminating.')
      return
    }
    if (IS_DESKTOP && livePids.size > 0 && !livePids.has(Number(picked.pid))) {
      pushToast('err', 'Process already exited', `PID ${picked.pid} is not in the live process table anymore — re-pick it from the tree.`)
      return
    }
    setBusy(true)
    try {
      await liveApi.proposeResponse(
        'killproc',
        activeId,
        `Terminate ${picked.image} (PID ${picked.pid})`,
        `Terminate ${picked.image} (PID ${picked.pid}) on ${activeHost}. Verified against image path and creation time.`,
        { pid: Number(picked.pid), image, createdAt: picked.started },
      )
      pushToast('ok', 'Response proposed', 'Pending approval in the Response Center.')
    } catch (e) {
      pushToast('err', 'Proposal failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(false)
    }
  }

  /* Quarantine the process image (file-level): vault + remove from disk. */
  const proposeQuarantine = async () => {
    if (!picked || !activeId) return
    const path = picked.path || picked.image
    if (!path) {
      pushToast('err', 'No file path', 'This node has no image path to quarantine.')
      return
    }
    if (IS_DESKTOP && livePids.size > 0 && !livePids.has(Number(picked.pid))) {
      pushToast('err', 'Process already exited', `PID ${picked.pid} is not running anymore — the image file can only be quarantined while the process runs.`)
      return
    }
    setBusy(true)
    try {
      await liveApi.proposeResponse(
        'quarantine',
        activeId,
        `Quarantine ${picked.image}`,
        `AES-256-GCM vault ${path} and remove it from disk on ${activeHost}.`,
        { path, sha256: picked.hash ?? '' },
      )
      pushToast('ok', 'Response proposed', 'Pending approval in the Response Center.')
    } catch (e) {
      pushToast('err', 'Proposal failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <PageHead
        title="Process Explorer"
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> live process graph · built from process_create events
          </span>
        }
        actions={
          <select
            className="h-8 rounded-lg border border-border bg-bg px-2 text-[11.5px] text-fg outline-none focus:border-accent"
            value={activeId}
            onChange={(e) => { setEndpointId(e.target.value); setPickedId(null); setQ('') }}
            aria-label="Endpoint selector"
          >
            {(eps?.items ?? []).map((e) => <option key={e.id} value={e.id}>{e.hostname} ({e.id.slice(0, 8)})</option>)}
          </select>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Processes" value={processes} sub={`${executions} executions observed`} icon={<GitBranch size={13} />} />
        <StatCard label="Unsigned" value={unsigned} sub="no valid signature" icon={<ShieldAlert size={13} />} valueClass={unsigned ? 'text-warn' : undefined} />
        <StatCard label="High-risk" value={risky} sub="unsigned / shell interpreters" icon={<Radio size={13} />} valueClass={risky ? 'text-err' : undefined} />
        <StatCard label="With detections" value={withDets} sub="linked evidence" icon={<ShieldOff size={13} />} valueClass={withDets ? 'text-err' : undefined} />
      </div>

      {isLoading && <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Building graph…</div>}
      {isError && <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.</div>}

      {graph && roots.length === 0 && (
        <div className="rounded-xl border border-border bg-panel p-6">
          <EmptyState title="No process data for this host" sub="process_create events build the graph — run an agent with process scanning enabled." icon={<Network size={18} />} />
        </div>
      )}

      {graph && roots.length > 0 && (
        <div className="grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel p-3 lg:col-span-7">
            <div className="mb-2 flex items-center gap-2">
              <div className="relative flex-1">
                <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle" />
                <input
                  className={inputCls + ' pl-8'}
                  placeholder="Filter process name, PID, path, user…"
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                />
              </div>
              <span className="flex-none text-[10.5px] text-fg-subtle">{processes} processes</span>
            </div>
            <div className="max-h-[620px] select-none overflow-auto rounded-lg border border-border/60 p-1">
              {roots.map((r) => (
                <Node
                  key={r.id}
                  node={r}
                  depth={0}
                  selectedId={pickedId}
                  collapsed={collapsed}
                  needle={needle}
                  onToggle={toggle}
                  onPick={setPickedId}
                />
              ))}
            </div>
            <div className="mt-2 flex flex-wrap gap-3 text-[10px] text-fg-subtle">
              <span className="flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-ok" /> normal</span>
              <span className="flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-err" /> high risk</span>
              <span className="ml-auto">orange “unsigned” = no valid signature</span>
            </div>
          </div>

          <div className="col-span-12 lg:col-span-5">
            <div className="rounded-xl border border-border bg-panel p-4">
              {!picked && (
                <>
                  <SectionTitle>Process inspector</SectionTitle>
                  <EmptyState
                    title="No process selected"
                    sub="Pick any node to inspect its image path, user, start time, hash, signature, network activity and related detections."
                    icon={<GitBranch size={18} />}
                  />
                </>
              )}
              {picked && (
                <>
                  <div className="flex items-start gap-2">
                    <span className={cn('mt-1.5 h-2 w-2 flex-none rounded-full', picked.risk === 'high' ? 'bg-err' : 'bg-ok')} />
                    <div className="min-w-0 flex-1">
                      <div className="break-all font-mono text-[13px] font-semibold">{picked.image || (picked.count === 0 ? `exited parent (pid ${picked.pid})` : 'unknown image')}</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10.5px] text-fg-subtle">
                        <Mono>PID {picked.pid}</Mono>
                        {picked.ppid && <><span>·</span><Mono>parent {picked.ppid}</Mono></>}
                        <span>·</span>
                        <span>{signatureLabel(picked)}</span>
                        {picked.risk && <><span>·</span><span className={picked.risk === 'high' ? 'text-err' : ''}>risk {picked.risk}</span></>}
                      </div>
                    </div>
                  </div>

                  <div className="mt-3">
                    <KV
                      rows={[
                        { k: 'Status', v: runningNow ? 'running now' : 'exited / not in live table' },
                        { k: 'Image path', v: picked.path || picked.image, mono: true },
                        { k: 'User', v: picked.user || 'not captured', mono: true },
                        { k: 'Started', v: startedLabel(picked.started) },
                        { k: 'SHA-256', v: picked.hash || 'not captured', mono: true },
                        { k: 'Signature', v: signatureLabel(picked) },
                        ...(picked.cmdline ? [{ k: 'Command line', v: picked.cmdline, mono: true }] : []),
                      ]}
                    />
                  </div>

                  {!!picked.net?.length && (
                    <div className="mt-3">
                      <SectionTitle>Network activity</SectionTitle>
                      {picked.net.map((n, i) => (
                        <div key={`${n.destination}:${n.port}:${i}`} className="flex items-center gap-2 border-b border-border/60 py-1.5 font-mono text-[11px] last:border-0">
                          <Network size={11} className="flex-none text-fg-subtle" />
                          <span className="truncate">{n.destination}</span>
                          <span className="ml-auto flex-none text-[10px] text-fg-subtle">{n.port}{n.protocol ? `/${n.protocol}` : ''}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {!!picked.detections?.length && (
                    <div className="mt-3">
                      <SectionTitle>Related detections</SectionTitle>
                      {picked.detections.map((d) => (
                        <button
                          key={d.id}
                          onClick={() => navigate('/detections')}
                          className="flex w-full items-center gap-2 border-b border-border/60 py-1.5 text-left last:border-0 hover:bg-panel-2"
                        >
                          <SevBadge sev={d.sev} />
                          <Mono className="text-[10px] text-fg-subtle">{d.id.slice(0, 8)}</Mono>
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
                      disabled={!canRespond || busy || !runningNow}
                      onClick={proposeTermination}
                      title={runningNow ? 'Propose terminating this process (verified by pid + image + start time)' : 'Process is not running anymore'}
                    >
                      <Wrench size={12} /> {busy ? 'Proposing…' : 'Terminate'}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={!canRespond || busy || !runningNow}
                      onClick={proposeQuarantine}
                      title={runningNow ? 'Propose vaulting the image file (AES-GCM)' : 'Process is not running anymore'}
                    >
                      <Lock size={12} /> Quarantine image
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => navigate(`/endpoints/${activeId}`)}>Host view</Button>
                  </div>
                  {!runningNow && (
                    <div className="mt-1.5 text-[10px] leading-snug text-fg-subtle">
                      Exited or not in the live table — only processes running right now can be terminated or quarantined.
                    </div>
                  )}
                </>
              )}
            </div>

            <div className="mt-3 rounded-xl border border-border bg-panel p-4">
              <SectionTitle right={<button onClick={() => navigate('/events')} className="text-[10.5px] font-semibold text-accent hover:underline">Event Explorer</button>}>
                Recent process-adjacent telemetry
              </SectionTitle>
              {recent.length === 0 && <div className="py-2 text-[11.5px] text-fg-subtle">No recent process or network events.</div>}
              {recent.map((e) => (
                <div key={e.id} className="flex items-center gap-2 border-b border-border/60 py-1.5 last:border-0">
                  <Mono className="flex-none text-[9.5px] text-fg-subtle">{ago(new Date(e.ts).getTime())}</Mono>
                  <span className="min-w-0 flex-1 truncate font-mono text-[10.5px] text-fg-muted">{e.label}</span>
                  <span className="flex-none text-[9px] uppercase text-fg-subtle">{e.type}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
