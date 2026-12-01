/* Process Explorer on live data (Phase 4): parent/child tree built from
   process_create events stored by the ingest pipeline. */
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { ChevronDown, ChevronRight, Network, Radio } from 'lucide-react'
import { liveApi, type LiveProcessGraph } from '../../lib/liveApi'
import { cn } from '../../lib/cn'
import { Button, EmptyState, Mono, PageHead, SectionTitle, StatCard } from '../../components/ui'

type TreeNode = {
  image: string
  name: string
  user?: string
  cmdline?: string
  count: number
  risk?: string
  children: TreeNode[]
}

function buildTree(graph: LiveProcessGraph): TreeNode[] {
  const byId = new Map<string, TreeNode>()
  for (const n of graph.nodes) {
    byId.set(n.pid, { image: n.pid, name: n.image, user: n.user, cmdline: n.cmdline, count: n.count, risk: n.risk, children: [] })
  }
  const roots: TreeNode[] = []
  for (const e of graph.edges) {
    const parent = byId.get(e.from)
    const child = byId.get(e.to)
    if (!parent || !child) continue
    parent.children.push(child)
  }
  const hasParent = new Set(graph.edges.map((e) => e.to))
  for (const [pid, n] of byId) {
    if (!hasParent.has(pid)) roots.push(n)
  }
  return roots
}

function Node({ node, depth, onPick }: { node: TreeNode; depth: number; onPick: (n: TreeNode) => void }) {
  const [open, setOpen] = useState(true)
  const hasKids = node.children.length > 0
  return (
    <div>
      <div
        onClick={() => onPick(node)}
        className={cn(
          'flex cursor-pointer items-center gap-1.5 rounded-md px-1 py-0.5 hover:bg-panel-2',
          node.risk === 'high' && 'bg-err/5',
        )}
        style={{ paddingLeft: depth * 16 + 4 }}
      >
        {hasKids
          ? <button onClick={(e) => { e.stopPropagation(); setOpen((v) => !v) }} className="text-fg-subtle">
              {open ? <ChevronDown size={11} /> : <ChevronRight size={11} />}
            </button>
          : <span className="w-[11px]" />}
        <span className={cn('h-1.5 w-1.5 rounded-full', node.risk === 'high' ? 'bg-err' : hasKids ? 'bg-ok' : 'bg-fg-subtle')} />
        <Mono className="text-[11.5px] font-semibold">{node.name}</Mono>
        {node.count > 0 && <span className="font-mono text-[9.5px] text-fg-subtle">×{node.count}</span>}
        {node.risk === 'high' && <span className="rounded bg-err/15 px-1 text-[8.5px] font-bold text-err">unsigned</span>}
        {node.user && <span className="font-mono text-[9.5px] text-fg-subtle">{node.user}</span>}
      </div>
      {open && hasKids && node.children.map((c, i) => <Node key={i} node={c} depth={depth + 1} onPick={onPick} />)}
    </div>
  )
}

export function LiveProcessExplorer() {
  const navigate = useNavigate()
  const [endpointId, setEndpointId] = useState<string | null>(null)

  const { data: eps } = useQuery({
    queryKey: ['live-endpoints-lite'],
    queryFn: () => liveApi.endpoints({ limit: 200 }),
    staleTime: 30_000,
  })

  const activeId = endpointId ?? eps?.items[0]?.id ?? ''

  const { data: graph, isLoading, isError, error } = useQuery({
    queryKey: ['live-process-graph', activeId],
    queryFn: () => liveApi.processGraph(activeId),
    refetchInterval: 10_000,
    retry: 1,
    enabled: !!activeId,
  })

  const [picked, setPicked] = useState<TreeNode | null>(null)
  const roots = useMemo(() => (graph ? buildTree(graph) : []), [graph])
  const totalProcs = graph?.nodes.reduce((a, n) => a + n.count, 0) ?? 0
  const risky = graph?.nodes.filter((n) => n.risk === 'high').length ?? 0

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
            onChange={(e) => { setEndpointId(e.target.value); setPicked(null) }}
            aria-label="Endpoint selector"
          >
            {(eps?.items ?? []).map((e) => <option key={e.id} value={e.id}>{e.hostname} ({e.id.slice(0, 8)})</option>)}
          </select>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Process images" value={graph?.nodes.length ?? 0} sub="distinct in graph" icon={<Network size={13} />} />
        <StatCard label="Edges" value={graph?.edges.length ?? 0} sub="parent/child links" icon={<Network size={13} />} />
        <StatCard label="Executions" value={totalProcs} sub="process_create events" icon={<Radio size={13} />} />
        <StatCard label="Flagged" value={risky} sub="script/shell interpreters" icon={<Radio size={13} />} valueClass={risky ? 'text-err' : undefined} />
      </div>

      {isLoading && <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Building graph…</div>}
      {isError && <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.</div>}

      {graph && roots.length === 0 && (
        <div className="rounded-xl border border-border bg-panel p-6">
          <EmptyState title="No process data for this host" sub="process_create events build the graph — run the eventgen or an agent that observes process creation." icon={<Network size={18} />} />
        </div>
      )}

      {graph && roots.length > 0 && (
        <div className="grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel p-3 lg:col-span-7">
            <SectionTitle>Process tree</SectionTitle>
            <div className="mt-1 max-h-[520px] overflow-y-auto">
              {roots.map((r, i) => <Node key={i} node={r} depth={0} onPick={setPicked} />)}
            </div>
            <div className="mt-2 border-t border-border pt-2 text-[9.5px] text-fg-subtle">
              red = script/shell interpreter observed · ×N = executions seen
            </div>
          </div>

          <div className="col-span-12 rounded-xl border border-border bg-panel p-3.5 lg:col-span-5">
            <SectionTitle>Inspector</SectionTitle>
            {!picked && <div className="text-[11.5px] text-fg-subtle">Select a node to inspect.</div>}
            {picked && (
              <div className="mt-1 space-y-2 text-[11.5px]">
                <div className="flex justify-between border-b border-border/60 py-1.5"><span className="text-fg-subtle">Image</span><Mono className="max-w-[220px] break-all text-right">{picked.image}</Mono></div>
                <div className="flex justify-between border-b border-border/60 py-1.5"><span className="text-fg-subtle">Executions</span><Mono>{picked.count}</Mono></div>
                {picked.user && <div className="flex justify-between border-b border-border/60 py-1.5"><span className="text-fg-subtle">User</span><Mono>{picked.user}</Mono></div>}
                {picked.cmdline && (
                  <div>
                    <div className="text-fg-subtle">Command line</div>
                    <div className="mt-1 break-all rounded-md border border-border bg-bg p-2 font-mono text-[10.5px] text-fg-muted">{picked.cmdline}</div>
                  </div>
                )}
                <Button size="sm" variant="ghost" className="w-full" onClick={() => navigate('/events')}>Hunt in Event Explorer</Button>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
