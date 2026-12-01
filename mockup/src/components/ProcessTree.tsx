import { useState, type ReactNode } from 'react'
import { ChevronRight } from 'lucide-react'
import type { ProcessNode } from '../mock/types'
import { cn } from '../lib/cn'

const RISK_DOT: Record<ProcessNode['risk'], string> = {
  ok: 'bg-ok',
  low: 'bg-info',
  medium: 'bg-warn',
  high: 'bg-err',
}

function toggle(set: Set<number>, pid: number): Set<number> {
  const next = new Set(set)
  if (next.has(pid)) next.delete(pid)
  else next.add(pid)
  return next
}

export function ProcessTree({
  root, onSelect, selectedPid, filter = '', compact = false,
}: {
  root: ProcessNode
  onSelect?: (node: ProcessNode) => void
  selectedPid?: number | null
  filter?: string
  compact?: boolean
}) {
  const [open, setOpen] = useState<Set<number>>(() => {
    const s = new Set<number>()
    const walk = (n: ProcessNode) => {
      if (n.kids.length) s.add(n.pid)
      n.kids.forEach(walk)
    }
    walk(root)
    return s
  })

  const needle = filter.trim().toLowerCase()
  const visible = (n: ProcessNode): boolean =>
    !needle || `${n.n} ${n.pid} ${n.path} ${n.user}`.toLowerCase().includes(needle) || n.kids.some(visible)

  const renderNode = (n: ProcessNode, depth: number): ReactNode => {
    if (!visible(n)) return null
    const isOpen = needle ? true : open.has(n.pid)
    const hasKids = n.kids.length > 0
    return (
      <div key={`${n.pid}-${depth}`}>
        <div
          onClick={() => onSelect?.(n)}
          className={cn(
            'group flex cursor-pointer items-center gap-1.5 rounded-md border border-transparent px-1.5 py-[5px] font-mono text-[12px] hover:bg-panel-2',
            selectedPid === n.pid && 'border-accent bg-accent-soft',
          )}
        >
          <button
            onClick={(e) => {
              e.stopPropagation()
              if (hasKids) setOpen((s) => toggle(s, n.pid))
            }}
            className={cn('flex h-4 w-4 flex-none items-center justify-center rounded text-fg-subtle hover:bg-panel-2 hover:text-fg', !hasKids && 'invisible')}
            aria-label={isOpen ? 'Collapse' : 'Expand'}
            tabIndex={-1}
          >
            <ChevronRight size={12} className={cn('transition-transform', isOpen && 'rotate-90')} />
          </button>
          <span className={cn('h-1.5 w-1.5 flex-none rounded-full', RISK_DOT[n.risk])} title={`risk: ${n.risk}`} />
          <span className={cn('truncate font-semibold', n.risk === 'high' && 'text-err')}>{n.n}</span>
          <span className="flex-none text-[10px] text-fg-subtle">{n.pid}</span>
          {!compact && <span className="hidden truncate text-[10.5px] text-fg-subtle sm:inline">{n.user}</span>}
          {n.sig === 'unsigned' && <span className="flex-none rounded bg-warn/15 px-1 text-[9px] font-bold uppercase text-warn">unsigned</span>}
          {!!n.dets?.length && <span className="flex-none rounded bg-err/15 px-1 text-[9px] font-bold text-err">{n.dets.length}</span>}
        </div>
        {hasKids && isOpen && (
          <div className="ml-[13px] border-l border-dashed border-border pl-2">
            {n.kids.map((k) => renderNode(k, depth + 1))}
          </div>
        )}
      </div>
    )
  }

  return <div className={cn('select-none', compact && 'text-[11.5px]')}>{renderNode(root, 0)}</div>
}
