import { useMemo, useState, type ReactNode } from 'react'
import { ArrowDown, ArrowUp, ChevronsUpDown } from 'lucide-react'
import { cn } from '../lib/cn'

export interface Column<T> {
  key: string
  header: ReactNode
  render: (row: T) => ReactNode
  sortValue?: (row: T) => string | number
  align?: 'left' | 'right'
  className?: string
}

interface Props<T> {
  columns: Column<T>[]
  rows: T[]
  rowKey: (row: T) => string
  onRowClick?: (row: T) => void
  selectedKey?: string | null
  emptyText?: string
  initialSortKey?: string
  initialSortDir?: 'asc' | 'desc'
  maxHeightClass?: string
}

export function DataTable<T>({
  columns, rows, rowKey, onRowClick, selectedKey, emptyText = 'No records match the current filters.',
  initialSortKey, initialSortDir = 'desc', maxHeightClass = 'max-h-[560px]',
}: Props<T>) {
  const [sortKey, setSortKey] = useState<string | null>(initialSortKey ?? null)
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>(initialSortDir)

  const sorted = useMemo(() => {
    const col = columns.find((c) => c.key === sortKey)
    if (!col?.sortValue) return rows
    const sv = col.sortValue
    const copy = [...rows]
    copy.sort((a, b) => {
      const va = sv(a)
      const vb = sv(b)
      const cmp = typeof va === 'number' && typeof vb === 'number' ? va - vb : String(va).localeCompare(String(vb))
      return sortDir === 'asc' ? cmp : -cmp
    })
    return copy
  }, [rows, columns, sortKey, sortDir])

  const toggleSort = (col: Column<T>) => {
    if (!col.sortValue) return
    if (sortKey === col.key) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))
    else {
      setSortKey(col.key)
      setSortDir('desc')
    }
  }

  return (
    <div className={cn('overflow-auto rounded-lg', maxHeightClass)}>
      <table className="w-full border-collapse">
        <thead>
          <tr>
            {columns.map((col) => (
              <th
                key={col.key}
                onClick={() => toggleSort(col)}
                className={cn(
                  'sticky top-0 z-[2] whitespace-nowrap border-b border-border bg-panel px-2.5 py-2 text-left text-[10.5px] font-bold uppercase tracking-[0.06em] text-fg-subtle',
                  col.sortValue && 'cursor-pointer select-none hover:text-fg-muted',
                  col.align === 'right' && 'text-right',
                )}
              >
                <span className="inline-flex items-center gap-1">
                  {col.header}
                  {col.sortValue && (sortKey === col.key ? (sortDir === 'asc' ? <ArrowUp size={11} /> : <ArrowDown size={11} />) : <ChevronsUpDown size={11} className="opacity-40" />)}
                </span>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {sorted.map((row) => {
            const key = rowKey(row)
            return (
              <tr
                key={key}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
                className={cn(
                  'border-b border-border/70 last:border-0',
                  onRowClick && 'cursor-pointer',
                  onRowClick && 'hover:bg-panel-2',
                  selectedKey === key && 'bg-accent-soft',
                )}
              >
                {columns.map((col) => (
                  <td
                    key={col.key}
                    className={cn('px-2.5 py-[7px] align-middle text-[12.5px]', col.align === 'right' && 'text-right', col.className)}
                  >
                    {col.render(row)}
                  </td>
                ))}
              </tr>
            )
          })}
          {sorted.length === 0 && (
            <tr>
              <td colSpan={columns.length} className="px-3 py-8 text-center text-[12px] text-fg-subtle">
                {emptyText}
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  )
}
