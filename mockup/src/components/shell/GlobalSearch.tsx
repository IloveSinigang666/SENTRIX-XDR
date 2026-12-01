import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Flame, Globe, ListChecks, Monitor, Search, ShieldAlert } from 'lucide-react'
import { useUi } from '../../stores/ui'
import { useData } from '../../stores/data'
import { cn } from '../../lib/cn'
import { MonoBadge } from '../ui'

interface Result {
  key: string
  label: string
  sub: string
  kind: 'Endpoint' | 'Detection' | 'Incident' | 'Rule' | 'IOC'
  go: () => void
}

const KIND_ICON = {
  Endpoint: Monitor,
  Detection: ShieldAlert,
  Incident: Flame,
  Rule: ListChecks,
  IOC: Globe,
}

export function GlobalSearch() {
  const open = useUi((s) => s.cmdkOpen)
  const setCmdk = useUi((s) => s.setCmdk)
  const navigate = useNavigate()

  const endpoints = useData((s) => s.endpoints)
  const detections = useData((s) => s.detections)
  const incidents = useData((s) => s.incidents)
  const rules = useData((s) => s.rules)
  const iocs = useData((s) => s.iocs)
  const setFocusDetection = useData((s) => s.setFocusDetection)
  const setFocusIncident = useData((s) => s.setFocusIncident)

  const [q, setQ] = useState('')
  const [active, setActive] = useState(0)

  useEffect(() => {
    if (open) {
      setQ('')
      setActive(0)
    }
  }, [open])

  const results = useMemo<Result[]>(() => {
    const needle = q.trim().toLowerCase()
    if (!needle) return []
    const all: Result[] = [
      ...endpoints.map((e) => ({
        key: `ep-${e.id}`, label: e.hostname, sub: `${e.id} · ${e.ip} · ${e.os}`, kind: 'Endpoint' as const,
        go: () => { navigate(`/endpoints/${e.id}`); setCmdk(false) },
      })),
      ...detections.slice(0, 120).map((d) => ({
        key: `det-${d.id}`, label: `${d.id} · ${d.title}`, sub: `${d.endpointId} · ${d.sev} · ${d.status}`, kind: 'Detection' as const,
        go: () => { setFocusDetection(d.id); navigate('/detections'); setCmdk(false) },
      })),
      ...incidents.map((i) => ({
        key: `inc-${i.id}`, label: `${i.id} · ${i.title}`, sub: `${i.status} · ${i.endpointIds.join(', ')}`, kind: 'Incident' as const,
        go: () => { setFocusIncident(i.id); navigate('/incidents'); setCmdk(false) },
      })),
      ...rules.map((r) => ({
        key: `rule-${r.id}`, label: `${r.id} · ${r.name}`, sub: `${r.format} · v${r.version} · ${r.enabled ? 'enabled' : 'disabled'}`, kind: 'Rule' as const,
        go: () => { navigate('/rules'); setCmdk(false) },
      })),
      ...iocs.map((i) => ({
        key: `ioc-${i.value}`, label: i.value, sub: `${i.type} · ${i.verdict} · ${i.sources.join(', ')}`, kind: 'IOC' as const,
        go: () => { navigate('/intel'); setCmdk(false) },
      })),
    ]
    return all.filter((r) => r.label.toLowerCase().includes(needle) || r.sub.toLowerCase().includes(needle)).slice(0, 14)
  }, [q, endpoints, detections, incidents, rules, iocs, navigate, setCmdk, setFocusDetection, setFocusIncident])

  useEffect(() => {
    setActive(0)
  }, [q])

  if (!open) return null

  const pick = (r: Result | undefined) => {
    if (r) r.go()
  }

  return (
    <div className="fixed inset-0 z-[110] flex items-start justify-center bg-black/55 px-4 pt-[12vh] anim-fade" onClick={() => setCmdk(false)}>
      <div className="w-full max-w-[600px] overflow-hidden rounded-xl border border-border bg-panel shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center gap-2.5 border-b border-border px-3.5 py-2.5">
          <Search size={15} className="text-fg-subtle" />
          <input
            autoFocus
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') { e.preventDefault(); setActive((a) => Math.min(a + 1, results.length - 1)) }
              if (e.key === 'ArrowUp') { e.preventDefault(); setActive((a) => Math.max(a - 1, 0)) }
              if (e.key === 'Enter') { e.preventDefault(); pick(results[active]) }
              if (e.key === 'Escape') setCmdk(false)
            }}
            placeholder="Search endpoints, detections, incidents, rules, IOCs…"
            className="flex-1 bg-transparent text-[13px] text-fg outline-none placeholder:text-fg-subtle"
          />
          <MonoBadge>esc</MonoBadge>
        </div>
        <div className="max-h-[52vh] overflow-y-auto p-1.5">
          {q.trim() === '' && (
            <div className="px-3 py-6 text-center text-[12px] text-fg-subtle">
              Type to search across all objects.<br />
              <span className="text-[11px]">Try “WS-LAB”, “beacon”, “INC-2041”, “T1059”, “185.220”</span>
            </div>
          )}
          {q.trim() !== '' && results.length === 0 && (
            <div className="px-3 py-6 text-center text-[12px] text-fg-subtle">No matches for “{q}”.</div>
          )}
          {results.map((r, i) => {
            const Icon = KIND_ICON[r.kind]
            return (
              <button
                key={r.key}
                onMouseEnter={() => setActive(i)}
                onClick={() => pick(r)}
                className={cn('flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left', i === active ? 'bg-accent-soft' : 'hover:bg-panel-2')}
              >
                <span className={cn('flex h-6 w-6 flex-none items-center justify-center rounded-md', i === active ? 'bg-accent text-white' : 'bg-panel-2 text-fg-subtle')}>
                  <Icon size={13} />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[12.5px] font-medium text-fg">{r.label}</span>
                  <span className="block truncate text-[11px] text-fg-subtle">{r.sub}</span>
                </span>
                <span className="flex-none text-[10px] uppercase tracking-wide text-fg-subtle">{r.kind}</span>
              </button>
            )
          })}
        </div>
        <div className="flex items-center gap-3 border-t border-border px-3 py-1.5 text-[10.5px] text-fg-subtle">
          <span><MonoBadge>↑↓</MonoBadge> navigate</span>
          <span><MonoBadge>↵</MonoBadge> open</span>
          <span><MonoBadge>esc</MonoBadge> close</span>
          <span className="ml-auto">SIM data · mockup search</span>
        </div>
      </div>
    </div>
  )
}
