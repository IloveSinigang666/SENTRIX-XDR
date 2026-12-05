/* Entities page (Phase 1 XDR foundation): users, IPs and domains the EDR
   observed, as a cross-domain graph. Click an entity to see every event that
   touched it - the building block for correlating signals across sources. */
import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Fingerprint, Globe, Network, Search, UserRound } from 'lucide-react'
import { liveApi } from '../../lib/liveApi'
import { ago } from '../../lib/time'
import { EmptyState, GenericPill, Mono, PageHead, inputCls } from '../../components/ui'
import { cn } from '../../lib/cn'

type Entity = { id: string; type: string; key: string; firstSeen: string; lastSeen: string; risk: number }
type Ev = { endpointId: string; ts: string; type: string; label: string; payload: unknown }

const TYPES = [
  { id: '', label: 'All', icon: Fingerprint },
  { id: 'user', label: 'Users', icon: UserRound },
  { id: 'ip', label: 'IPs', icon: Network },
  { id: 'domain', label: 'Domains', icon: Globe },
]

function typeIcon(t: string) {
  return TYPES.find((x) => x.id === t)?.icon ?? Fingerprint
}

export function Entities() {
  const [type, setType] = useState('')
  const [q, setQ] = useState('')
  const [selected, setSelected] = useState<Entity | null>(null)

  const { data, isLoading } = useQuery({
    queryKey: ['entities', type, q],
    queryFn: () => liveApi.entities(type, q),
    refetchInterval: 15000,
  })
  const items = useMemo(() => data?.items ?? [], [data])

  const { data: evData, isLoading: evLoading } = useQuery({
    queryKey: ['entity-events', selected?.key],
    queryFn: () => liveApi.entityEvents(selected!.key),
    enabled: !!selected,
  })
  const events = evData?.items ?? []

  return (
    <div className="px-4 py-4 sm:px-6 lg:px-8">
      <PageHead
        title="Entities"
        sub="Users, IPs and domains observed across telemetry - the cross-domain graph correlations build on."
      />

      <div className="mt-4 flex flex-wrap items-center gap-2">
        {TYPES.map((t) => (
          <button
            key={t.id}
            onClick={() => setType(t.id)}
            className={cn(
              'flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-[11px] font-semibold transition-colors',
              type === t.id
                ? 'border-accent bg-accent-soft text-accent'
                : 'border-border bg-panel text-fg-muted hover:text-fg',
            )}
          >
            <t.icon size={12} /> {t.label}
          </button>
        ))}
        <div className="relative ml-auto w-full sm:w-64">
          <Search size={13} className="absolute left-3 top-1/2 -translate-y-1/2 text-fg-subtle" />
          <input
            className={cn(inputCls, 'pl-9')}
            placeholder="Filter entities..."
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
        </div>
      </div>

      <div className="mt-4 grid grid-cols-12 gap-4">
        <div className={cn('col-span-12', selected && 'lg:col-span-7')}>
          <div className="rounded-xl border border-border bg-panel">
            {isLoading ? (
              <div className="p-6 text-center text-[11.5px] text-fg-subtle">Loading entities...</div>
            ) : items.length === 0 ? (
              <EmptyState
                title="No entities yet"
                sub="Users, IPs and domains appear here as telemetry flows."
                icon={<Fingerprint size={16} />}
              />
            ) : (
              <div className="divide-y divide-border">
                {items.map((e) => {
                  const Icon = typeIcon(e.type)
                  return (
                    <button
                      key={e.id}
                      onClick={() => setSelected(e)}
                      className={cn(
                        'flex w-full items-center gap-3 px-3.5 py-2.5 text-left transition-colors hover:bg-bg',
                        selected?.id === e.id && 'bg-bg',
                      )}
                    >
                      <span className="flex h-7 w-7 flex-none items-center justify-center rounded-lg bg-panel-2 text-fg-subtle">
                        <Icon size={13} />
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-[12px] font-semibold text-fg">{e.key}</span>
                        <span className="block text-[10px] text-fg-subtle">
                          first seen {ago(new Date(e.firstSeen).getTime())} - last touch {ago(new Date(e.lastSeen).getTime())}
                        </span>
                      </span>
                      <GenericPill className="pill-progress">{e.type}</GenericPill>
                    </button>
                  )
                })}
              </div>
            )}
          </div>
        </div>

        {selected && (
          <div className="col-span-12 lg:col-span-5">
            <div className="rounded-xl border border-border bg-panel p-4">
              <div className="flex items-center gap-2">
                <Fingerprint size={14} className="text-accent" />
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[13px] font-bold text-fg">{selected.key}</div>
                  <div className="text-[10px] text-fg-subtle">{selected.type} entity</div>
                </div>
                <button
                  onClick={() => setSelected(null)}
                  className="rounded-full border border-border px-2 py-0.5 text-[10px] text-fg-subtle hover:text-fg"
                >
                  close
                </button>
              </div>
              <div className="mt-3 rounded-lg border border-border bg-bg p-2.5">
                <Mono className="text-[10px] text-fg-subtle">recent events touching this entity</Mono>
                <div className="mt-1.5 max-h-[420px] space-y-1.5 overflow-y-auto">
                  {evLoading && <div className="text-[10.5px] text-fg-subtle">Loading...</div>}
                  {events.map((e: Ev, i: number) => (
                    <div key={i} className="rounded-lg border border-border bg-panel px-2.5 py-1.5">
                      <div className="flex items-center gap-2">
                        <GenericPill className="pill-progress">{e.type}</GenericPill>
                        <span className="ml-auto text-[9.5px] text-fg-subtle">{ago(new Date(e.ts).getTime())}</span>
                      </div>
                      <div className="mt-0.5 truncate text-[10.5px] text-fg-muted" title={e.label}>{e.label}</div>
                    </div>
                  ))}
                  {!evLoading && events.length === 0 && (
                    <div className="text-[10.5px] text-fg-subtle">No events in the retained window.</div>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
