import { NavLink } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  Activity, FileText, Fingerprint, Flame, GitBranch, Globe, LayoutDashboard, ListChecks, Monitor,
  PanelLeftClose, PanelLeftOpen, ScrollText, Search, Settings, Shield, ShieldAlert, Wrench,
} from 'lucide-react'
import { useUi } from '../../stores/ui'
import { useData } from '../../stores/data'
import { liveApi } from '../../lib/liveApi'
import { IS_DESKTOP } from '../../lib/desktop'
import { cn } from '../../lib/cn'
import { Avatar } from '../ui'
import type { Role } from '../../mock/types'

interface NavItem {
  to: string
  label: string
  icon: typeof Monitor
  badge?: number
  adminOnly?: boolean
}

interface NavGroup {
  label: string
  items: NavItem[]
}

export function Sidebar() {
  const collapsed = useUi((s) => s.sidebarCollapsed)
  const toggle = useUi((s) => s.toggleSidebar)
  const session = useUi((s) => s.session)
  const role = session?.role

  const detections = useData((s) => s.detections)
  const incidents = useData((s) => s.incidents)
  const proposals = useData((s) => s.proposals)

  /* Live sessions count from the API; demo sessions from the mock store. */
  const isLive = session?.source === 'live'
  const { data: liveDets } = useQuery({
    queryKey: ['live-badge-detections'],
    queryFn: () => liveApi.detections({ status: 'new', limit: 1 }),
    refetchInterval: 6000,
    enabled: isLive,
  })
  const { data: liveInc } = useQuery({
    queryKey: ['live-badge-incidents'],
    queryFn: () => liveApi.incidents({ limit: 100 }),
    refetchInterval: 6000,
    enabled: isLive,
  })
  const { data: liveResp } = useQuery({
    queryKey: ['live-badge-responses'],
    queryFn: () => liveApi.responses(),
    refetchInterval: 6000,
    enabled: isLive,
  })

  const newDets = isLive
    ? liveDets?.total ?? 0
    : detections.filter((d) => d.status === 'new').length
  const openIncs = isLive
    ? (liveInc?.items ?? []).filter((i) => i.status === 'open' || i.status === 'investigating').length
    : incidents.filter((i) => i.status === 'open' || i.status === 'investigating').length
  const pendingProps = isLive
    ? (liveResp?.items ?? []).filter((p) => p.status === 'pending').length
    : proposals.filter((p) => p.status === 'pending').length

  const groups: NavGroup[] = [
    {
      label: 'Operations',
      items: [
        { to: '/', label: 'Overview', icon: LayoutDashboard },
        { to: '/endpoints', label: IS_DESKTOP ? 'This Device' : 'Endpoints', icon: Monitor },
      ],
    },
    {
      label: 'Detect',
      items: [
        { to: '/detections', label: 'Detection Center', icon: ShieldAlert, badge: newDets },
        { to: '/process', label: 'Process Explorer', icon: GitBranch },
        { to: '/events', label: 'Event Explorer', icon: Search },
        { to: '/entities', label: 'Entities', icon: Fingerprint },
        { to: '/incidents', label: 'Incidents', icon: Flame, badge: openIncs },
      ],
    },
    {
      label: 'Intelligence',
      items: [
        { to: '/intel', label: 'Threat Intelligence', icon: Globe },
        { to: '/rules', label: 'Detection Rules', icon: ListChecks },
      ],
    },
    {
      label: 'Respond',
      items: [{ to: '/response', label: 'Response Center', icon: Wrench, badge: pendingProps }],
    },
    {
      label: 'Admin',
      items: [
        // fleet enrollment UI only makes sense in the lab deployment
        ...(IS_DESKTOP
          ? [{ to: '/collector', label: 'Collector', icon: Activity } as NavItem]
          : [{ to: '/agents', label: 'Agent Management', icon: Activity } as NavItem]),
        { to: '/reports', label: 'Reports', icon: FileText },
        { to: '/audit', label: 'Audit Log', icon: ScrollText, adminOnly: true },
        { to: '/settings', label: 'Settings', icon: Settings },
      ],
    },
  ]

  const visible = (item: NavItem, r: Role | undefined) => !item.adminOnly || r === 'admin'

  return (
    <aside
      className={cn(
        'flex h-full flex-none flex-col border-r border-border bg-sidebar transition-[width] duration-150',
        collapsed ? 'w-[58px]' : 'w-[226px]',
      )}
    >
      <div className={cn('flex items-center gap-2.5 border-b border-border/70 px-3', collapsed ? 'justify-center py-3.5' : 'py-3')}>
        <span className="flex h-8 w-8 flex-none items-center justify-center rounded-lg bg-accent-soft text-accent">
          <Shield size={17} strokeWidth={2.2} />
        </span>
        {!collapsed && (
          <div className="min-w-0">
            <div className="truncate text-[14px] font-bold leading-tight tracking-tight">
              Kyo <span className="text-accent">EDR</span>
            </div>
            <div className="truncate text-[10px] text-fg-subtle">{IS_DESKTOP ? 'this device' : 'BLUE security lab'}</div>
          </div>
        )}
      </div>

      <nav className="flex-1 overflow-y-auto px-2 py-2">
        {groups.map((g) => (
          <div key={g.label} className="mb-1">
            {!collapsed && <div className="px-2.5 pb-1 pt-2.5 text-[9.5px] font-bold uppercase tracking-[0.1em] text-fg-subtle">{g.label}</div>}
            {collapsed && <div className="mx-2 my-2 border-t border-border/70 first:hidden" />}
            {g.items.filter((i) => visible(i, role)).map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === '/'}
                title={collapsed ? item.label : undefined}
                className={({ isActive }) =>
                  cn(
                    'mb-0.5 flex items-center gap-2.5 rounded-lg px-2.5 py-[7px] text-[12.5px] font-medium transition-colors',
                    collapsed && 'justify-center px-0',
                    isActive ? 'bg-accent-soft text-accent' : 'text-fg-muted hover:bg-panel-2 hover:text-fg',
                  )
                }
              >
                <item.icon size={16} strokeWidth={2} className="flex-none" />
                {!collapsed && <span className="truncate">{item.label}</span>}
                {!collapsed && !!item.badge && (
                  <span className="ml-auto rounded-full bg-err px-1.5 py-px text-[10px] font-bold leading-[14px] text-accent-contrast">{item.badge}</span>
                )}
              </NavLink>
            ))}
          </div>
        ))}
      </nav>

      <div className="border-t border-border/70 p-2">
        <button
          onClick={toggle}
          className={cn('flex w-full items-center gap-2.5 rounded-lg px-2.5 py-[7px] text-[12px] font-medium text-fg-subtle hover:bg-panel-2 hover:text-fg', collapsed && 'justify-center px-0')}
          title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
          {!collapsed && 'Collapse'}
        </button>
        {session && (
          <div
            className={cn(
              'mt-1.5 flex items-center gap-2 rounded-xl border border-border/60 bg-panel-2/40 px-2 py-1.5',
              collapsed && 'justify-center border-transparent bg-transparent px-0',
            )}
            title={session.email}
          >
            <Avatar name={session.name} />
            {!collapsed && (
              <div className="min-w-0 flex-1">
                <div className="truncate text-[11.5px] font-semibold leading-tight">{session.name}</div>
                <div className="truncate text-[9.5px] text-fg-subtle">{session.email}</div>
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  )
}
