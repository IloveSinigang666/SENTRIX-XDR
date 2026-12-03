import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Bell, CheckCheck, FlaskConical, LogOut, MonitorSmartphone, Moon, Search, ShieldAlert, Sun, UserCog } from 'lucide-react'
import { useUi } from '../../stores/ui'
import { cn } from '../../lib/cn'
import { ago } from '../../lib/time'
import { centerOf } from '../../lib/pointer'
import { IS_DESKTOP } from '../../lib/desktop'
import { Avatar, Kbd } from '../ui'
import { WindowControls } from './WindowControls'
import { roleLabel } from '../../lib/rbac'
import type { Notification } from '../../mock/types'

const SEV_DOT: Record<string, string> = {
  critical: 'bg-err',
  high: 'bg-warn',
  medium: 'bg-[#eab308]',
  low: 'bg-info',
  info: 'bg-fg-subtle',
}

export function Topbar() {
  const navigate = useNavigate()
  const theme = useUi((s) => s.theme)
  const toggleTheme = useUi((s) => s.toggleTheme)
  const session = useUi((s) => s.session)
  const logout = useUi((s) => s.logout)
  const notifications = useUi((s) => s.notifications)
  const markAllRead = useUi((s) => s.markAllRead)
  const markRead = useUi((s) => s.markRead)
  const setCmdk = useUi((s) => s.setCmdk)
  const switchRole = useUi((s) => s.switchRole)

  const [notifOpen, setNotifOpen] = useState(false)
  const [userOpen, setUserOpen] = useState(false)
  const unread = notifications.filter((n) => !n.read).length

  const openNotification = (n: Notification) => {
    markRead(n.id)
    setNotifOpen(false)
    navigate(n.route)
  }

  return (
    <header
      data-tauri-drag-region
      className="flex h-[52px] flex-none items-center gap-3 border-b border-border/60 px-4"
    >
      <button
        onClick={() => setCmdk(true)}
        className="group flex h-8 max-w-[460px] flex-1 items-center gap-2 rounded-lg border border-border bg-bg px-2.5 text-[12px] text-fg-subtle hover:border-fg-subtle"
      >
        <Search size={14} />
        <span className="flex-1 truncate text-left">Search endpoints, detections, incidents, rules…</span>
        <Kbd>Ctrl K</Kbd>
      </button>

      <div className="ml-auto flex items-center gap-1.5">
        <span className="mr-1 hidden items-center gap-1.5 rounded-full border border-border px-2 py-1 text-[10px] font-semibold uppercase tracking-wide text-fg-subtle md:flex">
          <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-ok" />
          {session?.source === 'live' ? (IS_DESKTOP ? 'this device' : 'live api') : 'live sim'}
        </span>

        {/* notifications */}
        <div className="relative">
          <button
            onClick={() => { setNotifOpen((o) => !o); setUserOpen(false) }}
            className="relative flex h-8 w-8 items-center justify-center rounded-lg text-fg-muted hover:bg-panel-2 hover:text-fg"
            title="Notifications"
            aria-label="Notifications"
          >
            <Bell size={16} />
            {unread > 0 && (
              <span className="absolute right-1 top-1 flex h-[14px] min-w-[14px] items-center justify-center rounded-full bg-err px-0.5 text-[9px] font-bold text-accent-contrast">{unread}</span>
            )}
          </button>
          {notifOpen && (
            <>
              <div className="fixed inset-0 z-40" onClick={() => setNotifOpen(false)} />
              <div className="absolute right-0 top-[calc(100%+8px)] z-50 w-[340px] overflow-hidden rounded-xl border border-border bg-panel shadow-2xl anim-fade">
                <div className="flex items-center justify-between border-b border-border px-3 py-2">
                  <span className="text-[11px] font-bold uppercase tracking-widest text-fg-subtle">Notifications</span>
                  <button onClick={markAllRead} className="flex items-center gap-1 text-[11px] font-semibold text-accent hover:underline">
                    <CheckCheck size={12} /> Mark all read
                  </button>
                </div>
                <div className="max-h-[380px] overflow-y-auto">
                  {notifications.length === 0 && <div className="px-3 py-6 text-center text-[12px] text-fg-subtle">No notifications</div>}
                  {notifications.slice(0, 12).map((n) => (
                    <button
                      key={n.id}
                      onClick={() => openNotification(n)}
                      className={cn('flex w-full gap-2.5 border-b border-border/70 px-3 py-2.5 text-left last:border-0 hover:bg-panel-2', !n.read && 'bg-accent-soft/60')}
                    >
                      <span className={cn('mt-1 h-1.5 w-1.5 flex-none rounded-full', SEV_DOT[n.sev] ?? 'bg-fg-subtle')} />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-[12px] font-semibold text-fg">{n.title}</span>
                        <span className="mt-0.5 block truncate text-[11px] text-fg-subtle">{n.body}</span>
                        <span className="mt-0.5 block text-[10px] text-fg-subtle">{ago(n.ts)}</span>
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            </>
          )}
        </div>

        <button
          onClick={(e) => toggleTheme(centerOf(e))}
          className="flex h-8 w-8 items-center justify-center rounded-lg text-fg-muted hover:bg-panel-2 hover:text-fg"
          title="Toggle light / dark theme"
          aria-label="Toggle theme"
        >
          {theme === 'dark' ? <Sun size={16} /> : <Moon size={16} />}
        </button>

        {/* user menu */}
        <div className="relative">
          <button
            onClick={() => { setUserOpen((o) => !o); setNotifOpen(false) }}
            className="flex items-center gap-2 rounded-lg px-1.5 py-1 hover:bg-panel-2"
            title="Account"
          >
            <Avatar name={session?.name ?? 'User'} />
            <span className="hidden flex-col items-start leading-tight sm:flex">
              <span className="text-[12px] font-semibold">{session?.name}</span>
              <span className="text-[10px] capitalize text-fg-subtle">{session ? roleLabel(session.role) : ''}</span>
            </span>
          </button>
          {userOpen && (
            <>
              <div className="fixed inset-0 z-40" onClick={() => setUserOpen(false)} />
              <div className="absolute right-0 top-[calc(100%+8px)] z-50 w-[230px] overflow-hidden rounded-xl border border-border bg-panel p-1.5 shadow-2xl anim-fade">
                {session?.source === 'demo' && (
                <div className="px-2 py-1.5 text-[10px] font-bold uppercase tracking-widest text-fg-subtle">
                  <span className="flex items-center gap-1.5"><UserCog size={11} /> Switch demo role</span>
                </div>
                )}
                {session?.source === 'demo' && (['admin', 'analyst', 'viewer'] as const).map((r) => (
                  <button
                    key={r}
                    onClick={() => { switchRole(r); setUserOpen(false) }}
                    className={cn(
                      'flex w-full items-center justify-between rounded-lg px-2 py-1.5 text-[12px] font-medium hover:bg-panel-2',
                      session?.role === r ? 'text-accent' : 'text-fg-muted',
                    )}
                  >
                    <span className="capitalize">{r}</span>
                    {session?.role === r && <span className="text-[10px] uppercase tracking-wide">current</span>}
                  </button>
                ))}
                {session?.source === 'demo' && <div className="my-1 border-t border-border" />}
                {IS_DESKTOP && session?.source === 'live' && (
                  <button
                    onClick={() => { useUi.getState().useSampleData(); setUserOpen(false) }}
                    className="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-[12px] font-medium text-fg-muted hover:bg-panel-2 hover:text-fg"
                  >
                    <FlaskConical size={13} /> Switch to sample data
                  </button>
                )}
                {IS_DESKTOP && session?.source === 'demo' && (
                  <button
                    onClick={() => { void useUi.getState().restoreLiveSession(); setUserOpen(false) }}
                    className="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-[12px] font-medium text-fg-muted hover:bg-panel-2 hover:text-fg"
                  >
                    <MonitorSmartphone size={13} /> Back to this device
                  </button>
                )}
                {!IS_DESKTOP && (
                  <button
                    onClick={() => { logout(); setUserOpen(false); navigate('/login') }}
                    className="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-[12px] font-medium text-err hover:bg-err/10"
                  >
                    <LogOut size={13} /> Sign out
                  </button>
                )}
                {session?.source === 'demo' && (
                <div className="px-2 pb-1 pt-2 text-[10px] leading-snug text-fg-subtle">
                  <ShieldAlert size={10} className="mr-1 inline" />
                  RBAC is simulated in this mockup.
                </div>
                )}
              </div>
            </>
          )}
        </div>

        <WindowControls />
      </div>
    </header>
  )
}
