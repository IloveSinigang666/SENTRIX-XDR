import { useEffect, useState } from 'react'
import { Navigate, Outlet } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react'
import { useUi, currentDataMode } from '../../stores/ui'
import { useData } from '../../stores/data'
import { simulateTick } from '../../mock/api'
import { liveApi, getToken, setToken } from '../../lib/liveApi'
import { IS_DESKTOP } from '../../lib/desktop'
import { startDetectionWatcher, stopDetectionWatcher } from '../../lib/notify'
import { Sidebar } from './Sidebar'
import { Topbar } from './Topbar'
import { GlobalSearch } from './GlobalSearch'
import { ServiceDown } from './ServiceDown'
import { cn } from '../../lib/cn'

const TOAST_ICON = {
  ok: <CheckCircle2 size={15} className="text-ok" />,
  warn: <AlertTriangle size={15} className="text-warn" />,
  err: <XCircle size={15} className="text-err" />,
  info: <Info size={15} className="text-info" />,
}

function ToastHost() {
  const toasts = useUi((s) => s.toasts)
  const dismiss = useUi((s) => s.dismissToast)
  return (
    <div className="fixed bottom-4 right-4 z-[120] flex w-[320px] flex-col gap-2">
      {toasts.map((t) => (
        <div key={t.id} className="anim-slide flex items-start gap-2.5 rounded-lg border border-border bg-panel p-3 shadow-xl">
          <span className="mt-0.5 flex-none">{TOAST_ICON[t.kind]}</span>
          <div className="min-w-0 flex-1">
            <div className="text-[12px] font-semibold leading-snug text-fg">{t.title}</div>
            {t.msg && <div className="mt-0.5 text-[11px] leading-snug text-fg-subtle">{t.msg}</div>}
          </div>
          <button onClick={() => dismiss(t.id)} className="flex-none text-fg-subtle hover:text-fg" aria-label="Dismiss toast"><X size={13} /></button>
        </div>
      ))}
    </div>
  )
}

export function Shell() {
  const session = useUi((s) => s.session)
  const setCmdk = useUi((s) => s.setCmdk)
  /* Desktop boot: probe the local service and auto-session before rendering
     anything, so a healthy install lands on the dashboard with no login. */
  const [boot, setBoot] = useState<'restoring' | 'down' | 'ready'>(IS_DESKTOP ? 'restoring' : 'ready')

  useEffect(() => {
    if (!IS_DESKTOP) return
    let alive = true
    void (async () => {
      // Fresh probe every round (failures are never cached), so the loop
      // succeeds as soon as the service binds its pipe - typically <1s.
      for (let i = 0; i < 60; i++) {
        if (await import('../../lib/desktop').then((m) => m.probeService(true))) {
          if (!alive) return
          try {
            const u = await liveApi.me()
            if (!alive) return
            useUi.getState().loginLive(u)
            if (currentDataMode() === 'sample') useUi.getState().useSampleData()
            setBoot('ready')
            return
          } catch {
            if (alive) setBoot('down')
            return
          }
        }
        await new Promise((r) => setTimeout(r, 200))
      }
      if (alive) setBoot('down')
    })()
    return () => {
      alive = false
    }
  }, [])

  /* Restore a live session after a page reload (web build: JWT in
     localStorage). The desktop flow above owns its own restore. */
  useEffect(() => {
    if (IS_DESKTOP) return
    const cur = useUi.getState().session
    if (cur) return
    if (!getToken()) return
    liveApi.me()
      .then((u) => useUi.getState().loginLive(u))
      .catch(() => setToken(null))
  }, [])

  /* Live telemetry simulation - TanStack Query polling drives the mock ingest endpoint.
     A real API replaces mock/api.ts without touching the stores or pages. */
  useQuery({
    queryKey: ['telemetry-tick'],
    queryFn: async () => {
      const sess = useUi.getState().session
      if (!sess || sess.source === 'live') return null
      const store = useData.getState()
      const online = store.endpoints.filter((e) => e.status === 'online' && !e.isolated)
      const tick = await simulateTick(online, store.tickCount)
      useData.getState().applyTick(tick)
      return tick
    },
    refetchInterval: 6000,
    staleTime: 1000,
    retry: false,
  })

  /* High/critical findings announce themselves while a live session runs
     (bell feed + toast + Windows notification when unfocused). */
  const liveSession = session?.source === 'live'
  useEffect(() => {
    if (liveSession) startDetectionWatcher()
    else stopDetectionWatcher()
    return () => stopDetectionWatcher()
  }, [liveSession])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setCmdk(true)
      }
      if (e.key === 'Escape') setCmdk(false)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [setCmdk])

  /* Desktop boot states: the repair screen replaces the app while the local
     service is unreachable; no login screen exists in the desktop app. */
  if (IS_DESKTOP && boot === 'restoring') {
    return (
      <div className="app-backdrop grid h-screen place-items-center">
        <div className="flex items-center gap-2.5 rounded-xl border border-border bg-panel px-5 py-4 text-[12.5px] text-fg-muted shadow-xl">
          <span className="h-2 w-2 animate-pulse rounded-full bg-accent" />
          Starting the local service…
        </div>
      </div>
    )
  }
  if (IS_DESKTOP && boot === 'down' && !session) return <ServiceDown />
  if (!session) return <Navigate to="/login" replace />

  return (
    <div className="app-backdrop flex h-screen items-center justify-center overflow-hidden p-4 lg:p-8">
      {/* Floating app window: device-style bezel frame (dark theme) around a
          rounded screen, elevated off the textured backdrop. */}
      <div className="app-frame relative h-full max-h-[960px] w-full max-w-[1560px] min-w-0">
        <div className="app-screen flex h-full w-full overflow-hidden bg-bg">
          <Sidebar />
          <div className="flex min-w-0 flex-1 flex-col">
            <Topbar />
            <main className="flex-1 overflow-y-auto p-4 lg:p-5">
              <div className={cn('mx-auto max-w-[1440px]')}>
                <Outlet />
              </div>
            </main>
          </div>
        </div>
      </div>
      <GlobalSearch />
      <ToastHost />
    </div>
  )
}
