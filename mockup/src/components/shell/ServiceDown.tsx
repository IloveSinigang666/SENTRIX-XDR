/* First-run / repair screen: shown when the local control-plane service does
   not answer on its named pipe. Auto-retries while the service starts, signs
   the user in the moment it is back, and offers manual retry plus
   diagnostics (service state, telemetry channels). */
import { useEffect, useState } from 'react'
import {
  Loader2, Moon, RefreshCw, Server, Shield, TriangleAlert, Wrench,
} from 'lucide-react'
import { probeService } from '../../lib/desktop'
import { centerOf } from '../../lib/pointer'
import { useUi } from '../../stores/ui'
import { cn } from '../../lib/cn'

type CollectorInfo = {
  running: boolean
  channels: string[]
  events: number
  dbPath: string
  version: string
} | null

export function ServiceDown() {
  const theme = useUi((s) => s.theme)
  const toggleTheme = useUi((s) => s.toggleTheme)
  const [checking, setChecking] = useState(true)
  const [up, setUp] = useState(false)
  const [info, setInfo] = useState<CollectorInfo>(null)
  const [attempt, setAttempt] = useState(0)
  const [entering, setEntering] = useState(false)

  // one probe round per attempt
  useEffect(() => {
    let alive = true
    setChecking(true)
    void (async () => {
      const ok = await probeService(true)
      if (!alive) return
      setUp(ok)
      setChecking(false)
      if (ok) {
        try {
          const { liveApi } = await import('../../lib/liveApi')
          const st = await liveApi.collectorStatus()
          if (alive) setInfo(st)
        } catch {
          /* status endpoint optional */
        }
      }
    })()
    return () => {
      alive = false
    }
  }, [attempt])

  // auto-retry while down: the shell (or SCM) may be starting the service
  useEffect(() => {
    if (checking || up) return
    const t = setInterval(() => setAttempt((a) => a + 1), 3000)
    return () => clearInterval(t)
  }, [checking, up])

  // the moment the service answers, sign in — the Shell sees the session
  // and renders the dashboard
  useEffect(() => {
    if (!up) return
    let alive = true
    setEntering(true)
    void (async () => {
      try {
        const { liveApi } = await import('../../lib/liveApi')
        const u = await liveApi.me()
        if (!alive) return
        useUi.getState().loginLive(u)
      } catch {
        if (alive) {
          setEntering(false)
          setAttempt((a) => a + 1)
        }
      }
    })()
    return () => {
      alive = false
    }
  }, [up])

  return (
    <div className="login-backdrop grid min-h-full place-items-center px-4 py-10">
      <div className="relative w-full max-w-[560px] overflow-hidden rounded-[28px] border border-border bg-panel shadow-2xl">
        <button
          onClick={(e) => toggleTheme(centerOf(e))}
          aria-label="Toggle theme"
          className="absolute right-5 top-5 z-10 grid h-9 w-9 place-items-center rounded-full border border-border bg-panel text-fg-muted shadow-sm transition-colors hover:text-fg"
        >
          {theme === 'dark' ? <Sun2 /> : <Moon size={15} />}
        </button>

        <div className="px-8 py-9">
          <div className="inline-flex items-center gap-2 rounded-full border border-border bg-bg px-3.5 py-2">
            <Shield size={15} className="text-accent" strokeWidth={2.2} />
            <span className="text-[13px] font-bold tracking-tight">Kyo <span className="text-accent">EDR</span></span>
          </div>

          <div className="mt-6 flex items-start gap-3">
            <span className={cn(
              'mt-0.5 flex h-10 w-10 flex-none items-center justify-center rounded-xl',
              checking || entering ? 'bg-accent-soft text-accent' : up ? 'bg-ok/15 text-ok' : 'bg-warn/15 text-warn',
            )}>
              {checking || entering ? <Loader2 size={18} className="animate-spin" /> : up ? <Server size={18} /> : <TriangleAlert size={18} />}
            </span>
            <div>
              <h1 className="text-[19px] font-bold tracking-tight">
                {checking ? 'Checking the local service…' : entering ? 'Signing you in…' : up ? 'Service is back' : 'Kyo service is not running'}
              </h1>
              <p className="mt-1 text-[12px] leading-relaxed text-fg-subtle">
                {checking
                  ? 'Talking to the control plane over its named pipe…'
                  : entering
                    ? 'The service is answering — opening your dashboard.'
                    : up
                      ? 'Service detected. Connecting…'
                      : 'The Kyo control plane answers on \\\\.\\pipe\\aegis-edr-control. It usually starts with Windows — we keep retrying automatically.'}
              </p>
            </div>
          </div>

          {!checking && !up && (
            <>
              <div className="mt-5 space-y-2 rounded-xl border border-border bg-bg p-4">
                <div className="flex items-start gap-2.5">
                  <Wrench size={13} className="mt-0.5 flex-none text-fg-subtle" />
                  <div className="text-[11.5px] leading-snug text-fg-muted">
                    <b className="text-fg">Restart the service:</b> run
                    <code className="mx-1 rounded bg-panel-2 px-1.5 py-0.5 font-mono text-[10.5px]">aegis-service.exe -console</code>
                    from the install folder, or reinstall the app.
                  </div>
                </div>
                <div className="flex items-start gap-2.5">
                  <Shield size={13} className="mt-0.5 flex-none text-fg-subtle" />
                  <div className="text-[11.5px] leading-snug text-fg-muted">
                    <b className="text-fg">Sysmon (recommended):</b> process, network and registry telemetry
                    need Sysmon. Install it with
                    <code className="mx-1 rounded bg-panel-2 px-1.5 py-0.5 font-mono text-[10.5px]">sysmon -accepteula -i sysmon-config.xml</code>
                    and the collector picks the channel up automatically.
                  </div>
                </div>
              </div>

              <button
                onClick={() => setAttempt((a) => a + 1)}
                className="mt-5 flex h-11 w-full items-center justify-center gap-2 rounded-full bg-accent text-[13px] font-bold text-accent-contrast shadow-md shadow-black/20 transition-all hover:brightness-110"
              >
                <RefreshCw size={14} /> Retry connection
              </button>
              <p className="mt-3 text-center text-[10.5px] text-fg-subtle">
                Everything runs on this PC — no account, no cloud, no network listener.
              </p>
            </>
          )}

          {!checking && up && !entering && (
            <button
              onClick={() => setAttempt((a) => a + 1)}
              className="mt-5 flex h-11 w-full items-center justify-center gap-2 rounded-full bg-accent text-[13px] font-bold text-accent-contrast shadow-md shadow-black/20 transition-all hover:brightness-110"
            >
              <RefreshCw size={14} /> Reconnect
            </button>
          )}

          {info && up && (
            <div className="mt-5 rounded-xl border border-border bg-bg p-4 text-[11px] text-fg-muted">
              <div className="font-semibold text-fg">Collector</div>
              <div className="mt-1.5 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 font-mono text-[10.5px] text-fg-subtle">
                <span>version</span><span>{info.version}</span>
                <span>channels</span><span>{info.channels.length ? info.channels.join(', ') : 'none readable'}</span>
                <span>events</span><span>{info.events.toLocaleString()}</span>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

function Sun2() {
  // small inline sun icon to avoid importing two icons in one line
  return <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" /></svg>
}
