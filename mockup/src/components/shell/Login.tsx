/* Login page - adapted from the Crextio reference: floating rounded card on a
   pastel glow backdrop, pill inputs, split layout with a visual panel carrying
   floating glass widgets. Right panel is a pure-CSS product glimpse (no photo
   asset). Theme, demo roles and live-API mode behave exactly as before. */
import { useEffect, useState } from 'react'
import { Navigate, useNavigate } from 'react-router-dom'
import {
  Eye, EyeOff, Loader2, LockKeyhole, MonitorPlay, Moon, Server, Shield, Sun, TriangleAlert, UserRound,
} from 'lucide-react'
import { useUi } from '../../stores/ui'
import { seedUsers } from '../../mock/seed'
import { cn } from '../../lib/cn'
import { Kbd } from '../ui'
import { roleLabel } from '../../lib/rbac'
import { centerOf } from '../../lib/pointer'
import { liveApi, API_URL } from '../../lib/liveApi'
import { probeService, IS_DESKTOP } from '../../lib/desktop'

const DEMO = [
  { userId: 'U-01', role: 'admin' as const, blurb: 'Full access · users, audit, enrollment, response approval' },
  { userId: 'U-02', role: 'analyst' as const, blurb: 'Triage, investigations, response proposals & approval' },
  { userId: 'U-04', role: 'viewer' as const, blurb: 'Read-only · write actions disabled across the app' },
]

const pillInput =
  'h-11 w-full rounded-full border border-border bg-bg px-4 text-[13px] text-fg outline-none transition-colors placeholder:text-fg-subtle focus:border-accent'

export function LoginPage() {
  const session = useUi((s) => s.session)
  const login = useUi((s) => s.login)
  const loginLive = useUi((s) => s.loginLive)
  const theme = useUi((s) => s.theme)
  const toggleTheme = useUi((s) => s.toggleTheme)
  const navigate = useNavigate()
  const [selected, setSelected] = useState(0)
  const [showPw, setShowPw] = useState(false)
  const [user, setUser] = useState(seedUsers[0].email)
  const [pw, setPw] = useState(IS_DESKTOP ? 'aegis-demo' : 'demo-password')
  const [liveMode, setLiveMode] = useState(IS_DESKTOP)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState(false)
  const [backend, setBackend] = useState<'starting' | 'ready' | 'down'>('starting')
  const pushToast = useUi((s) => s.pushToast)

  /* Desktop shell: the app boots the bundled control plane in the background;
     reflect that here instead of leaving the user guessing. */
  useEffect(() => {
    if (!IS_DESKTOP) return
    let alive = true
    void probeService().then((ok) => {
      if (alive) setBackend(ok ? 'ready' : 'down')
    })
    return () => {
      alive = false
    }
  }, [])

  if (session) return <Navigate to="/" replace />

  const account = DEMO[selected]
  const seedUser = seedUsers.find((u) => u.id === account.userId)!

  const pickMode = (live: boolean) => {
    setLiveMode(live)
    if (live && pw === 'demo-password') setPw('aegis-demo')
    if (!live) {
      const u = seedUsers.find((x) => x.id === DEMO[selected].userId)!
      setUser(u.email)
      setPw('demo-password')
    }
  }

  const pickRole = (i: number) => {
    setSelected(i)
    const u = seedUsers.find((x) => x.id === DEMO[i].userId)!
    setUser(u.email)
    setPw('demo-password')
  }

  const signIn = async () => {
    if (!liveMode) {
      login(account.userId)
      navigate('/')
      return
    }
    setBusy(true)
    try {
      const out = await liveApi.login(user.trim(), pw)
      /* LoginPage re-renders with a session and self-redirects via <Navigate>;
         calling navigate() here too races the transition and trips React's
         concurrent-render recovery. */
      loginLive(out.user)
    } catch (e) {
      pushToast('err', 'Live sign-in failed', e instanceof Error ? e.message : 'API unreachable')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login-backdrop grid min-h-full place-items-center px-4 py-10">
      <div className="relative grid w-full max-w-[1010px] overflow-hidden rounded-[28px] border border-border bg-panel shadow-2xl lg:grid-cols-[1fr_430px]">

        {/* theme toggle - the reference's top-right circle button */}
        <button
          onClick={(e) => toggleTheme(centerOf(e))}
          aria-label="Toggle theme"
          className="absolute right-5 top-5 z-10 grid h-9 w-9 place-items-center rounded-full border border-border bg-panel text-fg-muted shadow-sm transition-colors hover:text-fg"
        >
          {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
        </button>

        {/* ---------- left: sign-in form ---------- */}
        <div className="flex flex-col px-6 py-8 sm:px-10">
          {/* brand chip (the "Crextio" pill) */}
          <div className="inline-flex w-fit items-center gap-2 rounded-full border border-border bg-bg px-3.5 py-2">
            <Shield size={15} className="text-accent" strokeWidth={2.2} />
            <span className="text-[13px] font-bold tracking-tight">Kyo <span className="text-accent">EDR</span></span>
          </div>

          <div className="mt-7 text-center">
            <h1 className="text-[22px] font-bold tracking-tight">Sign in to your workspace</h1>
            <p className="mt-1 text-[12px] text-fg-subtle">Endpoint detection &amp; response - pick a mode{liveMode ? ' and enter your credentials' : ', role and continue'}.</p>
          </div>

          {/* mode switch - occupies the reference's Apple / Google slot */}
          <div className="mt-6 grid grid-cols-2 gap-2.5">
            <button
              onClick={() => pickMode(false)}
              className={cn(
                'flex h-10 items-center justify-center gap-1.5 rounded-full border text-[12px] font-semibold transition-colors',
                !liveMode ? 'border-accent bg-accent-soft text-accent' : 'border-border bg-bg text-fg-muted hover:border-fg-subtle',
              )}
            >
              <MonitorPlay size={13} /> Demo mockup
            </button>
            <button
              onClick={() => pickMode(true)}
              className={cn(
                'flex h-10 items-center justify-center gap-1.5 rounded-full border text-[12px] font-semibold transition-colors',
                liveMode ? 'border-accent bg-accent-soft text-accent' : 'border-border bg-bg text-fg-muted hover:border-fg-subtle',
              )}
            >
              <Server size={13} /> Live API
            </button>
          </div>

          {/* desktop shell: local control-plane boot status */}
          {IS_DESKTOP && (
            <div className="mt-3 flex items-center gap-1.5 rounded-lg border border-border bg-panel-2 px-2.5 py-1.5 text-[10.5px] text-fg-muted">
              {backend === 'starting' && (
                <>
                  <Loader2 size={11} className="animate-spin text-accent" />
                  Starting local backend…
                </>
              )}
              {backend === 'ready' && (
                <>
                  <span className="h-1.5 w-1.5 rounded-full bg-ok" />
                  Local backend ready · <span className="font-mono">localhost:8081</span>
                </>
              )}
              {backend === 'down' && (
                <>
                  <span className="h-1.5 w-1.5 rounded-full bg-warn" />
                  Backend unavailable - demo mode still works
                </>
              )}
            </div>
          )}

          {/* fields */}
          <div className="mt-5 space-y-3.5">
            <label className="block">
              <span className="mb-1.5 flex items-center gap-1 text-[11px] font-semibold text-fg-muted"><UserRound size={11} /> Username</span>
              <input className={pillInput} value={user} onChange={(e) => setUser(e.target.value)} autoComplete="username" />
            </label>
            <label className="block">
              <span className="mb-1.5 flex items-center gap-1 text-[11px] font-semibold text-fg-muted"><LockKeyhole size={11} /> Password</span>
              <span className="relative block">
                <input className={pillInput + ' pr-11'} type={showPw ? 'text' : 'password'} value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" />
                <button type="button" onClick={() => setShowPw((v) => !v)} className="absolute right-3.5 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg" aria-label="Toggle password visibility">
                  {showPw ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </span>
            </label>
          </div>

          {/* demo role selector */}
          {!liveMode && (
            <div className="mt-4">
              <div className="grid grid-cols-3 gap-1.5 rounded-full border border-border bg-bg p-1">
                {DEMO.map((d, i) => (
                  <button
                    key={d.userId}
                    onClick={() => pickRole(i)}
                    className={cn(
                      'h-8 rounded-full text-[11.5px] font-semibold transition-colors',
                      i === selected ? 'bg-accent text-accent-contrast shadow-sm' : 'text-fg-muted hover:text-fg',
                    )}
                  >
                    {roleLabel(d.role)}
                  </button>
                ))}
              </div>
              <p className="mt-2 px-1 text-[10.5px] leading-snug text-fg-subtle">
                <b className="text-fg-muted">{seedUser.name}</b> · {account.blurb}
              </p>
            </div>
          )}

          {/* live mode note */}
          {liveMode && (
            <p className="mt-4 px-1 text-[10.5px] leading-snug text-fg-subtle">
              Real JWT auth against the Go control plane at <span className="font-mono text-fg-muted">{API_URL.replace('http://', '')}</span>
            </p>
          )}

          {/* submit */}
          <button
            onClick={() => void signIn()}
            disabled={busy}
            className="mt-5 h-11 w-full rounded-full bg-accent text-[13px] font-bold text-accent-contrast shadow-md shadow-black/20 transition-all hover:brightness-110 disabled:opacity-60"
          >
            {busy ? 'Signing in…' : liveMode ? 'Sign in to live API' : `Sign in as ${seedUser.name}`}
          </button>

          {/* footer (the reference's "Have any account? / Terms" row) */}
          <div className="mt-auto flex items-center justify-between gap-3 pt-7 text-[11px] text-fg-subtle">
            <span>
              {liveMode
                ? <>Seeded login: <span className="font-mono text-fg-muted">t.reyes@corp.local</span></>
                : <>Prefilled demo credentials - anything works <Kbd>SIM</Kbd></>}
            </span>
            <button onClick={() => setNotice((v) => !v)} className="flex-none font-semibold text-fg-muted underline underline-offset-2 hover:text-fg">
              Security notice
            </button>
          </div>
          {notice && (
            <div className="anim-fade mt-2 flex items-start gap-2 rounded-xl border border-dashed border-warn/50 bg-warn/5 p-2.5 text-[10.5px] leading-relaxed text-fg-muted">
              <TriangleAlert size={12} className="mt-0.5 flex-none text-warn" />
              <span><b className="text-fg">Interactive design mockup.</b> Synthetic data only - no real endpoints, credentials or telemetry. Response actions are simulated.</span>
            </div>
          )}
        </div>

        {/* ---------- right: product visual with floating glass widgets ---------- */}
        <div className="relative hidden p-2.5 pl-0 lg:block">
          <div className="login-visual relative h-full min-h-[560px] overflow-hidden rounded-[22px] p-5">

            {/* mini console window */}
            <div className="absolute left-1/2 top-24 w-[300px] -translate-x-1/2 overflow-hidden rounded-xl border border-white/12 bg-white/[0.07] shadow-2xl backdrop-blur-md">
              <div className="flex items-center gap-1.5 border-b border-white/10 px-3 py-2">
                <span className="h-2 w-2 rounded-full bg-err/80" />
                <span className="h-2 w-2 rounded-full bg-warn/80" />
                <span className="h-2 w-2 rounded-full bg-ok/80" />
                <span className="ml-2 text-[9.5px] font-semibold tracking-wide text-white/60">aegis console</span>
              </div>
              <div className="grid grid-cols-[56px_1fr]">
                <div className="space-y-1.5 border-r border-white/10 p-2.5">
                  {[0, 1, 2, 3, 4].map((i) => (
                    <div key={i} className={cn('h-1.5 rounded-full', i === 1 ? 'bg-accent' : 'bg-white/15')} style={{ width: `${90 - i * 9}%` }} />
                  ))}
                </div>
                <div className="p-2.5">
                  <svg viewBox="0 0 220 56" className="h-14 w-full">
                    <defs>
                      <linearGradient id="lg-fill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.45" />
                        <stop offset="100%" stopColor="var(--accent)" stopOpacity="0" />
                      </linearGradient>
                    </defs>
                    <path d="M0,44 L20,38 L40,41 L60,28 L80,32 L100,20 L120,26 L140,14 L160,22 L180,10 L200,16 L220,8 L220,56 L0,56 Z" fill="url(#lg-fill)" />
                    <path d="M0,44 L20,38 L40,41 L60,28 L80,32 L100,20 L120,26 L140,14 L160,22 L180,10 L200,16 L220,8" fill="none" stroke="var(--accent)" strokeWidth="1.6" />
                  </svg>
                  {[
                    { c: 'bg-err', t: 'rsash.exe → C2 beacon', p: 'critical' },
                    { c: 'bg-warn', t: 'svc-host persistence', p: 'high' },
                  ].map((r) => (
                    <div key={r.t} className="mt-1.5 flex items-center gap-1.5 rounded-md bg-white/[0.06] px-2 py-1">
                      <span className={cn('h-1.5 w-1.5 flex-none rounded-full', r.c)} />
                      <span className="min-w-0 flex-1 truncate text-[9.5px] text-white/85">{r.t}</span>
                      <span className="flex-none rounded-full bg-white/10 px-1.5 py-px text-[8px] font-bold uppercase tracking-wide text-white/70">{r.p}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* chip: escalated detection (reference's "Task Review" chip) */}
            <div className="login-chip absolute left-6 top-6 rounded-2xl px-3.5 py-2.5">
              <div className="flex items-center gap-1.5 text-[11px] font-bold">
                <span className="h-1.5 w-1.5 rounded-full bg-warn" /> Detection escalated
              </div>
              <div className="mt-0.5 text-[9.5px] text-white/65">isolate proposal · awaiting approval</div>
            </div>

            {/* chip: analysts on shift (reference's avatar cluster) */}
            <div className="login-chip absolute right-6 top-8 flex items-center gap-2 rounded-full py-1.5 pl-2 pr-3.5">
              <span className="flex -space-x-1.5">
                {['TR', 'MK', 'JL'].map((ini, i) => (
                  <span key={ini} className={cn('grid h-6 w-6 place-items-center rounded-full border border-white/25 text-[8.5px] font-bold text-[#10131a]', ['bg-accent', 'bg-info', 'bg-ok'][i])}>{ini}</span>
                ))}
              </span>
              <span className="text-[10px] font-semibold">3 analysts on shift</span>
            </div>

            {/* chip: telemetry heartbeat */}
            <div className="login-chip absolute bottom-10 right-6 flex items-center gap-1.5 rounded-full px-3 py-1.5 text-[10px] font-semibold">
              <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-ok" /> telemetry · 15s heartbeat
            </div>

            {/* chip: weekly detections (reference's calendar card) */}
            <div className="login-chip absolute bottom-6 left-6 rounded-2xl px-3.5 py-3">
              <div className="text-[10px] font-bold">Detections · last 7 days</div>
              <div className="mt-1.5 flex items-end gap-1.5">
                {[38, 55, 30, 72, 48, 84, 62].map((h, i) => (
                  <span key={i} className={cn('w-3 rounded-sm', i === 5 ? 'bg-accent' : 'bg-white/25')} style={{ height: `${(h / 84) * 30 + 6}px` }} />
                ))}
              </div>
              <div className="mt-1 text-[8.5px] text-white/55">S M T W T F S</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
