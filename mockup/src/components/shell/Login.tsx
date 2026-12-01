import { useState } from 'react'
import { Navigate, useNavigate } from 'react-router-dom'
import { BadgeCheck, Eye, EyeOff, LockKeyhole, Server, Shield, ShieldAlert, UserRound } from 'lucide-react'
import { useUi } from '../../stores/ui'
import { seedUsers } from '../../mock/seed'
import { cn } from '../../lib/cn'
import { Button, inputCls, Kbd } from '../ui'
import { roleLabel } from '../../lib/rbac'
import { liveApi, API_URL } from '../../lib/liveApi'

const DEMO = [
  { userId: 'U-01', role: 'admin' as const, blurb: 'Full access · users, audit, enrollment, response approval' },
  { userId: 'U-02', role: 'analyst' as const, blurb: 'Triage, investigations, response proposals & approval' },
  { userId: 'U-04', role: 'viewer' as const, blurb: 'Read-only · write actions disabled across the app' },
]

export function LoginPage() {
  const session = useUi((s) => s.session)
  const login = useUi((s) => s.login)
  const loginLive = useUi((s) => s.loginLive)
  const navigate = useNavigate()
  const [selected, setSelected] = useState(0)
  const [showPw, setShowPw] = useState(false)
  const [user, setUser] = useState(seedUsers[0].email)
  const [pw, setPw] = useState('demo-password')
  const [liveMode, setLiveMode] = useState(false)
  const [busy, setBusy] = useState(false)
  const pushToast = useUi((s) => s.pushToast)

  if (session) return <Navigate to="/" replace />

  const account = DEMO[selected]
  const seedUser = seedUsers.find((u) => u.id === account.userId)!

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
    <div className="grid min-h-full place-items-center bg-bg px-4 py-8">
      <div className="grid w-full max-w-[880px] overflow-hidden rounded-2xl border border-border bg-panel shadow-2xl md:grid-cols-[1.05fr_1fr]">
        {/* left panel */}
        <div className="hidden flex-col justify-between border-r border-border bg-sidebar p-7 md:flex">
          <div>
            <div className="flex items-center gap-2.5">
              <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-accent-soft text-accent"><Shield size={19} strokeWidth={2.2} /></span>
              <div>
                <div className="text-[16px] font-bold tracking-tight">Aegis <span className="text-accent">EDR</span></div>
                <div className="text-[10.5px] text-fg-subtle">Endpoint Detection &amp; Response</div>
              </div>
            </div>
            <p className="mt-6 text-[12.5px] leading-relaxed text-fg-muted">
              Centralized endpoint telemetry, explainable detections, correlation and investigation — built as a defensive security platform.
            </p>
            <ul className="mt-5 space-y-2.5 text-[12px] text-fg-muted">
              {['Real-time process, file, network and auth telemetry', 'Sigma / YARA detection rules with MITRE mapping', 'Incident correlation with evidence trails', 'Simulated response workflows with approval gates'].map((t) => (
                <li key={t} className="flex items-start gap-2">
                  <BadgeCheck size={13} className="mt-0.5 flex-none text-ok" />
                  {t}
                </li>
              ))}
            </ul>
          </div>
          <div className="rounded-lg border border-dashed border-warn/50 bg-warn/5 p-3 text-[10.5px] leading-relaxed text-fg-muted">
            <ShieldAlert size={12} className="mr-1 inline text-warn" />
            <b className="text-fg">Interactive design mockup.</b> Synthetic data only — no real endpoints, credentials or telemetry. Response actions are simulated.
          </div>
        </div>

        {/* sign-in */}
        <div className="p-7">
          <div className="mb-5 md:hidden">
            <div className="flex items-center gap-2">
              <Shield size={18} className="text-accent" />
              <span className="text-[15px] font-bold">Aegis <span className="text-accent">EDR</span></span>
            </div>
          </div>
          <h1 className="text-[16px] font-bold">Sign in</h1>
          <p className="mt-0.5 text-[11.5px] text-fg-subtle">Choose a demo role — each one exposes different RBAC permissions.</p>

          <div className="mt-4 space-y-1.5">
            {DEMO.map((d, i) => (
              <button
                key={d.userId}
                onClick={() => {
                  setSelected(i)
                  const u = seedUsers.find((x) => x.id === d.userId)!
                  setUser(u.email)
                  setPw('demo-password')
                }}
                className={cn(
                  'flex w-full items-center gap-2.5 rounded-lg border px-2.5 py-2 text-left transition-colors',
                  i === selected ? 'border-accent bg-accent-soft' : 'border-border hover:border-fg-subtle',
                )}
              >
                <span className={cn('flex h-6 w-6 flex-none items-center justify-center rounded-md text-[10px] font-bold', i === selected ? 'bg-accent text-white' : 'bg-panel-2 text-fg-muted')}>
                  {d.role[0].toUpperCase()}
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block text-[12px] font-semibold text-fg">
                    {seedUsers.find((u) => u.id === d.userId)!.name}
                    <span className="ml-1.5 text-[10px] font-medium uppercase tracking-wide text-fg-subtle">{roleLabel(d.role)}</span>
                  </span>
                  <span className="block truncate text-[10.5px] text-fg-subtle">{d.blurb}</span>
                </span>
              </button>
            ))}
          </div>

          <div className="mt-4 space-y-2.5">
            <label className="block">
              <span className="mb-1 flex items-center gap-1 text-[11px] font-semibold text-fg-muted"><UserRound size={11} /> Username</span>
              <input className={inputCls} value={user} onChange={(e) => setUser(e.target.value)} />
            </label>
            <label className="block">
              <span className="mb-1 flex items-center gap-1 text-[11px] font-semibold text-fg-muted"><LockKeyhole size={11} /> Password</span>
              <span className="relative block">
                <input className={inputCls + ' pr-8'} type={showPw ? 'text' : 'password'} value={pw} onChange={(e) => setPw(e.target.value)} />
                <button type="button" onClick={() => setShowPw((v) => !v)} className="absolute right-2 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg" aria-label="Toggle password visibility">
                  {showPw ? <EyeOff size={13} /> : <Eye size={13} />}
                </button>
              </span>
            </label>
            <Button variant="primary" className="w-full" disabled={busy} onClick={() => void signIn()}>
              {busy ? 'Signing in…' : liveMode ? `Sign in to live API as ${user.split('@')[0]}` : `Sign in as ${seedUser.name}`}
            </Button>
            <label className="flex cursor-pointer items-start gap-2 rounded-lg border border-dashed border-border p-2.5 text-left">
              <input type="checkbox" className="mt-0.5 accent-[var(--accent)]" checked={liveMode} onChange={(e) => { setLiveMode(e.target.checked); if (e.target.checked) setPw('aegis-demo') }} />
              <span className="min-w-0">
                <span className="flex items-center gap-1 text-[11px] font-semibold text-fg-muted"><Server size={11} className="text-accent" /> Connect to live API</span>
                <span className="mt-0.5 block text-[10px] leading-snug text-fg-subtle">
                  Real JWT auth against the Go control plane at <span className="font-mono">{API_URL.replace('http://', '')}</span> (Phase 1). Overview &amp; Endpoints render server data; everything else stays mock. Password: <span className="font-mono">aegis-demo</span>
                </span>
              </span>
            </label>
            {!liveMode && (
              <p className="text-center text-[10.5px] leading-snug text-fg-subtle">
                Prefilled demo credentials. Anything works — this is a UI mockup. <Kbd>SIM</Kbd>
              </p>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
