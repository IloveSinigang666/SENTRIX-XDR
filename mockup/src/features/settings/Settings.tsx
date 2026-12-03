import { useState } from 'react'
import {
  Bell, Check, Moon, Palette, Plus, Save, ShieldCheck, SlidersHorizontal, Sun, UserRound, Users, X,
} from 'lucide-react'
import { useUi } from '../../stores/ui'
import { useData } from '../../stores/data'
import { LiveSettings } from './LiveSettings'
import { can, roleLabel } from '../../lib/rbac'
import type { Role } from '../../mock/types'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import { centerOf } from '../../lib/pointer'
import {
  Button, EmptyState, Field, GenericPill, inputCls, KV, Modal, Mono, PageHead, Select,
  StatCard, Tabs, Toggle,
} from '../../components/ui'

const CAPS: { key: string; label: string; admin: boolean; analyst: boolean; viewer: boolean }[] = [
  { key: 'view', label: 'View dashboards & telemetry', admin: true, analyst: true, viewer: true },
  { key: 'triage', label: 'Triage detections & add notes', admin: true, analyst: true, viewer: false },
  { key: 'escalate', label: 'Escalate to incident', admin: true, analyst: true, viewer: false },
  { key: 'propose', label: 'Propose response actions', admin: true, analyst: true, viewer: false },
  { key: 'approve', label: 'Approve / reject responses', admin: true, analyst: true, viewer: false },
  { key: 'authore', label: 'Author & enable detection rules', admin: true, analyst: true, viewer: false },
  { key: 'enroll', label: 'Generate enrollment codes', admin: true, analyst: false, viewer: false },
  { key: 'users', label: 'Manage users & roles', admin: true, analyst: false, viewer: false },
  { key: 'audit', label: 'Read the audit ledger', admin: true, analyst: false, viewer: false },
]

type NotifPrefs = { critical: boolean; high: boolean; degraded: boolean; digest: boolean; desktop: boolean }

export function SettingsPage() {
  const theme = useUi((s) => s.theme)
  const toggleTheme = useUi((s) => s.toggleTheme)
  const session = useUi((s) => s.session)
  const switchRole = useUi((s) => s.switchRole)
  const users = useData((s) => s.users)
  const addUser = useData((s) => s.addUser)
  const toggleUser = useData((s) => s.toggleUser)
  const auditAction = useData((s) => s.auditAction)

  const [tab, setTab] = useState('profile')
  const [prefs, setPrefs] = useState<NotifPrefs>({ critical: true, high: true, degraded: true, digest: false, desktop: false })
  const [defaults, setDefaults] = useState({ minSev: 'medium', autoTicket: true, retention: '30d', correlate: true })
  const [addOpen, setAddOpen] = useState(false)
  const [uName, setUName] = useState('')
  const [uEmail, setUEmail] = useState('')
  const [uRole, setURole] = useState<Role>('analyst')

  const actor = session?.name ?? 'demo'
  const isAdmin = can(session?.role, 'admin')

  /* Live API session: real identity + users table. */
  if (session?.source === 'live') return <LiveSettings />

  const savePrefs = () => {
    auditAction('SETTINGS_SAVE', 'notification preferences', actor)
  }
  const saveDefaults = () => {
    auditAction('SETTINGS_SAVE', `detection defaults · min ${defaults.minSev}`, actor)
  }

  return (
    <div>
      <PageHead
        title="Settings"
        sub={`Signed in as ${session?.name ?? '—'} · ${session ? roleLabel(session.role) : 'signed out'} · preferences are session-local (SIM)`}
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Workspace" value="BLUE lab" sub="tenant · simulated" icon={<ShieldCheck size={13} />} />
        <StatCard label="Users" value={users.length} sub={`${users.filter((u) => u.status === 'active').length} active`} icon={<Users size={13} />} />
        <StatCard label="Your role" value={session?.role ?? '—'} sub={session ? roleLabel(session.role) : ''} icon={<UserRound size={13} />} valueClass="capitalize" />
        <StatCard label="Theme" value={theme} sub="persisted to localStorage" icon={<Palette size={13} />} valueClass="capitalize" />
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'profile', label: 'Profile & role' },
          { id: 'appearance', label: 'Appearance' },
          { id: 'notifications', label: 'Notifications' },
          { id: 'defaults', label: 'Detection defaults' },
          { id: 'users', label: 'Users & RBAC', count: users.length },
        ]}
      />

      {tab === 'profile' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-6">
            <div className="text-[12.5px] font-bold">Demo session</div>
            <div className="mt-3">
              <KV
                rows={[
                  { k: 'Name', v: session?.name ?? '—' },
                  { k: 'Email', v: session?.email ?? '—', mono: true },
                  { k: 'Role', v: session ? roleLabel(session.role) : '—' },
                  { k: 'Last active', v: session ? ago(session.lastActive) : '—' },
                  { k: 'Session', v: 'client-side demo · no real authentication' },
                ]}
              />
            </div>
            <div className="mt-4 rounded-lg border border-dashed border-warn/50 bg-warn/5 p-2.5 text-[10.5px] leading-snug text-fg-muted">
              This mockup does not perform real authentication or store credentials. Use the role switch to explore RBAC differences.
            </div>
          </div>
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-6">
            <div className="text-[12.5px] font-bold">Switch demo role</div>
            <p className="mt-0.5 text-[11px] text-fg-subtle">Changes permissions immediately across every page.</p>
            <div className="mt-3 space-y-1.5">
              {(['admin', 'analyst', 'viewer'] as const).map((r) => (
                <button
                  key={r}
                  onClick={() => switchRole(r)}
                  className={cn(
                    'flex w-full items-center gap-2.5 rounded-lg border px-3 py-2 text-left',
                    session?.role === r ? 'border-accent bg-accent-soft' : 'border-border hover:border-fg-subtle',
                  )}
                >
                  <span className={cn('flex h-6 w-6 flex-none items-center justify-center rounded-md text-[10px] font-bold', session?.role === r ? 'bg-accent text-accent-contrast' : 'bg-panel-2 text-fg-muted')}>{r[0].toUpperCase()}</span>
                  <span className="min-w-0 flex-1">
                    <span className="block text-[12px] font-semibold capitalize">{roleLabel(r)}</span>
                    <span className="block text-[10.5px] text-fg-subtle">
                      {r === 'admin' ? 'Everything, including users, enrollment and audit.' : r === 'analyst' ? 'Triage, investigate, propose and approve responses.' : 'Read-only across every page.'}
                    </span>
                  </span>
                  {session?.role === r && <Check size={13} className="text-accent" />}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {tab === 'appearance' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-6">
            <div className="text-[12.5px] font-bold">Theme</div>
            <div className="mt-0.5 text-[11px] text-fg-subtle">The choice is persisted in localStorage and applied on load.</div>
            <div className="mt-3 grid grid-cols-2 gap-2">
              {([
                { id: 'dark' as const, label: 'Dark', icon: <Moon size={14} />, desc: '#0F1117 base · indigo accent' },
                { id: 'light' as const, label: 'Light', icon: <Sun size={14} />, desc: '#F8FAFC base · indigo accent' },
              ]).map((t) => (
                <button
                  key={t.id}
                  onClick={(e) => { if (theme !== t.id) toggleTheme(centerOf(e)) }}
                  className={cn('rounded-lg border p-3 text-left', theme === t.id ? 'border-accent bg-accent-soft' : 'border-border hover:border-fg-subtle')}
                >
                  <div className="flex items-center gap-2 text-[12px] font-semibold">{t.icon}{t.label}{theme === t.id && <Check size={12} className="ml-auto text-accent" />}</div>
                  <div className="mt-1 text-[10px] text-fg-subtle">{t.desc}</div>
                </button>
              ))}
            </div>
            <div className="mt-4">
              <div className="text-[10px] font-bold uppercase tracking-wider text-fg-subtle">Preview</div>
              <div className="mt-1.5 flex gap-1.5">
                {['--bg', '--panel', '--panel-2', '--border', '--accent', '--fg'].map((v) => (
                  <div key={v} className="flex-1">
                    <div className="h-8 rounded-md border border-border" style={{ background: `var(${v})` }} />
                    <div className="mt-0.5 truncate font-mono text-[8px] text-fg-subtle">{v}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-6">
            <div className="text-[12.5px] font-bold">Density & defaults</div>
            <div className="mt-3 flex items-center justify-between border-b border-border/60 py-2">
              <div><div className="text-[11.5px] font-medium">Compact tables</div><div className="text-[10px] text-fg-subtle">13px rows, 11px meta (fixed in this mockup)</div></div>
              <Toggle checked onChange={() => undefined} disabled />
            </div>
            <div className="flex items-center justify-between border-b border-border/60 py-2">
              <div><div className="text-[11.5px] font-medium">Reduce motion</div><div className="text-[10px] text-fg-subtle">Not implemented in mockup</div></div>
              <Toggle checked={false} onChange={() => undefined} disabled />
            </div>
            <div className="mt-3 rounded-lg border border-dashed border-border p-2.5 text-[10px] leading-snug text-fg-subtle">
              The visual system is intentionally fixed: 14px base, 13px dense tables, 11px metadata. Theme is the only appearance control.
            </div>
          </div>
        </div>
      )}

      {tab === 'notifications' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-7">
            <div className="text-[12.5px] font-bold">Notification preferences</div>
            <div className="mt-2">
              {([
                { k: 'critical' as const, label: 'Critical detections', desc: 'Immediate toast + feed item for critical alerts.' },
                { k: 'high' as const, label: 'High-severity detections', desc: 'Toast + feed item for high severity.' },
                { k: 'degraded' as const, label: 'Provider / agent degradation', desc: 'Feed item when feeds or agents degrade.' },
                { k: 'digest' as const, label: 'Daily digest', desc: 'Summary of triage activity (simulated).' },
                { k: 'desktop' as const, label: 'Desktop notifications', desc: 'Not implemented — display only.' },
              ]).map((n) => (
                <div key={n.k} className="flex items-center justify-between border-b border-border/60 py-2.5 last:border-0">
                  <div>
                    <div className="flex items-center gap-1.5 text-[11.5px] font-medium"><Bell size={11} className="text-fg-subtle" />{n.label}</div>
                    <div className="mt-0.5 text-[10px] text-fg-subtle">{n.desc}</div>
                  </div>
                  <Toggle checked={prefs[n.k]} onChange={(v) => setPrefs((p) => ({ ...p, [n.k]: v }))} disabled={n.k === 'desktop'} />
                </div>
              ))}
            </div>
            <Button className="mt-3" variant="primary" size="sm" onClick={savePrefs}><Save size={12} /> Save preferences</Button>
          </div>
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-5">
            <div className="text-[12.5px] font-bold">How notifications cascade</div>
            <ol className="mt-2 space-y-2">
              {['A store action mutates domain data.', 'A toast appears bottom-right for immediate feedback.', 'A feed item is written to the topbar bell.', 'An append-only audit entry anchors the change.'].map((t, i) => (
                <li key={i} className="flex items-start gap-2 text-[11px] leading-snug text-fg-muted">
                  <span className="mt-px flex h-4 w-4 flex-none items-center justify-center rounded-full bg-panel-2 font-mono text-[9px] text-fg-subtle">{i + 1}</span>{t}
                </li>
              ))}
            </ol>
            <div className="mt-3 rounded-lg border border-dashed border-warn/50 bg-warn/5 p-2.5 text-[10px] leading-snug text-fg-muted">
              Preference toggles are local UI state; the current demo cascade always fires for critical/high detections.
            </div>
          </div>
        </div>
      )}

      {tab === 'defaults' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-7">
            <div className="text-[12.5px] font-bold">Detection & triage defaults</div>
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <Field label="Minimum severity to surface">
                <Select ariaLabel="Minimum severity" value={defaults.minSev} onChange={(v) => setDefaults((d) => ({ ...d, minSev: v }))} options={[{ value: 'low', label: 'Low' }, { value: 'medium', label: 'Medium' }, { value: 'high', label: 'High' }, { value: 'critical', label: 'Critical only' }]} className="w-full" />
              </Field>
              <Field label="Event retention window">
                <Select ariaLabel="Retention" value={defaults.retention} onChange={(v) => setDefaults((d) => ({ ...d, retention: v }))} options={[{ value: '7d', label: '7 days' }, { value: '30d', label: '30 days' }, { value: '90d', label: '90 days' }]} className="w-full" />
              </Field>
            </div>
            <div className="flex items-center justify-between border-b border-border/60 py-2.5">
              <div><div className="text-[11.5px] font-medium">Auto-create ticket on critical incident</div><div className="text-[10px] text-fg-subtle">Display only — no ticketing integration.</div></div>
              <Toggle checked={defaults.autoTicket} onChange={(v) => setDefaults((d) => ({ ...d, autoTicket: v }))} />
            </div>
            <div className="flex items-center justify-between border-b border-border/60 py-2.5">
              <div><div className="text-[11.5px] font-medium">Correlate detections into incidents</div><div className="text-[10px] text-fg-subtle">Seeded incidents already reflect correlation.</div></div>
              <Toggle checked={defaults.correlate} onChange={(v) => setDefaults((d) => ({ ...d, correlate: v }))} />
            </div>
            <Button className="mt-3" variant="primary" size="sm" onClick={saveDefaults}><Save size={12} /> Save defaults</Button>
          </div>
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-5">
            <div className="flex items-center gap-1.5 text-[12.5px] font-bold"><SlidersHorizontal size={13} /> Current simulation behavior</div>
            <div className="mt-2 space-y-1.5 text-[11px] text-fg-muted">
              <div className="flex justify-between border-b border-border/60 py-1"><span>Ingest interval</span><Mono>~6 s</Mono></div>
              <div className="flex justify-between border-b border-border/60 py-1"><span>Events per tick</span><Mono>1–3 + beacon</Mono></div>
              <div className="flex justify-between border-b border-border/60 py-1"><span>New detection cadence</span><Mono>every ~6 ticks</Mono></div>
              <div className="flex justify-between border-b border-border/60 py-1"><span>Seeded detections</span><Mono>22 current</Mono></div>
              <div className="flex justify-between py-1"><span>Seeded endpoints</span><Mono>10</Mono></div>
            </div>
            <div className="mt-3 rounded-lg border border-dashed border-border p-2.5 text-[10px] leading-snug text-fg-subtle">
              These values are fixed in code so the demo behaves consistently. The polling query lives in the app shell; a real API would replace it directly.
            </div>
          </div>
        </div>
      )}

      {tab === 'users' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel lg:col-span-7">
            <div className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
              <div className="text-[12.5px] font-bold">Users</div>
              {!isAdmin && <span className="text-[10px] text-warn">admin-only management</span>}
              <Button size="sm" variant="primary" disabled={!isAdmin} onClick={() => setAddOpen(true)}><Plus size={11} /> Add user</Button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    {['Name', 'Email', 'Role', 'Last active', 'Status', ''].map((h) => (
                      <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => (
                    <tr key={u.id} className="border-b border-border/60 last:border-0">
                      <td className="px-2.5 py-2">
                        <div className="text-[11.5px] font-semibold">{u.name}</div>
                        <Mono className="text-[9.5px] text-fg-subtle">{u.id}</Mono>
                      </td>
                      <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-muted">{u.email}</Mono></td>
                      <td className="px-2.5 py-2"><span className="text-[10.5px] capitalize text-fg-muted">{roleLabel(u.role)}</span></td>
                      <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-subtle">{ago(u.lastActive)}</Mono></td>
                      <td className="px-2.5 py-2">
                        <GenericPill className={u.status === 'active' ? 'pill-resolved' : 'pill-fp'}>{u.status}</GenericPill>
                      </td>
                      <td className="px-2.5 py-2 text-right">
                        <Button size="sm" variant="ghost" disabled={!isAdmin || u.id === session?.id} className="!px-1.5 !py-0.5 !text-[10px]" onClick={() => toggleUser(u.id, actor)}>
                          {u.status === 'active' ? 'Disable' : 'Enable'}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!isAdmin && (
              <div className="border-t border-border px-3.5 py-2 text-[10px] text-fg-subtle">
                You can inspect the user list, but adding or disabling users requires the admin role.
              </div>
            )}
          </div>

          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-5">
            <div className="flex items-center gap-1.5 text-[12.5px] font-bold"><ShieldCheck size={13} /> RBAC matrix</div>
            <div className="mt-2 overflow-x-auto">
              <table className="w-full border-collapse text-[10.5px]">
                <thead>
                  <tr>
                    <th className="border-b border-border py-1.5 text-left font-bold uppercase tracking-wider text-fg-subtle">Capability</th>
                    {(['admin', 'analyst', 'viewer'] as const).map((r) => (
                      <th key={r} className="border-b border-border py-1.5 text-center font-bold uppercase tracking-wider text-fg-subtle">{r}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {CAPS.map((c) => (
                    <tr key={c.key} className="border-b border-border/60 last:border-0">
                      <td className="py-1 pr-1 text-fg-muted">{c.label}</td>
                      {[c.admin, c.analyst, c.viewer].map((allowed, i) => (
                        <td key={i} className="py-1 text-center">
                          {allowed ? <Check size={11} className="mx-auto text-ok" /> : <X size={11} className="mx-auto text-fg-subtle" />}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="mt-2 text-[10px] leading-snug text-fg-subtle">
              Enforcement is demo-level: disabled buttons and page guards. It is not a security boundary.
            </div>
          </div>
        </div>
      )}

      <Modal
        open={addOpen}
        onClose={() => setAddOpen(false)}
        title="Add user"
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setAddOpen(false)}>Cancel</Button>
            <Button
              variant="primary"
              disabled={!uName.trim() || !uEmail.includes('@')}
              onClick={() => {
                addUser(uName.trim(), uEmail.trim(), uRole, actor)
                setAddOpen(false)
                setUName('')
                setUEmail('')
                setURole('analyst')
              }}
            >
              Create user
            </Button>
          </div>
        }
      >
        <Field label="Full name"><input className={inputCls} placeholder="e.g. K. Alvarez" value={uName} onChange={(e) => setUName(e.target.value)} /></Field>
        <Field label="Email"><input className={inputCls} placeholder="name@corp.local" value={uEmail} onChange={(e) => setUEmail(e.target.value)} /></Field>
        <Field label="Role" hint="Viewer is read-only; analyst can triage and approve responses; admin adds users, enrollment and audit.">
          <Select ariaLabel="Role" value={uRole} onChange={(v) => setURole(v as Role)} options={[{ value: 'analyst', label: 'Analyst' }, { value: 'viewer', label: 'Viewer' }, { value: 'admin', label: 'Administrator' }]} className="w-full" />
        </Field>
        {!isAdmin && <EmptyState title="Read-only" sub="Switch to admin to create users." icon={<Users size={16} />} />}
      </Modal>

      <div className="mt-3 text-center text-[10px] text-fg-subtle">
        Settings changes are simulated and session-local. No credentials are stored or transmitted.
      </div>
    </div>
  )
}
