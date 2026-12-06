/* Settings on the live API: real identity + user administration, with the
   appearance/preference controls kept local to the browser. */
import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Bell, Check, Download, Eye, EyeOff, KeyRound, Link2, Loader2, Moon, Network, Palette, Plus, Save, ShieldCheck,
  SlidersHorizontal, Sun, Trash2, UserRound, Users, X,
} from 'lucide-react'
import { liveApi, type LiveIntelKeyStatus, type LiveUser } from '../../lib/liveApi'
import { RefreshCw } from 'lucide-react'
import { useUi, currentDataMode } from '../../stores/ui'
import { can, roleLabel } from '../../lib/rbac'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import { centerOf } from '../../lib/pointer'
import { IS_DESKTOP } from '../../lib/desktop'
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

type NotifPrefs = { critical: boolean; high: boolean; degraded: boolean; digest: boolean; sound: boolean }

type IntelKeyRow = {
  item?: LiveIntelKeyStatus
  draft: string
  show: boolean
  busy: boolean
  result?: { ok: boolean; msg: string }
}

/* Threat Intel keys card: paste provider keys, stored DPAPI-encrypted on this
   device, effective immediately (the enrichment layer reads them per lookup).
   Full keys never come back to the UI - only masked previews. */
function IntelKeysCard() {
  const pushToast = useUi((s) => s.pushToast)
  const { data, isLoading, refetch } = useQuery({
    queryKey: ['intel-keys'],
    queryFn: liveApi.intelKeys,
    retry: 1,
  })
  const [rows, setRows] = useState<Record<string, IntelKeyRow>>({})

  const items = data?.items ?? []
  const rowFor = (kind: string): IntelKeyRow =>
    rows[kind] ?? { item: items.find((i) => i.kind === kind), draft: '', show: false, busy: false }

  const patch = (kind: string, p: Partial<IntelKeyRow>) =>
    setRows((r) => ({ ...r, [kind]: { ...rowFor(kind), ...p } }))

  const save = async (kind: string) => {
    const key = (rowFor(kind).draft ?? '').trim()
    if (!key) {
      pushToast('err', 'Empty key', 'Paste the provider key first')
      return
    }
    patch(kind, { busy: true })
    try {
      await liveApi.saveIntelKey(kind, key)
      pushToast('ok', 'Key saved', 'DPAPI-encrypted on this device · effective immediately')
      setRows((r) => ({ ...r, [kind]: { ...rowFor(kind), draft: '', busy: false, result: undefined } }))
      await refetch()
    } catch (e) {
      patch(kind, { busy: false })
      pushToast('err', 'Save failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const clear = async (kind: string) => {
    patch(kind, { busy: true })
    try {
      await liveApi.clearIntelKey(kind)
      pushToast('info', 'Key removed', 'Falls back to environment variable (if set) or SIM mode')
      setRows((r) => ({ ...r, [kind]: { ...rowFor(kind), draft: '', busy: false, result: undefined } }))
      await refetch()
    } catch (e) {
      patch(kind, { busy: false })
      pushToast('err', 'Remove failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const test = async (kind: string) => {
    patch(kind, { busy: true, result: undefined })
    try {
      const out = await liveApi.testIntelKey(kind)
      patch(kind, {
        busy: false,
        result: out.ok
          ? { ok: true, msg: 'Key works - provider reachable' }
          : { ok: false, msg: out.error ?? 'rejected' },
      })
    } catch (e) {
      patch(kind, { busy: false, result: { ok: false, msg: e instanceof Error ? e.message : 'unknown error' } })
    }
  }

  return (
    <div className="mt-3 grid grid-cols-12 gap-3">
      <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-7">
        <div className="flex items-center gap-1.5 text-[12.5px] font-bold"><KeyRound size={13} /> Provider API keys</div>
        <p className="mt-0.5 text-[11px] text-fg-subtle">
          Your keys, your machine: stored DPAPI-encrypted in the local database and used for real
          enrichment lookups. Free tiers cover all four providers.
        </p>

        {isLoading && <div className="mt-3 text-[11.5px] text-fg-subtle">Reading key status…</div>}

        <div className="mt-3 space-y-2.5">
          {items.map((st) => {
            const row = rowFor(st.kind)
            return (
              <div key={st.kind} className="rounded-lg border border-border bg-bg p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[12px] font-bold">{st.provider}</span>
                  <Mono className="text-[9.5px] text-fg-subtle">{st.envKey}</Mono>
                  {st.keyed ? (
                    <GenericPill className={st.source === 'dashboard' ? 'pill-resolved' : 'pill-progress'}>
                      {st.source === 'dashboard' ? 'stored on device' : 'from environment'}
                    </GenericPill>
                  ) : (
                    <GenericPill className="pill-fp">not configured · SIM fallback</GenericPill>
                  )}
                  {st.keyed && st.preview && <Mono className="ml-auto text-[10px] text-fg-subtle">{st.preview}</Mono>}
                </div>

                <div className="mt-2 flex gap-2">
                  <div className="relative flex-1">
                    <input
                      type={row.show ? 'text' : 'password'}
                      className={inputCls + ' pr-9'}
                      placeholder={st.keyed ? 'Paste to replace…' : `Paste ${st.provider} API key…`}
                      value={row.draft}
                      onChange={(e) => patch(st.kind, { draft: e.target.value })}
                      autoComplete="off"
                    />
                    <button
                      type="button"
                      onClick={() => patch(st.kind, { show: !row.show })}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg"
                      aria-label="Toggle key visibility"
                    >
                      {row.show ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                  </div>
                  <Button size="sm" variant="primary" disabled={row.busy || !row.draft.trim()} onClick={() => void save(st.kind)}>
                    {row.busy ? <Loader2 size={12} className="animate-spin" /> : <Save size={12} />} Save
                  </Button>
                  <Button size="sm" variant="ghost" disabled={row.busy || !st.keyed} onClick={() => void test(st.kind)} title={st.keyed ? 'One real lookup to validate' : 'Save a key first'}>
                    Test
                  </Button>
                  {st.keyed && st.source === 'dashboard' && (
                    <Button size="sm" variant="ghost" className="!text-err hover:!bg-err/10" disabled={row.busy} onClick={() => void clear(st.kind)}>
                      Clear
                    </Button>
                  )}
                </div>

                {row.result && (
                  <div className={cn('mt-2 rounded-md px-2 py-1 text-[10.5px] font-medium',
                    row.result.ok ? 'bg-ok/10 text-ok' : 'bg-err/10 text-err')}>
                    {row.result.ok ? '✓ ' : '✗ '}{row.result.msg}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      </div>

      <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-5">
        <div className="flex items-center gap-1.5 text-[12.5px] font-bold"><ShieldCheck size={13} /> What keys change</div>
        <ol className="mt-2 space-y-2">
          {[
            'Enrichment lookup (Threat Intelligence page) runs real queries: abuse scores, threat pulses, active malware records, engine detections.',
            'Results are flagged real instead of SIM.',
            'Detection rules are unchanged - they match your local IOC list; enrichment is how you choose what to add.',
            'Keys stay on this device (DPAPI-encrypted), are never synced, and never leave the service except to the provider you configured.',
          ].map((t, i) => (
            <li key={i} className="flex items-start gap-2 text-[11px] leading-snug text-fg-muted">
              <span className="mt-px flex h-4 w-4 flex-none items-center justify-center rounded-full bg-panel-2 font-mono text-[9px] text-fg-subtle">{i + 1}</span>{t}
            </li>
          ))}
        </ol>
        <div className="mt-3 rounded-lg border border-dashed border-warn/50 bg-warn/5 p-2.5 text-[10px] leading-snug text-fg-muted">
          Free tiers: AbuseIPDB 1,000 checks/day · VirusTotal 4/min, 500/day · OTX and ThreatFox free.
          Dashboard keys override environment variables; clearing a key falls back to env (if set) or SIM.
        </div>
      </div>
    </div>
  )
}

/* EDR API credential card: the machine's own login for SOAR's connector.
   Auto-generated on first view, DPAPI-encrypted at rest, regenerable. */
function CredentialCard() {
  const pushToast = useUi((s) => s.pushToast)
  const { data: cred, refetch } = useQuery({
    queryKey: ['edr-credential'],
    queryFn: liveApi.credential,
    retry: 1,
    staleTime: 5 * 60_000,
  })
  const [show, setShow] = useState(false)
  const [busy, setBusy] = useState(false)

  const rotate = async () => {
    setBusy(true)
    try {
      await liveApi.rotateCredential()
      pushToast('ok', 'Credential regenerated', 'The old password is invalid - paste the new one into SOAR')
      await refetch()
    } catch (e) {
      pushToast('err', 'Regenerate failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="rounded-lg border border-border bg-bg p-3">
      <div className="flex items-center gap-2">
        <Mono className="text-[10px] text-fg-subtle w-14">email</Mono>
        <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-fg">{cred?.email ?? '...'}</span>
      </div>
      <div className="mt-1 flex items-center gap-2">
        <Mono className="text-[10px] text-fg-subtle w-14">password</Mono>
        <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-fg">
          {show ? cred?.password ?? '...' : '••••••••••••'}
        </span>
        <button onClick={() => setShow((v) => !v)} className="flex-none text-fg-subtle hover:text-fg" aria-label="Toggle password visibility">
          {show ? <EyeOff size={12} /> : <Eye size={12} />}
        </button>
      </div>
      <Button size="sm" variant="ghost" className="mt-1.5" disabled={busy} onClick={() => void rotate()}>
        {busy ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />} Regenerate
      </Button>
    </div>
  )
}

/* SOAR / webhook integration card: high and critical detections are pushed
   (HMAC-SHA256 signed, X-Aegis-Signature) to the configured URL. The receiver
   contract matches SOAR's ingest normalizer (sev / mitre / hostname keys). */
function WebhooksCard() {
  const pushToast = useUi((s) => s.pushToast)
  const { data, isLoading, refetch } = useQuery({
    queryKey: ['live-webhooks'],
    queryFn: liveApi.webhooks,
    retry: 1,
  })
  const items = data?.items ?? []

  const [url, setUrl] = useState('')
  const [secret, setSecret] = useState('')
  const [busy, setBusy] = useState(false)
  const [testing, setTesting] = useState<string | null>(null)
  const [results, setResults] = useState<Record<string, { ok: boolean; msg: string }>>({})

  const add = async () => {
    if (!url.trim().startsWith('http')) {
      pushToast('err', 'Invalid URL', 'The webhook URL must start with http(s)://')
      return
    }
    setBusy(true)
    try {
      await liveApi.createWebhook(url.trim(), secret.trim(), 'detections')
      pushToast('ok', 'Webhook added', 'High and critical detections will be pushed (signed)')
      setUrl(''); setSecret('')
      await refetch()
    } catch (e) {
      pushToast('err', 'Add failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(false)
    }
  }

  const remove = async (id: string) => {
    try {
      await liveApi.deleteWebhook(id)
      pushToast('info', 'Webhook removed', 'Detections will no longer be pushed there')
      await refetch()
    } catch (e) {
      pushToast('err', 'Delete failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const test = async (id: string) => {
    setTesting(id); setResults((r) => ({ ...r, [id]: { ok: false, msg: 'sending…' } }))
    try {
      const out = await liveApi.testWebhook(id)
      setResults((r) => ({
        ...r,
        [id]: out.ok
          ? { ok: true, msg: `Delivered (HTTP ${out.status ?? 200}) - check your SOAR for the test event` }
          : { ok: false, msg: out.error ?? `rejected (HTTP ${out.status ?? '?'})` },
      }))
    } catch (e) {
      setResults((r) => ({ ...r, [id]: { ok: false, msg: e instanceof Error ? e.message : 'unknown error' } }))
    } finally {
      setTesting(null)
    }
  }

  return (
    <div className="mt-3 grid grid-cols-12 gap-3">
      <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-7">
        <div className="flex items-center gap-1.5 text-[12.5px] font-bold"><Link2 size={13} /> Webhook destinations</div>
        <p className="mt-0.5 text-[11px] text-fg-subtle">
          High and critical detections are pushed here, signed with HMAC-SHA256
          (header <Mono>X-Aegis-Signature</Mono>).
        </p>

        <div className="mt-3 space-y-2.5">
          {items.map((w) => (
            <div key={w.id} className="rounded-lg border border-border bg-bg p-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="min-w-0 flex-1 break-all font-mono text-[11px] text-fg">{w.url}</span>
                <GenericPill className="pill-progress">{w.kind}</GenericPill>
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-2 text-[10px] text-fg-subtle">
                <span>fires: {w.fireCount}</span>
                {w.lastCode != null && <span>· last HTTP {w.lastCode}</span>}
                {w.lastFire && <span>· {ago(new Date(w.lastFire).getTime())}</span>}
                <span className="ml-auto flex flex-none gap-1">
                  <Button size="sm" variant="ghost" disabled={testing === w.id} onClick={() => void test(w.id)}>
                    {testing === w.id ? <Loader2 size={12} className="animate-spin" /> : <Link2 size={12} />} Test
                  </Button>
                  <Button size="sm" variant="ghost" className="!text-err hover:!bg-err/10" onClick={() => void remove(w.id)}>
                    <Trash2 size={12} /> Remove
                  </Button>
                </span>
              </div>
              {results[w.id] && (
                <div className={cn('mt-2 rounded-md px-2 py-1 text-[10.5px] font-medium',
                  results[w.id].ok ? 'bg-ok/10 text-ok' : 'bg-err/10 text-err')}>
                  {results[w.id].ok ? '✓ ' : '✗ '}{results[w.id].msg}
                </div>
              )}
            </div>
          ))}
          {items.length === 0 && !isLoading && (
            <EmptyState title="No webhook configured" sub="Add your SOAR ingest URL to stream detections." icon={<Link2 size={16} />} />
          )}
        </div>

        <div className="mt-3 rounded-lg border border-border bg-bg p-3">
          <div className="grid gap-2 sm:grid-cols-2">
            <Field label="Ingest URL">
              <input className={inputCls} placeholder="http://localhost:8080/api/v1/ingest/webhook/aegis-edr"
                value={url} onChange={(e) => setUrl(e.target.value)} />
            </Field>
            <Field label="Shared secret (HMAC)" hint="The ingest source's secret - shown once when created in SOAR">
              <input className={inputCls} type="password" placeholder="secret" value={secret}
                onChange={(e) => setSecret(e.target.value)} autoComplete="off" />
            </Field>
          </div>
          <Button size="sm" variant="primary" className="mt-2" disabled={busy || !url.trim()} onClick={() => void add()}>
            {busy ? <Loader2 size={12} className="animate-spin" /> : <Plus size={12} />} Add webhook
          </Button>
        </div>
      </div>

      <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-5">
        <div className="flex items-center gap-1.5 text-[12.5px] font-bold"><KeyRound size={13} /> EDR API credential</div>
        <p className="mt-0.5 text-[11px] text-fg-subtle">
          For SOAR's aegis-edr connector: paste this email + password into the
          integration's credential vault (email:password format).
        </p>
        <div className="mt-2.5">
          <CredentialCard />
        </div>
        <div className="mt-3 rounded-lg border border-dashed border-border p-2.5 text-[10px] leading-snug text-fg-subtle">
          This is the machine's own API credential - DPAPI-encrypted at rest,
          regenerable at any time (the old one becomes invalid). It only works
          against this device's API.
        </div>
      </div>
    </div>
  )
}

function ExclusionsCard() {
  const pushToast = useUi((s) => s.pushToast)
  const { data, isLoading, refetch } = useQuery({
    queryKey: ['live-exclusions'],
    queryFn: liveApi.exclusions,
    retry: 1,
  })
  const items = data?.items ?? []

  const [kind, setKind] = useState<'image' | 'path' | 'hash'>('image')
  const [value, setValue] = useState('')
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)

  const add = async () => {
    if (!value.trim()) {
      pushToast('err', 'Value required', 'Enter the process name, path prefix or SHA-256 to exclude')
      return
    }
    setBusy(true)
    try {
      await liveApi.createExclusion(kind, value.trim(), note.trim())
      pushToast('ok', 'Exclusion added', 'Future detections for this process are suppressed')
      setValue(''); setNote('')
      await refetch()
    } catch (e) {
      pushToast('err', 'Add failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(false)
    }
  }

  const remove = async (id: string) => {
    try {
      await liveApi.deleteExclusion(id)
      pushToast('info', 'Exclusion removed', 'The detector will flag this process again if it misbehaves')
      await refetch()
    } catch (e) {
      pushToast('err', 'Remove failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const kindLabel: Record<string, string> = { image: 'process name', path: 'path prefix', hash: 'SHA-256' }

  return (
    <div className="mt-3 grid grid-cols-12 gap-3">
      <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-7">
        <div className="text-[12.5px] font-bold">Process exclusions</div>
        <p className="mt-0.5 text-[11px] text-fg-subtle">
          Known-benign tools the behavioral detectors skip (unsigned utilities,
          user-path apps). Exclusions suppress future detections only.
        </p>

        <div className="mt-3 rounded-lg border border-border bg-bg p-3">
          <div className="grid gap-2 sm:grid-cols-[140px_1fr]">
            <Field label="Match by">
              <Select
                ariaLabel="Exclusion kind"
                value={kind}
                onChange={(v) => setKind(v as typeof kind)}
                options={[
                  { value: 'image', label: 'Process name' },
                  { value: 'path', label: 'Path prefix' },
                  { value: 'hash', label: 'SHA-256' },
                ]}
                className="w-full"
              />
            </Field>
            <Field label={kind === 'image' ? 'Process name' : kind === 'path' ? 'Folder prefix' : 'File hash'}>
              <input className={inputCls} placeholder={kind === 'image' ? 'GHelper.exe' : kind === 'path' ? 'C:\\Tools\\GHelper\\' : '8c12c9f4…'}
                value={value} onChange={(e) => setValue(e.target.value)} />
            </Field>
          </div>
          <Field label="Note (optional)">
            <input className={inputCls} placeholder="e.g. ASUS system utility - known good" value={note}
              onChange={(e) => setNote(e.target.value)} />
          </Field>
          <Button size="sm" variant="primary" disabled={busy || !value.trim()} onClick={() => void add()}>
            {busy ? <Loader2 size={12} className="animate-spin" /> : <Plus size={12} />} Add exclusion
          </Button>
        </div>

        <div className="mt-3 space-y-2">
          {items.map((ex) => (
            <div key={ex.id} className="flex items-center gap-2 rounded-lg border border-border bg-bg px-2.5 py-2">
              <GenericPill className="pill-progress">{kindLabel[ex.kind] ?? ex.kind}</GenericPill>
              <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-fg" title={ex.value}>{ex.value}</span>
              {ex.note && <span className="hidden truncate text-[10px] text-fg-subtle md:inline">{ex.note}</span>}
              <Button size="sm" variant="ghost" className="!px-1.5 !py-0.5 !text-[10px] !text-err hover:!bg-err/10"
                onClick={() => void remove(ex.id)}>
                Remove
              </Button>
            </div>
          ))}
          {items.length === 0 && !isLoading && (
            <EmptyState title="No exclusions" sub="Add one when a known-good tool keeps getting flagged." icon={<ShieldCheck size={16} />} />
          )}
        </div>
      </div>

      <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-5">
        <div className="flex items-center gap-1.5 text-[12.5px] font-bold"><ShieldCheck size={13} /> How matching works</div>
        <ul className="mt-2 space-y-2 text-[11px] leading-snug text-fg-muted">
          <li><b className="text-fg">Process name</b> matches the image basename exactly (case-insensitive) - survives folder moves.</li>
          <li><b className="text-fg">Path prefix</b> matches everything under a folder - use for whole tools with helpers.</li>
          <li><b className="text-fg">SHA-256</b> matches the exact file - strongest, survives renames.</li>
        </ul>
        <div className="mt-3 rounded-lg border border-dashed border-warn/50 bg-warn/5 p-2.5 text-[10px] leading-snug text-fg-muted">
          Exclusions reduce detection coverage - only add tools you trust. They suppress the
          behavioral detectors (unsigned callout, user-path execution, command lines) but NOT
          IOC matches: an excluded process talking to a known-bad IP still alerts.
          Adding one does not delete existing detections - clear them from the Data tab.
        </div>
        <LearnedPublishers />
      </div>
    </div>
  )
}

/* Learned publishers: the engine's self-learning trust list. Signed vendors
   with 3+ distinct observed images stop feeding the user-path/unsigned
   detectors; their install dirs cover unsigned helpers (updaters, crashpad).
   Trust never applies to IOC matches or injection/tamper detections. */
function LearnedPublishers() {
  const pushToast = useUi((s) => s.pushToast)
  const qc = useQueryClient()
  const { data } = useQuery({ queryKey: ['learned-publishers'], queryFn: liveApi.publishers, refetchInterval: 30000 })
  const [busy, setBusy] = useState(false)
  const items = data?.items ?? []

  const reset = async () => {
    setBusy(true)
    try {
      await liveApi.clearPublishers()
      pushToast('info', 'Learned publishers reset', 'Everyday software will be re-learned as it runs')
      await qc.invalidateQueries({ queryKey: ['learned-publishers'] })
    } catch (e) {
      pushToast('err', 'Reset failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="mt-4 border-t border-border pt-3">
      <div className="flex items-center justify-between">
        <div className="text-[12px] font-bold">Learned publishers ({items.length})</div>
        {items.length > 0 && (
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => void reset()}>
            {busy ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />} Reset
          </Button>
        )}
      </div>
      <p className="mt-0.5 text-[10px] leading-snug text-fg-subtle">
        The engine auto-learns signed software vendors as they run. A publisher with 3+ distinct
        signed images stops feeding the user-path and unsigned-callout detectors - its install
        folder also covers unsigned helpers. IOC matches, injection and tamper detections are
        never suppressed by this.
      </p>
      <div className="mt-2 space-y-1.5">
        {items.slice(0, 8).map((p) => (
          <div key={p.publisher} className="flex items-center gap-2 rounded-lg border border-border bg-bg px-2.5 py-1.5">
            <span className={'h-1.5 w-1.5 flex-none rounded-full ' + (p.trusted ? 'bg-ok' : 'bg-warn')} />
            <span className="min-w-0 flex-1 truncate text-[11px] text-fg" title={p.samplePath}>{p.publisher}</span>
            <span className="flex-none text-[10px] text-fg-subtle">{p.images} images{p.trusted ? ' - trusted' : ''}</span>
          </div>
        ))}
        {items.length === 0 && (
          <div className="rounded-lg border border-dashed border-border p-2.5 text-[10px] text-fg-subtle">
            Nothing learned yet - publishers appear as signed software runs.
          </div>
        )}
      </div>
    </div>
  )
}

/* Feeds card (Phase 4/6): external identity + email sources polled by the
   service and normalized into the entity pipeline. Authentik = IdP audit
   (impossible-travel, credential-fatigue detectors); Mailpit = email sink
   (sender domains feed phishing correlation). */
function FeedsCard() {
  const pushToast = useUi((s) => s.pushToast)
  const { data: cfg } = useQuery({ queryKey: ['feeds-config'], queryFn: liveApi.feedsConfig })
  const [authentikUrl, setAuthentikUrl] = useState('')
  const [authentikToken, setAuthentikToken] = useState('')
  const [mailpitUrl, setMailpitUrl] = useState('')
  const [busy, setBusy] = useState(false)

  // seed the form once the stored config arrives
  useState(() => {
    if (cfg) {
      setAuthentikUrl(cfg.authentikUrl || 'http://localhost:9000')
      setAuthentikToken(cfg.authentikToken || '')
      setMailpitUrl(cfg.mailpitUrl || 'http://localhost:8025')
    }
  })

  const save = async () => {
    setBusy(true)
    try {
      await liveApi.saveFeedsConfig({
        authentikUrl: authentikUrl.trim(),
        authentikToken: authentikToken.trim(),
        mailpitUrl: mailpitUrl.trim(),
        intervalSec: 30,
      })
      pushToast('ok', 'Feeds saved', 'The poller picks the new config up on its next tick')
    } catch (e) {
      pushToast('err', 'Save failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="mt-3 grid grid-cols-12 gap-3">
      <div className="col-span-12 rounded-xl border border-border bg-panel p-4">
        <div className="flex items-center gap-1.5 text-[12.5px] font-bold"><Network size={13} /> External feeds (Phase 4/6)</div>
        <p className="mt-0.5 text-[11px] text-fg-subtle">
          Poll external identity + email sources and normalize them into the same
          entity pipeline. Deploy the stack with
          <code className="mx-1 rounded bg-panel-2 px-1.5 py-0.5 font-mono text-[10.5px]">docker compose -f deploy/feeds/docker-compose.yml up -d</code>
          then point the fields at it.
        </p>
        <div className="mt-3 grid gap-3 lg:grid-cols-2">
          <div className="rounded-lg border border-border bg-bg p-3">
            <div className="text-[12px] font-semibold">Authentik (IdP) - Phase 4 identity</div>
            <div className="mt-0.5 text-[10px] text-fg-subtle">
              Login events feed the impossible-travel and credential-fatigue detectors.
              Default admin: akadmin - set the bootstrap values in the compose file.
            </div>
            <Field label="Base URL">
              <input className={inputCls} placeholder="http://localhost:9000" value={authentikUrl}
                onChange={(e) => setAuthentikUrl(e.target.value)} />
            </Field>
            <Field label="API token (bearer)">
              <input className={inputCls} placeholder="kyo-feed-token-change-me-0000000000" value={authentikToken}
                onChange={(e) => setAuthentikToken(e.target.value)} />
            </Field>
          </div>
          <div className="rounded-lg border border-border bg-bg p-3">
            <div className="text-[12px] font-semibold">Mailpit (email sink) - Phase 4 email</div>
            <div className="mt-0.5 text-[10px] text-fg-subtle">
              Received senders become domain entities feeding phishing correlation.
              SMTP on port 1025, web UI on 8025.
            </div>
            <Field label="Base URL">
              <input className={inputCls} placeholder="http://localhost:8025" value={mailpitUrl}
                onChange={(e) => setMailpitUrl(e.target.value)} />
            </Field>
            <div className="rounded-lg border border-dashed border-border p-2.5 text-[10px] leading-snug text-fg-subtle">
              Poll interval is 30 s. Credentials are stored DPAPI-encrypted on this device.
              Send a test mail to anything@kyo.local via SMTP localhost:1025 to see it flow.
            </div>
          </div>
        </div>
        <Button size="sm" variant="primary" className="mt-3" disabled={busy} onClick={() => void save()}>
          {busy ? <Loader2 size={12} className="animate-spin" /> : <Save size={12} />} Save feeds
        </Button>
      </div>
    </div>
  )
}

/* Sysmon telemetry card: the DLL-injection, remote-thread, cross-process,
   Run-key and canary detectors consume event types only Sysmon produces.
   One-click install via the bundled script; status polls while installing. */
function SysmonCard() {
  const pushToast = useUi((s) => s.pushToast)
  const qc = useQueryClient()
  // poll fast while installing, slow otherwise
  const { data: st } = useQuery({
    queryKey: ['sysmon-status'],
    queryFn: liveApi.sysmonStatus,
    refetchInterval: (q) => {
      const d = q.state.data as { installing?: boolean } | undefined
      return d?.installing ? 4000 : 60000
    },
  })
  const [busy, setBusy] = useState(false)

  const install = async () => {
    setBusy(true)
    try {
      await liveApi.installSysmon()
      pushToast('ok', 'Sysmon install started', 'Downloading the Sysinternals package - status updates below')
    } catch (e) {
      pushToast('err', 'Install failed to start', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(false)
      void qc.invalidateQueries({ queryKey: ['sysmon-status'] })
    }
  }

  const ok = st?.installed
  return (
    <div className="mt-3 rounded-lg border border-border bg-bg p-3">
      <div className="flex items-center gap-3">
        <span className={'flex h-7 w-7 flex-none items-center justify-center rounded-lg ' + (ok ? 'bg-ok/15 text-ok' : 'bg-warn/15 text-warn')}>
          {st?.installing ? <Loader2 size={14} className="animate-spin" /> : ok ? <ShieldCheck size={14} /> : <Download size={14} />}
        </span>
        <div className="min-w-0 flex-1">
          <div className="text-[12px] font-semibold">Sysmon telemetry {ok ? '- active' : '- not installed'}</div>
          <div className="mt-0.5 text-[10.5px] leading-snug text-fg-subtle">
            {st?.note ?? 'Checks the Sysmon service and the bundled install script.'}
          </div>
        </div>
        {!ok && st?.scriptAvailable && (
          <Button size="sm" variant="ghost" disabled={busy || st?.installing} onClick={() => void install()}>
            {st?.installing ? <Loader2 size={12} className="animate-spin" /> : <Download size={12} />} Install
          </Button>
        )}
      </div>
    </div>
  )
}

function DataCard() {
  const pushToast = useUi((s) => s.pushToast)
  const [busy, setBusy] = useState<string | null>(null)

  const clearEvents = async () => {
    setBusy('events')
    try {
      const out = await liveApi.purgeEvents({})
      pushToast('ok', 'Events cleared', `${out.deleted.toLocaleString()} event rows deleted (audit-logged)`)
    } catch (e) {
      pushToast('err', 'Clear failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(null)
    }
  }

  const clearFindings = async () => {
    setBusy('findings')
    try {
      const out = await liveApi.purgeFindings()
      pushToast('ok', 'Detections & incidents cleared', `${out.cleared.detections} detections, ${out.cleared.incidents} incidents (audit-logged)`)
    } catch (e) {
      pushToast('err', 'Clear failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="mt-3 grid grid-cols-12 gap-3">
      <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-7">
        <div className="text-[12.5px] font-bold">Data management</div>
        <p className="mt-0.5 text-[11px] text-fg-subtle">
          Reset testing state without losing the device identity, rules, TI keys
          or this device's enrollment.
        </p>
        <div className="mt-3 space-y-2.5">
          <div className="flex items-center gap-3 rounded-lg border border-border bg-bg p-3">
            <div className="min-w-0 flex-1">
              <div className="text-[12px] font-semibold">Clear events</div>
              <div className="mt-0.5 text-[10.5px] text-fg-subtle">Deletes all collected telemetry rows. The process graph and Event Explorer start empty.</div>
            </div>
            <Button size="sm" variant="ghost" disabled={busy === 'events'} onClick={() => void clearEvents()}>
              {busy === 'events' ? <Loader2 size={12} className="animate-spin" /> : <Trash2 size={12} />} Clear
            </Button>
          </div>
          <div className="flex items-center gap-3 rounded-lg border border-border bg-bg p-3">
            <div className="min-w-0 flex-1">
              <div className="text-[12px] font-semibold">Clear detections &amp; incidents</div>
              <div className="mt-0.5 text-[10.5px] text-fg-subtle">
                Deletes all detections and incidents. Behavioral detectors will re-fire on the next tick if the triggering activity is still in the 30-minute window.
              </div>
            </div>
            <Button size="sm" variant="ghost" className="!text-err hover:!bg-err/10" disabled={busy === 'findings'} onClick={() => void clearFindings()}>
              {busy === 'findings' ? <Loader2 size={12} className="animate-spin" /> : <Trash2 size={12} />} Clear
            </Button>
          </div>
        </div>
      </div>

      <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-5">
        <div className="flex items-center gap-1.5 text-[12.5px] font-bold"><ShieldCheck size={13} /> What is always kept</div>
        <ul className="mt-2 space-y-1.5 text-[11px] text-fg-muted">
          <li>• Device identity, enrollment and settings (incl. TI keys, webhooks)</li>
          <li>• Detection rules and their enabled state</li>
          <li>• The quarantine vault and its ledger</li>
          <li>• The audit ledger — every clear action above is recorded in it</li>
        </ul>
      </div>
    </div>
  )
}

function loadPrefs(): NotifPrefs {
  try {
    const raw = localStorage.getItem('aegis-live-notifications')
    if (raw) return JSON.parse(raw) as NotifPrefs
  } catch { /* ignore */ }
  return { critical: true, high: true, degraded: true, digest: false, sound: true }
}

export function LiveSettings() {
  const theme = useUi((s) => s.theme)
  const toggleTheme = useUi((s) => s.toggleTheme)
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const isAdmin = can(session?.role, 'admin')

  const [tab, setTab] = useState('profile')
  const [prefs, setPrefs] = useState<NotifPrefs>(loadPrefs)
  const [defaults, setDefaults] = useState({ minSev: 'medium', retention: '30d', correlate: true })
  const [addOpen, setAddOpen] = useState(false)
  const [uName, setUName] = useState('')
  const [uEmail, setUEmail] = useState('')
  const [uRole, setURole] = useState<LiveUser['role']>('analyst')
  const [busy, setBusy] = useState(false)

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['live-users'],
    queryFn: liveApi.users,
    enabled: isAdmin,
    retry: 1,
  })

  const users = data?.items ?? []

  const tabs = [
    { id: 'profile', label: 'Profile & role' },
    { id: 'appearance', label: 'Appearance' },
    { id: 'notifications', label: 'Notifications' },
    { id: 'defaults', label: 'Detection defaults' },
    ...(IS_DESKTOP ? [{ id: 'intel', label: 'Threat Intel keys' }] : []),
    ...(IS_DESKTOP ? [{ id: 'integrations', label: 'Integrations' }] : []),
    ...(IS_DESKTOP ? [{ id: 'exclusions', label: 'Exclusions' }] : []),
    ...(IS_DESKTOP ? [{ id: 'data', label: 'Data' }] : []),
    { id: 'users', label: 'Users & RBAC', count: isAdmin ? users.length : undefined },
  ]

  const savePrefs = () => {
    localStorage.setItem('aegis-live-notifications', JSON.stringify(prefs))
    pushToast('ok', 'Preferences saved', 'Stored locally for this browser')
  }
  const saveDefaults = () => {
    localStorage.setItem('aegis-live-defaults', JSON.stringify(defaults))
    pushToast('ok', 'Defaults saved', `Minimum severity: ${defaults.minSev}`)
  }

  const createUser = async () => {
    setBusy(true)
    try {
      await liveApi.createUser(uName.trim(), uEmail.trim(), uRole)
      pushToast('ok', 'User created', `${uName.trim()} · ${uRole}`)
      setAddOpen(false)
      setUName('')
      setUEmail('')
      setURole('analyst')
      await refetch()
    } catch (e) {
      pushToast('err', 'Create failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(false)
    }
  }

  const patchUser = async (u: LiveUser, patch: { role?: LiveUser['role']; status?: 'active' | 'disabled' }) => {
    try {
      await liveApi.updateUser(u.id, patch)
      pushToast('ok', 'User updated', `${u.email} · ${patch.role ?? patch.status ?? 'saved'}`)
      await refetch()
    } catch (e) {
      pushToast('err', 'Update failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  return (
    <div>
      <PageHead
        title="Settings"
        sub={`Signed in as ${session?.name ?? '-'} · ${session ? roleLabel(session.role) : 'signed out'} · live API identity`}
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Workspace" value="BLUE lab" sub="tenant · Postgres-backed" icon={<ShieldCheck size={13} />} />
        <StatCard label="Users" value={isAdmin ? users.length : '-'} sub={isAdmin ? `${users.filter((u) => u.status === 'active').length} active` : 'admin-only'} icon={<Users size={13} />} />
        <StatCard label="Your role" value={session?.role ?? '-'} sub={session ? roleLabel(session.role) : ''} icon={<UserRound size={13} />} valueClass="capitalize" />
        <StatCard label="Theme" value={theme} sub="persisted to localStorage" icon={<Palette size={13} />} valueClass="capitalize" />
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={tabs}
      />

      {tab === 'profile' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-6">
            <div className="text-[12.5px] font-bold">Live session</div>
            <div className="mt-3">
              <KV
                rows={[
                  { k: 'Name', v: session?.name ?? '-' },
                  { k: 'Email', v: session?.email ?? '-', mono: true },
                  { k: 'Role', v: session ? roleLabel(session.role) : '-' },
                  { k: 'User ID', v: session?.id ?? '-', mono: true },
                  { k: 'Session', v: 'JWT issued by the Go API · role enforced server-side' },
                ]}
              />
            </div>
            <div className="mt-4 rounded-lg border border-dashed border-ok/40 bg-ok/5 p-2.5 text-[10.5px] leading-snug text-fg-muted">
              This session is authenticated against the live users table. Role changes take effect on the next request because the API re-reads the user on every call.
            </div>

            {IS_DESKTOP && (
              <div className="mt-4 rounded-xl border border-border bg-bg p-3.5">
                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[12px] font-bold">Sample data</div>
                    <div className="mt-0.5 text-[10.5px] leading-snug text-fg-subtle">
                      Show the demo dataset for screenshots and tours. Your device keeps collecting in the
                      background; switching back restores this device instantly.
                    </div>
                  </div>
                  <Toggle
                    checked={currentDataMode() === 'sample'}
                    onChange={(on) => {
                      if (on) useUi.getState().useSampleData()
                      else void useUi.getState().restoreLiveSession()
                    }}
                  />
                </div>
                <div className={cn('mt-2.5 rounded-lg px-2.5 py-1.5 text-[10px] font-semibold',
                  currentDataMode() === 'sample' ? 'bg-info/10 text-info' : 'bg-ok/10 text-ok')}>
                  {currentDataMode() === 'sample'
                    ? 'Viewing sample data - not your device'
                    : 'Viewing this device (live)'}
                </div>
              </div>
            )}
          </div>
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-6">
            <div className="text-[12.5px] font-bold">Role capabilities</div>
            <p className="mt-0.5 text-[11px] text-fg-subtle">The same matrix the API enforces for writes.</p>
            <div className="mt-3 overflow-x-auto">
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
          </div>
        </div>
      )}

      {tab === 'appearance' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-6">
            <div className="text-[12.5px] font-bold">Theme</div>
            <div className="mt-0.5 text-[11px] text-fg-subtle">Persisted in localStorage and applied on load.</div>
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
          </div>
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-6">
            <div className="text-[12.5px] font-bold">Density</div>
            <div className="mt-3 flex items-center justify-between border-b border-border/60 py-2">
              <div><div className="text-[11.5px] font-medium">Compact tables</div><div className="text-[10px] text-fg-subtle">13px rows, 11px meta</div></div>
              <Toggle checked onChange={() => undefined} disabled />
            </div>
            <div className="flex items-center justify-between border-b border-border/60 py-2">
              <div><div className="text-[11.5px] font-medium">Reduce motion</div><div className="text-[10px] text-fg-subtle">Respects the OS preference</div></div>
              <Toggle checked={false} onChange={() => undefined} disabled />
            </div>
            <div className="mt-3 rounded-lg border border-dashed border-border p-2.5 text-[10px] leading-snug text-fg-subtle">
              Theme is the only appearance control; the rest of the visual system is fixed for density and consistency.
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
                { k: 'sound' as const, label: 'Alert sound', desc: 'Play a chime when high/critical detections arrive.' },
                { k: 'degraded' as const, label: 'Provider / agent degradation', desc: 'Feed item when feeds or agents degrade.' },
                { k: 'digest' as const, label: 'Daily digest', desc: 'Summary of triage activity.' },
              ]).map((n) => (
                <div key={n.k} className="flex items-center justify-between border-b border-border/60 py-2.5 last:border-0">
                  <div>
                    <div className="flex items-center gap-1.5 text-[11.5px] font-medium"><Bell size={11} className="text-fg-subtle" />{n.label}</div>
                    <div className="mt-0.5 text-[10px] text-fg-subtle">{n.desc}</div>
                  </div>
                  <Toggle checked={prefs[n.k]} onChange={(v) => setPrefs((p) => ({ ...p, [n.k]: v }))} />
                </div>
              ))}
            </div>
            <Button className="mt-3" variant="primary" size="sm" onClick={savePrefs}><Save size={12} /> Save preferences</Button>
          </div>
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-5">
            <div className="text-[12.5px] font-bold">How notifications cascade</div>
            <ol className="mt-2 space-y-2">
              {['A server action mutates domain data.', 'A toast appears bottom-right for immediate feedback.', 'A feed item is written to the topbar bell.', 'The audit ledger records the change.'].map((t, i) => (
                <li key={i} className="flex items-start gap-2 text-[11px] leading-snug text-fg-muted">
                  <span className="mt-px flex h-4 w-4 flex-none items-center justify-center rounded-full bg-panel-2 font-mono text-[9px] text-fg-subtle">{i + 1}</span>{t}
                </li>
              ))}
            </ol>
            <div className="mt-3 rounded-lg border border-dashed border-warn/50 bg-warn/5 p-2.5 text-[10px] leading-snug text-fg-muted">
              Preferences are stored locally in this browser; the live API does not yet persist per-user notification settings.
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
              <div><div className="text-[11.5px] font-medium">Correlate detections into incidents</div><div className="text-[10px] text-fg-subtle">The server correlation engine runs on every evaluation.</div></div>
              <Toggle checked={defaults.correlate} onChange={(v) => setDefaults((d) => ({ ...d, correlate: v }))} />
            </div>
            <Button className="mt-3" variant="primary" size="sm" onClick={saveDefaults}><Save size={12} /> Save defaults</Button>
          </div>
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-5">
            <div className="flex items-center gap-1.5 text-[12.5px] font-bold"><SlidersHorizontal size={13} /> Live engine behavior</div>
            <div className="mt-2 space-y-1.5 text-[11px] text-fg-muted">
              <div className="flex justify-between border-b border-border/60 py-1"><span>Detection evaluation</span><Mono>every 20s</Mono></div>
              <div className="flex justify-between border-b border-border/60 py-1"><span>Incident correlation</span><Mono>≥2 open detections</Mono></div>
              <div className="flex justify-between border-b border-border/60 py-1"><span>Agent heartbeat</span><Mono>every 15s</Mono></div>
              <div className="flex justify-between py-1"><span>Stale threshold</span><Mono>90s</Mono></div>
            </div>
            <div className="mt-3 rounded-lg border border-dashed border-border p-2.5 text-[10px] leading-snug text-fg-subtle">
              Engine cadence is fixed in the server process. These controls are browser defaults and do not alter server-side evaluation.
            </div>
          </div>
        </div>
      )}

      {tab === 'intel' && IS_DESKTOP && <IntelKeysCard />}

      {tab === 'integrations' && IS_DESKTOP && <WebhooksCard />}
      {tab === 'integrations' && IS_DESKTOP && <FeedsCard />}

      {tab === 'exclusions' && IS_DESKTOP && <ExclusionsCard />}

      {tab === 'data' && IS_DESKTOP && <DataCard />}
      {tab === 'data' && IS_DESKTOP && <SysmonCard />}

      {tab === 'users' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel lg:col-span-8">
            <div className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
              <div className="text-[12.5px] font-bold">Users</div>
              {!isAdmin && <span className="text-[10px] text-warn">admin-only management</span>}
              <Button size="sm" variant="primary" disabled={!isAdmin} onClick={() => setAddOpen(true)}><Plus size={11} /> Add user</Button>
            </div>
            {isLoading && <div className="p-6 text-center text-[11.5px] text-fg-subtle">Loading users…</div>}
            {isError && <div className="p-4 text-[11.5px] text-fg-muted">Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.</div>}
            {!isAdmin && <div className="p-4 text-[11.5px] text-fg-subtle">Sign in as an administrator to list and manage users.</div>}
            {isAdmin && !isLoading && !isError && (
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
                          <Mono className="text-[9.5px] text-fg-subtle">{u.id.slice(0, 8)}…</Mono>
                        </td>
                        <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-muted">{u.email}</Mono></td>
                        <td className="px-2.5 py-2">
                          <Select
                            ariaLabel={`Role for ${u.email}`}
                            value={u.role}
                            onChange={(v) => void patchUser(u, { role: v as LiveUser['role'] })}
                            options={[{ value: 'admin', label: 'Admin' }, { value: 'analyst', label: 'Analyst' }, { value: 'viewer', label: 'Viewer' }]}
                            className="h-7 w-[105px] text-[10.5px]"
                          />
                        </td>
                        <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-subtle">{u.lastActiveAt ? ago(new Date(u.lastActiveAt).getTime()) : 'never'}</Mono></td>
                        <td className="px-2.5 py-2">
                          <GenericPill className={u.status === 'active' ? 'pill-resolved' : 'pill-fp'}>{u.status}</GenericPill>
                        </td>
                        <td className="px-2.5 py-2 text-right">
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={u.id === session?.id}
                            className="!px-1.5 !py-0.5 !text-[10px]"
                            onClick={() => void patchUser(u, { status: u.status === 'active' ? 'disabled' : 'active' })}
                          >
                            {u.status === 'active' ? 'Disable' : 'Enable'}
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-4">
            <div className="flex items-center gap-1.5 text-[12.5px] font-bold"><ShieldCheck size={13} /> Server-side RBAC</div>
            <div className="mt-2 space-y-1.5 text-[11px] text-fg-muted">
              <div className="flex justify-between border-b border-border/60 py-1"><span>Viewer</span><Mono>read-only</Mono></div>
              <div className="flex justify-between border-b border-border/60 py-1"><span>Analyst</span><Mono>triage + respond</Mono></div>
              <div className="flex justify-between py-1"><span>Admin</span><Mono>users + enrollment</Mono></div>
            </div>
            <div className="mt-3 rounded-lg border border-dashed border-border p-2.5 text-[10px] leading-snug text-fg-subtle">
              Disabling a user blocks future logins immediately. Role changes apply on the next API request because the middleware reloads the user from Postgres.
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
            <Button variant="primary" disabled={busy || !uName.trim() || !uEmail.includes('@')} onClick={() => void createUser()}>
              {busy ? 'Creating…' : 'Create user'}
            </Button>
          </div>
        }
      >
        <Field label="Full name"><input className={inputCls} placeholder="e.g. K. Alvarez" value={uName} onChange={(e) => setUName(e.target.value)} /></Field>
        <Field label="Email"><input className={inputCls} placeholder="name@corp.local" value={uEmail} onChange={(e) => setUEmail(e.target.value)} /></Field>
        <Field label="Role" hint="New accounts start with a temporary password - change it on first login.">
          <Select ariaLabel="Role" value={uRole} onChange={(v) => setURole(v as LiveUser['role'])} options={[{ value: 'analyst', label: 'Analyst' }, { value: 'viewer', label: 'Viewer' }, { value: 'admin', label: 'Administrator' }]} className="w-full" />
        </Field>
        {!isAdmin && <EmptyState title="Read-only" sub="Administrator role required." icon={<Users size={16} />} />}
      </Modal>

      <div className="mt-3 text-center text-[10px] text-fg-subtle">
        User administration is persisted in Postgres. Appearance and notification preferences stay in this browser.
      </div>
    </div>
  )
}
