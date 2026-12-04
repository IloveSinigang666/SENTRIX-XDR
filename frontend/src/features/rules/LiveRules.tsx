/* Detection Rules on live data (Phase 3): server-side rule inventory,
   enable/disable (analyst+), Sigma import (supported subset), a rule detail
   drawer and a structured rule builder. */
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { CheckCircle2, FlaskConical, Import, Plus, Upload, XCircle } from 'lucide-react'
import { liveApi, type LiveRule } from '../../lib/liveApi'
import { useUi } from '../../stores/ui'
import { can } from '../../lib/rbac'
import { ago } from '../../lib/time'
import { cn } from '../../lib/cn'
import {
  Button, Drawer, Field, GenericPill, inputCls, JsonView, KV, Mono, PageHead, SectionTitle,
  Select, SevBadge, StatCard, Toggle,
} from '../../components/ui'

const SAMPLE = `title: Suspicious service installation
status: experimental
description: A service was installed with a suspicious name pattern.
logsource:
    product: windows
    service: system
detection:
    selection:
        EventID: 7045
    condition: selection
tags:
    - attack.persistence
    - attack.t1543.003
level: medium`

const EVENT_TYPES = [
  'process.create', 'process.terminate', 'file.write', 'file.delete', 'net.connect',
  'dns.query', 'auth.logon', 'auth.logon_fail', 'registry.set', 'service.install',
  'task.change', 'host.metrics',
]

export function LiveRules() {
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const canWrite = can(session?.role, 'write')

  const [importOpen, setImportOpen] = useState(false)
  const [sigma, setSigma] = useState(SAMPLE)
  const [busy, setBusy] = useState(false)

  const [createOpen, setCreateOpen] = useState(false)
  const [selected, setSelected] = useState<LiveRule | null>(null)
  const [name, setName] = useState('')
  const [sev, setSev] = useState<LiveRule['severity']>('medium')
  const [mitre, setMitre] = useState('')
  const [evType, setEvType] = useState('process.create')
  const [field, setField] = useState('image')
  const [op, setOp] = useState<'eq' | 'contains'>('contains')
  const [value, setValue] = useState('')

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['live-rules'],
    queryFn: liveApi.rules,
    refetchInterval: 10_000,
    retry: 1,
  })

  const rules = data?.items ?? []
  const enabled = rules.filter((r) => r.enabled).length
  const hits = rules.reduce((a, r) => a + r.hits7d, 0)

  const toggle = async (r: LiveRule) => {
    try {
      await liveApi.setRuleEnabled(r.id, !r.enabled)
      pushToast('ok', r.enabled ? 'Rule disabled' : 'Rule enabled', `${r.name} - engine picks it up within 20s`)
      await refetch()
    } catch (e) {
      pushToast('err', 'Update failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const doImport = async () => {
    setBusy(true)
    try {
      const rule = await liveApi.importSigma(sigma)
      pushToast('ok', 'Sigma rule imported', `${rule.name} - created disabled; enable it to arm the engine`)
      setImportOpen(false)
      await refetch()
    } catch (e) {
      pushToast('err', 'Import failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(false)
    }
  }

  const doCreate = async () => {
    setBusy(true)
    try {
      const rule = await liveApi.createRule({
        name: name.trim(),
        format: 'structured',
        severity: sev,
        mitre: mitre.trim() || 'none',
        enabled: false,
        content: JSON.stringify({ match: { type: evType, field, op, value } }),
        spec: { match: { type: evType, field, op, value } },
      })
      pushToast('ok', 'Rule created', `${rule.name} - disabled until you arm it`)
      setCreateOpen(false)
      setName('')
      setValue('')
      await refetch()
    } catch (e) {
      pushToast('err', 'Create failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <PageHead
        title="Detection Rules"
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> live rule engine · Sigma-lite subset · evaluated every 20s
          </span>
        }
        actions={
          <div className="flex gap-2">
            <Button size="sm" variant="ghost" disabled={!canWrite} onClick={() => setCreateOpen(true)} title={!canWrite ? 'Requires analyst or admin' : undefined}>
              <Plus size={12} /> New rule
            </Button>
            <Button size="sm" variant="primary" disabled={!canWrite} onClick={() => setImportOpen(true)} title={!canWrite ? 'Requires analyst or admin' : undefined}>
              <Import size={12} /> Import Sigma
            </Button>
          </div>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Rules" value={rules.length} sub={`${enabled} enabled`} icon={<FlaskConical size={13} />} />
        <StatCard label="Hits (total)" value={hits} sub="since engine start" icon={<FlaskConical size={13} />} valueClass={hits ? 'text-warn' : undefined} />
        <StatCard label="Enabled" value={enabled} sub="armed for evaluation" icon={<CheckCircle2 size={13} />} valueClass="text-ok" />
        <StatCard label="Disabled" value={rules.length - enabled} sub="draft / tuning" icon={<XCircle size={13} />} />
      </div>

      {isLoading && <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Loading rules…</div>}
      {isError && (
        <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">
          Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.
        </div>
      )}

      {!isLoading && !isError && (
        <div className="overflow-hidden rounded-xl border border-border bg-panel">
          <div className="overflow-x-auto">
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  {['Rule', 'Format', 'Severity', 'MITRE', 'Hits', 'Last hit', 'Enabled'].map((h) => (
                    <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.id} className="cursor-pointer border-b border-border/60 last:border-0 hover:bg-panel-2" onClick={() => setSelected(r)}>
                    <td className="px-2.5 py-2">
                      <div className="text-[12.5px] font-semibold">{r.name}</div>
                      <div className="font-mono text-[10px] text-fg-subtle">v{r.version}</div>
                    </td>
                    <td className="px-2.5 py-2"><Mono className="text-[10.5px] text-fg-muted">{r.format}</Mono></td>
                    <td className="px-2.5 py-2"><SevBadge sev={r.severity} /></td>
                    <td className="px-2.5 py-2"><Mono className="text-[10.5px] text-fg-muted">{r.mitre}</Mono></td>
                    <td className="px-2.5 py-2"><Mono className="font-semibold">{r.hits7d}</Mono></td>
                    <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-subtle">{r.lastHit ? ago(new Date(r.lastHit).getTime()) : 'never'}</Mono></td>
                    <td className="px-2.5 py-2" onClick={(e) => e.stopPropagation()}>
                      <span className="flex items-center gap-2">
                        <Toggle checked={r.enabled} disabled={!canWrite} onChange={() => void toggle(r)} />
                        <span className="text-[10.5px] text-fg-subtle">{r.enabled ? 'on' : 'off'}</span>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="mt-2 text-[10.5px] text-fg-subtle">
        The engine evaluates enabled rules against new events every 20 seconds. Sigma import supports the lite subset: title, level, tags (MITRE), logsource.service and a single selection with EventID / Field|contains / Field|in_iocs.
      </div>

      {/* ----- rule detail ----- */}
      <Drawer
        open={!!selected}
        onClose={() => setSelected(null)}
        width="600px"
        title={selected ? (
          <div>
            <Mono className="text-[10px] text-fg-subtle">rule-{selected.id.slice(0, 8)} · v{selected.version}</Mono>
            <div className="text-[13px] font-bold">{selected.name}</div>
          </div>
        ) : null}
        footer={selected ? (
          <div className="flex items-center justify-between">
            <GenericPill className={selected.enabled ? 'pill-resolved' : 'pill-fp'}>{selected.enabled ? 'armed' : 'disabled'}</GenericPill>
            <Button size="sm" variant="primary" disabled={!canWrite} onClick={() => { void toggle(selected); setSelected(null) }}>
              {selected.enabled ? 'Disable rule' : 'Enable rule'}
            </Button>
          </div>
        ) : null}
      >
        {selected && (
          <div>
            <div className="mb-3 flex items-center gap-2">
              <SevBadge sev={selected.severity} />
              <Mono className="text-[10.5px] text-fg-muted">{selected.mitre}</Mono>
              <Mono className="ml-auto text-[10.5px] text-fg-subtle">{selected.format}</Mono>
            </div>
            <KV rows={[
              { k: 'Rule ID', v: selected.id, mono: true },
              { k: 'Hits (7d)', v: String(selected.hits7d) },
              { k: 'Last hit', v: selected.lastHit ? ago(new Date(selected.lastHit).getTime()) : 'never' },
              { k: 'Created', v: ago(new Date(selected.createdAt).getTime()) },
            ]} />
            <div className="mt-4">
              <SectionTitle>Compiled spec</SectionTitle>
              <JsonView value={selected.spec} />
            </div>
            <div className="mt-4">
              <SectionTitle>Source</SectionTitle>
              <pre className="max-h-72 overflow-auto rounded-lg border border-border bg-bg p-3 font-mono text-[10.5px] leading-relaxed text-fg-muted">{selected.content || '-'}</pre>
            </div>
            <div className="mt-4 rounded-lg border border-dashed border-border p-2.5 text-[10px] leading-snug text-fg-subtle">
              The engine compiles the spec into a SQL predicate over the events table. Threshold rules additionally group by endpoint inside a time window.
            </div>
          </div>
        )}
      </Drawer>

      {/* ----- create rule ----- */}
      <Drawer
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        width="600px"
        title={<span className="text-[13px] font-bold">New detection rule</span>}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setCreateOpen(false)}>Cancel</Button>
            <Button variant="primary" disabled={busy || !canWrite || !name.trim() || !value.trim()} onClick={() => void doCreate()}>
              {busy ? 'Creating…' : 'Create rule'}
            </Button>
          </div>
        }
      >
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Rule name"><input className={inputCls} placeholder="e.g. Encoded PowerShell" value={name} onChange={(e) => setName(e.target.value)} /></Field>
          <Field label="Severity">
            <Select ariaLabel="Severity" value={sev} onChange={(v) => setSev(v as LiveRule['severity'])} options={[
              { value: 'critical', label: 'Critical' }, { value: 'high', label: 'High' },
              { value: 'medium', label: 'Medium' }, { value: 'low', label: 'Low' },
            ]} className="w-full" />
          </Field>
          <Field label="ATT&CK technique"><input className={inputCls} placeholder="e.g. T1059.001" value={mitre} onChange={(e) => setMitre(e.target.value)} /></Field>
          <Field label="Event type">
            <Select ariaLabel="Event type" value={evType} onChange={setEvType} options={EVENT_TYPES.map((t) => ({ value: t, label: t }))} className="w-full" />
          </Field>
          <Field label="Field"><input className={inputCls} placeholder="image, commandLine, eventId…" value={field} onChange={(e) => setField(e.target.value)} /></Field>
          <Field label="Operator">
            <Select ariaLabel="Operator" value={op} onChange={(v) => setOp(v as 'eq' | 'contains')} options={[{ value: 'contains', label: 'contains' }, { value: 'eq', label: 'equals' }]} className="w-full" />
          </Field>
        </div>
        <div className="mt-3">
          <Field label="Match value" hint="The rule fires when the selected field matches this value on the chosen event type.">
            <input className={inputCls} placeholder="e.g. -enc" value={value} onChange={(e) => setValue(e.target.value)} />
          </Field>
        </div>
        <div className="mt-3 rounded-lg border border-dashed border-border p-2.5 text-[10.5px] leading-snug text-fg-subtle">
          Rules are created disabled. Use <b className="text-fg-muted">Import Sigma</b> for YAML rules with tags and logsource filters.
        </div>
      </Drawer>

      {/* ----- sigma import ----- */}
      <Drawer
        open={importOpen}
        onClose={() => setImportOpen(false)}
        width="640px"
        title={<span className="text-[13px] font-bold">Import Sigma rule</span>}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setImportOpen(false)}>Cancel</Button>
            <Button variant="primary" disabled={busy || !canWrite} onClick={() => void doImport()}>
              <Upload size={12} /> {busy ? 'Importing…' : 'Import rule'}
            </Button>
          </div>
        }
      >
        <SectionTitle right={<span className="font-mono text-[10px] text-fg-subtle">{sigma.split('\n').length} lines</span>}>Sigma YAML</SectionTitle>
        <textarea
          className="h-[300px] w-full resize-y rounded-lg border border-border bg-bg p-3 font-mono text-[11px] leading-relaxed text-fg outline-none focus:border-accent"
          value={sigma}
          onChange={(e) => setSigma(e.target.value)}
          spellCheck={false}
        />
        <div className={cn('mt-2 rounded-lg border border-dashed p-2.5 text-[10.5px] leading-snug', canWrite ? 'border-border text-fg-subtle' : 'border-warn/50 text-warn')}>
          {canWrite
            ? 'Imported rules are created DISABLED - enabling arms the engine. Unsupported selection modifiers are rejected with a reason.'
            : 'Sigma import requires the analyst or admin role.'}
        </div>
        {rules.some((r) => r.format === 'sigma') && (
          <div className="mt-3">
            <SectionTitle>Recently imported</SectionTitle>
            {rules.filter((r) => r.format === 'sigma').slice(0, 3).map((r) => (
              <div key={r.id} className="flex items-center gap-2 border-b border-border/60 py-1.5 text-[11px] last:border-0">
                <GenericPill className={r.enabled ? 'pill-resolved' : 'pill-fp'}>{r.enabled ? 'armed' : 'disabled'}</GenericPill>
                <span className="min-w-0 flex-1 truncate text-fg-muted">{r.name}</span>
                <Mono className="text-[9.5px] text-fg-subtle">{r.mitre}</Mono>
              </div>
            ))}
          </div>
        )}
      </Drawer>
    </div>
  )
}
