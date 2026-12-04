import { useEffect, useMemo, useState } from 'react'
import { BookOpen, CheckCircle2, FlaskConical, Plus, Save, Search, XCircle } from 'lucide-react'
import { useData } from '../../stores/data'
import { useUi } from '../../stores/ui'
import { LiveRules } from './LiveRules'
import { can } from '../../lib/rbac'
import { SEVS } from '../../mock/constants'
import type { DetectionRule, Sev } from '../../mock/types'
import { ago, fmtTime } from '../../lib/time'
import { cn } from '../../lib/cn'
import { DataTable, type Column } from '../../components/DataTable'
import {
  Button, Drawer, EmptyState, Field, GenericPill, inputCls, LogConsole, Modal, Mono,
  PageHead, SectionTitle, Select, SevBadge, StatCard, Toggle,
} from '../../components/ui'

const SIGMA_TEMPLATE = `title: New Behavioral Rule
id: 00000000-0000-0000-0000-000000000000
status: experimental
description: Describe what this rule detects and why it matters.
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\\\\example.exe'
        CommandLine|contains: 'suspicious-string'
    condition: selection
tags:
    - attack.execution
falsepositives:
    - Documented administrative tooling
level: medium`

const YARA_TEMPLATE = `rule new_signature {
  meta:
    author = "BLUE lab"
    description = "Describe the malware family or behavior"
  strings:
    $s1 = "unique-string" ascii
    $s2 = {4D 5A 90 00}
  condition:
    uint16(0) == 0x5A4D and any of them
}`

const BEHAVIORAL_TEMPLATE = `rule:
  id: behavioral-new-rule
  version: 1
  signal: process.create
  window: 10m
  model:
    parent_child:
      parent: '\\\\WINWORD.EXE'
      child_any:
        - '\\\\wscript.exe'
        - '\\\\powershell.exe'
  filters:
    - process signed
  score:
    base: 55
    + 15 if child unsigned
  mitre: [T1566.001]`

type Draft = { name: string; content: string }

export function DetectionRules() {
  const rules = useData((s) => s.rules)
  const ruleTests = useData((s) => s.ruleTests)
  const toggleRule = useData((s) => s.toggleRule)
  const saveRule = useData((s) => s.saveRule)
  const validateRule = useData((s) => s.validateRule)
  const createRule = useData((s) => s.createRule)
  const startRuleTest = useData((s) => s.startRuleTest)
  const session = useUi((s) => s.session)

  const [q, setQ] = useState('')
  const [format, setFormat] = useState('all')
  const [sev, setSev] = useState('all')
  const [enabled, setEnabled] = useState('all')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [draft, setDraft] = useState<Draft>({ name: '', content: '' })
  const [createOpen, setCreateOpen] = useState(false)
  const [cName, setCName] = useState('')
  const [cFormat, setCFormat] = useState<DetectionRule['format']>('Sigma')
  const [cSev, setCSev] = useState<Sev>('medium')
  const [cMitre, setCMitre] = useState('T1059')
  const [cContent, setCContent] = useState(SIGMA_TEMPLATE)

  const selected = rules.find((r) => r.id === selectedId) ?? null
  useEffect(() => {
    if (selected) setDraft({ name: selected.name, content: selected.content })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected?.id])

  const actor = session?.name ?? 'demo'
  const canWrite = can(session?.role, 'write')
  const source = useUi((s) => s.session?.source)
  /* Live API session (Phase 3): server-side rule inventory + Sigma import. */
  if (source === 'live') return <LiveRules />

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return rules.filter((r) => {
      if (format !== 'all' && r.format !== format) return false
      if (sev !== 'all' && r.sev !== sev) return false
      if (enabled !== 'all' && r.enabled !== (enabled === 'on')) return false
      if (!needle) return true
      return `${r.id} ${r.name} ${r.mitre} ${r.content}`.toLowerCase().includes(needle)
    })
  }, [rules, q, format, sev, enabled])

  const enabledCount = rules.filter((r) => r.enabled).length
  const hits = rules.reduce((a, r) => a + r.hits7d, 0)
  const test = selectedId ? ruleTests[selectedId] : undefined
  const openEditor = (r: DetectionRule) => setSelectedId(r.id)

  const cols: Column<DetectionRule>[] = [
    {
      key: 'name', header: 'Rule', sortValue: (r) => r.name,
      render: (r) => (
        <div className="min-w-0">
          <div className="truncate text-[12.5px] font-semibold">{r.name}</div>
          <div className="mt-0.5 flex items-center gap-1.5 font-mono text-[10px] text-fg-subtle">
            {r.id} · {r.mitre} · v{r.version}
          </div>
        </div>
      ),
    },
    { key: 'format', header: 'Format', sortValue: (r) => r.format, render: (r) => <Mono className="text-[10.5px] text-fg-muted">{r.format}</Mono> },
    { key: 'sev', header: 'Severity', sortValue: (r) => r.sev, render: (r) => <SevBadge sev={r.sev} /> },
    {
      key: 'hits', header: 'Hits · 7d', align: 'right', sortValue: (r) => r.hits7d,
      render: (r) => <span className={cn('font-mono font-semibold', r.hits7d > 10 ? 'text-warn' : 'text-fg')}>{r.hits7d}</span>,
    },
    { key: 'last', header: 'Last hit', sortValue: (r) => r.lastHit ?? 0, render: (r) => <Mono className="text-[10px] text-fg-subtle">{r.lastHit ? ago(r.lastHit) : 'never'}</Mono> },
    {
      key: 'validation', header: 'Validation', sortValue: (r) => (r.lastValidation ? 1 : 0),
      render: (r) => r.lastValidation
        ? <span className={cn('inline-flex items-center gap-1 text-[10.5px] font-semibold', r.lastValidation.ok ? 'text-ok' : 'text-err')}>{r.lastValidation.ok ? <CheckCircle2 size={11} /> : <XCircle size={11} />}{r.lastValidation.ok ? 'valid' : 'invalid'}</span>
        : <span className="text-[10.5px] text-fg-subtle">not run</span>,
    },
    {
      key: 'enabled', header: 'Enabled', sortValue: (r) => (r.enabled ? 1 : 0),
      render: (r) => (
        <span className="flex items-center gap-2">
          <Toggle checked={r.enabled} disabled={!canWrite} onChange={() => toggleRule(r.id, actor)} />
          <span className="text-[10.5px] text-fg-subtle">{r.enabled ? 'on' : 'off'}</span>
        </span>
      ),
    },
  ]

  return (
    <div>
      <PageHead
        title="Detection Rules"
        sub={`${rules.length} rules · ${enabledCount} enabled · Sigma / YARA / behavioral content is synthetic (SIM)`}
        actions={
          <Button size="sm" variant="primary" disabled={!canWrite} onClick={() => setCreateOpen(true)}>
            <Plus size={12} /> New rule
          </Button>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Enabled rules" value={enabledCount} sub={`${rules.length - enabledCount} disabled / draft`} icon={<CheckCircle2 size={13} />} />
        <StatCard label="Hits · 7 days" value={hits} sub="across all enabled content" icon={<FlaskConical size={13} />} />
        <StatCard label="Sigma rules" value={rules.filter((r) => r.format === 'Sigma').length} sub="portable detection logic" icon={<BookOpen size={13} />} />
        <StatCard label="YARA / behavioral" value={rules.filter((r) => r.format !== 'Sigma').length} sub="file + behavior signatures" icon={<FlaskConical size={13} />} />
      </div>

      <div className="mb-2 flex flex-wrap items-center gap-2">
        <div className="relative min-w-[220px] flex-1 md:max-w-[340px]">
          <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle" />
          <input className={inputCls + ' pl-8'} placeholder="Search rule name, MITRE, content…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <Select ariaLabel="Format" value={format} onChange={setFormat} options={[{ value: 'all', label: 'All formats' }, { value: 'Sigma', label: 'Sigma' }, { value: 'YARA', label: 'YARA' }, { value: 'Behavioral', label: 'Behavioral' }]} />
        <Select ariaLabel="Severity" value={sev} onChange={setSev} options={[{ value: 'all', label: 'All severities' }, ...SEVS.map((s) => ({ value: s, label: s[0].toUpperCase() + s.slice(1) }))]} />
        <Select ariaLabel="State" value={enabled} onChange={setEnabled} options={[{ value: 'all', label: 'All states' }, { value: 'on', label: 'Enabled' }, { value: 'off', label: 'Disabled' }]} />
        <span className="ml-auto text-[11px] text-fg-subtle">{filtered.length} shown</span>
      </div>

      <div className="rounded-xl border border-border bg-panel p-1.5">
        <DataTable columns={cols} rows={filtered} rowKey={(r) => r.id} onRowClick={openEditor} initialSortKey="hits" maxHeightClass="max-h-[560px]" emptyText="No rules match the filters." />
      </div>

      <Drawer
        open={!!selected}
        onClose={() => setSelectedId(null)}
        width="760px"
        title={
          selected ? (
            <div className="flex items-center gap-1.5">
              <SevBadge sev={selected.sev} />
              <Mono className="text-[10.5px] text-fg-subtle">{selected.id}</Mono>
              <span className="truncate text-[13px] font-bold">{selected.name}</span>
            </div>
          ) : null
        }
        footer={
          selected ? (
            <div className="flex flex-wrap items-center gap-2">
              <span className="mr-auto font-mono text-[10px] text-fg-subtle">v{selected.version} · {selected.format} · {selected.mitre}</span>
              <Button size="sm" variant="ghost" disabled={!canWrite} onClick={() => validateRule(selected.id, actor)}>Validate</Button>
              <Button size="sm" variant="ghost" onClick={() => startRuleTest(selected.id)} disabled={test?.running}>
                <FlaskConical size={12} /> {test?.running ? 'Testing…' : 'Test against samples'}
              </Button>
              <Button size="sm" variant="primary" disabled={!canWrite} onClick={() => saveRule(selected.id, draft.name.trim() || selected.name, draft.content, actor)}>
                <Save size={12} /> Save new version
              </Button>
            </div>
          ) : null
        }
      >
        {selected && (
          <div>
            <div className="grid grid-cols-2 gap-2">
              <Field label="Rule name">
                <input className={inputCls} value={draft.name} disabled={!canWrite} onChange={(e) => setDraft((d) => ({ ...d, name: e.target.value }))} />
              </Field>
              <Field label="Format">
                <input className={inputCls} value={selected.format} disabled />
              </Field>
            </div>

            <div className="mb-3 flex flex-wrap items-center gap-2 text-[10.5px]">
              <GenericPill className={selected.enabled ? 'pill-resolved' : 'pill-fp'}>{selected.enabled ? 'enabled' : 'disabled'}</GenericPill>
              <span className="text-fg-subtle">Hits 7d: <span className="font-mono text-fg-muted">{selected.hits7d}</span></span>
              <span className="text-fg-subtle">Last hit: <span className="font-mono text-fg-muted">{selected.lastHit ? ago(selected.lastHit) : 'never'}</span></span>
              <span className="ml-auto text-fg-subtle">Editing {canWrite ? 'allowed' : 'blocked (read-only role)'}</span>
            </div>

            <SectionTitle right={<span className="font-mono text-[10px] text-fg-subtle">{draft.content.split('\n').length} lines</span>}>Rule source</SectionTitle>
            <textarea
              className="h-[300px] w-full resize-y rounded-lg border border-border bg-bg p-3 font-mono text-[11px] leading-relaxed text-fg outline-none focus:border-accent disabled:opacity-70"
              value={draft.content}
              disabled={!canWrite}
              onChange={(e) => setDraft((d) => ({ ...d, content: e.target.value }))}
              spellCheck={false}
            />

            {selected.lastValidation && (
              <div className={cn('mt-2 flex items-start gap-2 rounded-lg border p-2.5 text-[11px]', selected.lastValidation.ok ? 'border-ok/40 bg-ok/5 text-fg-muted' : 'border-err/40 bg-err/5 text-fg-muted')}>
                {selected.lastValidation.ok ? <CheckCircle2 size={13} className="mt-px flex-none text-ok" /> : <XCircle size={13} className="mt-px flex-none text-err" />}
                <div>
                  <div className="font-semibold">{selected.lastValidation.ok ? 'Validation passed' : 'Validation failed'}</div>
                  <div className="mt-0.5 leading-snug">{selected.lastValidation.msg}</div>
                  <div className="mt-0.5 font-mono text-[9.5px] text-fg-subtle">{fmtTime(selected.lastValidation.ts)}</div>
                </div>
              </div>
            )}

            <div className="mt-4">
              <SectionTitle right={test?.done ? <span className="text-[10px] text-fg-subtle">{test.passed}/{test.total} matched</span> : undefined}>
                Rule test · recorded samples
              </SectionTitle>
              {!test && (
                <div className="rounded-lg border border-dashed border-border p-3 text-[11px] text-fg-subtle">
                  Run the rule against 60 recorded sample events to preview matching behavior. No production data is touched.
                </div>
              )}
              {test && <LogConsole lines={test.lines} title={`rule-test ${selected.id}`} />}
            </div>

            <div className="mt-4 rounded-lg border border-dashed border-border p-2.5 text-[10px] leading-snug text-fg-subtle">
              Saving increments the version and clears the last validation result. This mockup persists changes only for the current browser session.
            </div>
          </div>
        )}
      </Drawer>

      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Create detection rule"
        wide
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setCreateOpen(false)}>Cancel</Button>
            <Button
              variant="primary"
              disabled={!cName.trim() || !cContent.trim()}
              onClick={() => {
                createRule(cName.trim(), cFormat, cContent, cSev, cMitre.trim() || 'none', actor)
                setCreateOpen(false)
                setCName('')
                setCContent(SIGMA_TEMPLATE)
                setCFormat('Sigma')
                setCSev('medium')
                setCMitre('T1059')
              }}
            >
              Create rule
            </Button>
          </div>
        }
      >
        <div className="grid grid-cols-2 gap-2">
          <Field label="Rule name"><input className={inputCls} placeholder="e.g. WMI subscription persistence" value={cName} onChange={(e) => setCName(e.target.value)} /></Field>
          <Field label="Format">
            <Select
              ariaLabel="Rule format"
              value={cFormat}
              onChange={(v) => {
                const f = v as DetectionRule['format']
                setCFormat(f)
                setCContent(f === 'Sigma' ? SIGMA_TEMPLATE : f === 'YARA' ? YARA_TEMPLATE : BEHAVIORAL_TEMPLATE)
              }}
              options={[{ value: 'Sigma', label: 'Sigma' }, { value: 'YARA', label: 'YARA' }, { value: 'Behavioral', label: 'Behavioral' }]}
              className="w-full"
            />
          </Field>
          <Field label="Severity">
            <Select ariaLabel="Severity" value={cSev} onChange={(v) => setCSev(v as Sev)} options={SEVS.map((s) => ({ value: s, label: s[0].toUpperCase() + s.slice(1) }))} className="w-full" />
          </Field>
          <Field label="MITRE technique"><input className={inputCls} placeholder="T1059.001" value={cMitre} onChange={(e) => setCMitre(e.target.value)} /></Field>
        </div>
        <Field label="Source" hint="New rules are created disabled; enable them from the table when ready.">
          <textarea
            className="h-[220px] w-full resize-y rounded-lg border border-border bg-bg p-3 font-mono text-[11px] leading-relaxed text-fg outline-none focus:border-accent"
            value={cContent}
            onChange={(e) => setCContent(e.target.value)}
            spellCheck={false}
          />
        </Field>
        <EmptyState title="Nothing is deployed" sub="This is a UI mockup - created rules are not written to any real engine." icon={<BookOpen size={16} />} />
      </Modal>
    </div>
  )
}
