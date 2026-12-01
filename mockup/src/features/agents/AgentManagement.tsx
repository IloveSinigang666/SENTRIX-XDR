import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  AlertTriangle, Copy, Cpu, KeyRound, Monitor, Plus, RefreshCw, ShieldCheck, ShieldX, WifiOff,
} from 'lucide-react'
import { useData } from '../../stores/data'
import { useUi } from '../../stores/ui'
import { LiveAgents } from './LiveAgents'
import { can } from '../../lib/rbac'
import { HEALTH_CLASS } from '../../mock/constants'
import type { Endpoint } from '../../mock/types'
import { ago, fmtTime } from '../../lib/time'
import { cn } from '../../lib/cn'
import { DataTable, type Column } from '../../components/DataTable'
import {
  Button, CopyBtn, EmptyState, GenericPill, Modal, Mono, OnlineDot, PageHead, Progress,
  SectionTitle, StatCard, Tabs,
} from '../../components/ui'

export function AgentManagement() {
  const navigate = useNavigate()
  const endpoints = useData((s) => s.endpoints)
  const enrollments = useData((s) => s.enrollments)
  const diagRuns = useData((s) => s.diagRuns)
  const generateEnrollment = useData((s) => s.generateEnrollment)
  const revokeEnrollment = useData((s) => s.revokeEnrollment)
  const revokeAgent = useData((s) => s.revokeAgent)
  const runDiagnostics = useData((s) => s.runDiagnostics)
  const session = useUi((s) => s.session)

  const [tab, setTab] = useState('fleet')
  const [revokeTarget, setRevokeTarget] = useState<Endpoint | null>(null)

  const actor = session?.name ?? 'demo'
  const canWrite = can(session?.role, 'write')
  const isAdmin = can(session?.role, 'admin')

  const source = useUi((s) => s.session?.source)
  /* Live API session (Phase 5): real fleet + benchmarks. */
  if (source === 'live') return <LiveAgents />
  const agents = useMemo(() => endpoints, [endpoints])
  const online = agents.filter((e) => e.status === 'online').length
  const offline = agents.length - online
  const outdated = agents.filter((e) => {
    const [maj, min] = e.agentVersion.split('.').map(Number)
    return maj < 1 || (maj === 1 && min < 4)
  }).length
  const pendingCodes = enrollments.filter((e) => e.status === 'pending' && e.expiresAt > Date.now()).length

  const versions = useMemo(() => {
    const map = new Map<string, number>()
    for (const e of agents) map.set(e.agentVersion, (map.get(e.agentVersion) ?? 0) + 1)
    return [...map.entries()].sort((a, b) => b[1] - a[1])
  }, [agents])

  const groups = useMemo(() => {
    const map = new Map<string, { total: number; online: number }>()
    for (const e of agents) {
      const cur = map.get(e.group) ?? { total: 0, online: 0 }
      cur.total += 1
      if (e.status === 'online') cur.online += 1
      map.set(e.group, cur)
    }
    return [...map.entries()]
  }, [agents])

  const latestPending = enrollments.find((e) => e.status === 'pending')

  const cols: Column<Endpoint>[] = [
    {
      key: 'host', header: 'Agent', sortValue: (e) => e.hostname,
      render: (e) => (
        <div className="flex items-center gap-2">
          <OnlineDot online={e.status === 'online'} />
          <div className="min-w-0">
            <div className="truncate text-[12.5px] font-semibold">{e.hostname}</div>
            <div className="font-mono text-[10px] text-fg-subtle">{e.id} · {e.ip}</div>
          </div>
        </div>
      ),
    },
    {
      key: 'ver', header: 'Version', sortValue: (e) => e.agentVersion,
      render: (e) => <Mono className="text-[10.5px]">v{e.agentVersion}</Mono>,
    },
    {
      key: 'health', header: 'Health', sortValue: (e) => e.health,
      render: (e) => <GenericPill className={cn(HEALTH_CLASS[e.health], 'capitalize')}>{e.health}</GenericPill>,
    },
    { key: 'group', header: 'Group', sortValue: (e) => e.group, render: (e) => <span className="text-[11.5px] text-fg-muted">{e.group}</span> },
    {
      key: 'telemetry', header: 'Telemetry', sortValue: (e) => e.telemetry,
      render: (e) => <Mono className={cn('text-[10px]', e.telemetry === 'reduced' ? 'text-warn' : 'text-fg-subtle')}>{e.telemetry}</Mono>,
    },
    {
      key: 'hb', header: 'Heartbeat', sortValue: (e) => e.lastHeartbeat,
      render: (e) => <Mono className={cn('text-[10px]', e.status === 'offline' ? 'text-err' : 'text-fg-subtle')}>{e.status === 'offline' ? `offline ${ago(e.lastHeartbeat)}` : ago(e.lastHeartbeat)}</Mono>,
    },
    {
      key: 'actions', header: '', align: 'right',
      render: (e) => {
        const diag = diagRuns[e.id]
        return (
          <span className="flex items-center justify-end gap-1">
            <Button
              size="sm"
              variant="ghost"
              className="!px-1.5 !py-0.5 !text-[10px]"
              disabled={!canWrite || (!!diag && !diag.done)}
              onClick={() => runDiagnostics(e.id, actor)}
              title="Run agent diagnostics (simulated)"
            >
              <RefreshCw size={10} className={diag && !diag.done ? 'animate-spin' : ''} /> {diag && !diag.done ? `${diag.idx}/${diag.steps.length}` : 'diag'}
            </Button>
            <Button
              size="sm"
              variant="danger"
              className="!px-1.5 !py-0.5 !text-[10px]"
              disabled={!isAdmin || e.status === 'offline'}
              onClick={() => setRevokeTarget(e)}
            >
              Revoke
            </Button>
          </span>
        )
      },
    },
  ]

  return (
    <div>
      <PageHead
        title="Agent Management"
        sub={`${agents.length} enrolled agents · fleet health, version drift, enrollment codes (SIM)`}
        actions={
          <Button size="sm" variant="primary" disabled={!isAdmin} onClick={() => generateEnrollment(actor)} title={!isAdmin ? 'Requires administrator' : undefined}>
            <Plus size={12} /> Generate enrollment code
          </Button>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Agents online" value={online} sub={`${offline} offline`} icon={<ShieldCheck size={13} />} valueClass="text-ok" />
        <StatCard label="Outdated versions" value={outdated} sub="older than v1.4" icon={<AlertTriangle size={13} />} valueClass={outdated ? 'text-warn' : undefined} />
        <StatCard label="Pending enrollments" value={pendingCodes} sub="unredeemed codes" icon={<KeyRound size={13} />} />
        <StatCard label="Deployment groups" value={groups.length} sub="reporting scopes" icon={<Monitor size={13} />} />
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'fleet', label: 'Fleet', count: agents.length },
          { id: 'enrollment', label: 'Enrollment codes', count: enrollments.length },
        ]}
      />

      {tab === 'fleet' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel p-1.5 xl:col-span-9">
            <DataTable
              columns={cols}
              rows={agents}
              rowKey={(e) => e.id}
              onRowClick={(e) => navigate(`/endpoints/${e.id}`)}
              initialSortKey="host"
              initialSortDir="asc"
              maxHeightClass="max-h-[560px]"
              emptyText="No agents enrolled."
            />
          </div>
          <div className="col-span-12 space-y-3 xl:col-span-3">
            <div className="rounded-xl border border-border bg-panel p-3.5">
              <SectionTitle>Version distribution</SectionTitle>
              {versions.map(([v, n]) => (
                <div key={v} className="mb-2 last:mb-0">
                  <div className="mb-1 flex items-center justify-between text-[10.5px]">
                    <Mono>v{v}</Mono>
                    <span className="text-fg-subtle">{n} agent{n === 1 ? '' : 's'}</span>
                  </div>
                  <Progress value={(n / agents.length) * 100} tone={v === '1.3.8' || v === '1.3.9' ? 'warn' : 'accent'} />
                </div>
              ))}
            </div>
            <div className="rounded-xl border border-border bg-panel p-3.5">
              <SectionTitle>Coverage by group</SectionTitle>
              {groups.map(([g, c]) => (
                <div key={g} className="flex items-center gap-2 border-b border-border/60 py-1.5 text-[11px] last:border-0">
                  <span className="min-w-0 flex-1 truncate text-fg-muted">{g}</span>
                  <Mono className="text-fg">{c.online}/{c.total}</Mono>
                  <span className="text-[9.5px] text-fg-subtle">online</span>
                </div>
              ))}
            </div>
            <div className="rounded-xl border border-dashed border-border bg-panel p-3 text-[10px] leading-snug text-fg-subtle">
              Agent commands (diagnostics, revoke) are simulated. Revoking marks the endpoint offline for the rest of this session.
            </div>
          </div>
        </div>
      )}

      {tab === 'enrollment' && (
        <div className="mt-3">
          {latestPending && (
            <div className="mb-3 flex flex-wrap items-center gap-2 rounded-xl border border-accent/40 bg-accent-soft p-3">
              <KeyRound size={14} className="text-accent" />
              <div className="min-w-0 flex-1">
                <div className="text-[12px] font-bold">Latest pending code</div>
                <div className="font-mono text-[11px] text-fg-muted">{latestPending.code} · expires {fmtTime(latestPending.expiresAt)}</div>
              </div>
              <CopyBtn text={latestPending.code} />
              <span className="text-[10px] text-fg-subtle">A simulated device will check in shortly after generation.</span>
            </div>
          )}
          <div className="overflow-hidden rounded-xl border border-border bg-panel">
            <div className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
              <div className="text-[12.5px] font-bold">Enrollment codes</div>
              <span className="text-[10.5px] text-fg-subtle">admin-only · 30-minute TTL</span>
            </div>
            {enrollments.length === 0 && <EmptyState title="No enrollment codes" sub="Generate a code to enroll a new device." icon={<KeyRound size={18} />} />}
            <div className="overflow-x-auto">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    {['Code', 'Status', 'Created', 'Expires', 'Redeemed by', ''].map((h) => (
                      <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {enrollments.map((e) => {
                    const expired = e.status === 'pending' && e.expiresAt < Date.now()
                    const shownStatus = expired ? 'expired' : e.status
                    return (
                      <tr key={e.id} className="border-b border-border/60 last:border-0">
                        <td className="px-2.5 py-2">
                          <div className="flex items-center gap-1.5">
                            <Mono className="text-[11px] text-fg">{e.code}</Mono>
                            <CopyBtn text={e.code} label="" />
                          </div>
                        </td>
                        <td className="px-2.5 py-2">
                          <GenericPill className={shownStatus === 'pending' ? 'pill-progress' : shownStatus === 'used' ? 'pill-resolved' : 'pill-fp'}>{shownStatus}</GenericPill>
                        </td>
                        <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-subtle">{fmtTime(e.createdAt)}</Mono></td>
                        <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-subtle">{expired ? 'expired' : fmtTime(e.expiresAt)}</Mono></td>
                        <td className="px-2.5 py-2">{e.hostname ? <span className="font-mono text-[10.5px] text-fg-muted">{e.hostname}</span> : <span className="text-[10px] text-fg-subtle">—</span>}</td>
                        <td className="px-2.5 py-2 text-right">
                          {e.status === 'pending' && !expired && (
                            <Button size="sm" variant="danger" className="!px-1.5 !py-0.5 !text-[10px]" disabled={!isAdmin} onClick={() => revokeEnrollment(e.id, actor)}>
                              Revoke
                            </Button>
                          )}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </div>
          <div className="mt-2 text-[10.5px] text-fg-subtle">
            Generating a code adds a synced, simulated device after ~7 seconds so you can watch enrollment complete end-to-end.
          </div>
        </div>
      )}

      <Modal
        open={!!revokeTarget}
        onClose={() => setRevokeTarget(null)}
        title={`Revoke agent on ${revokeTarget?.hostname ?? ''}?`}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setRevokeTarget(null)}>Cancel</Button>
            <Button
              variant="danger"
              onClick={() => {
                if (revokeTarget) revokeAgent(revokeTarget.id, actor)
                setRevokeTarget(null)
              }}
            >
              <ShieldX size={12} /> Revoke agent
            </Button>
          </div>
        }
      >
        <div className="flex items-start gap-2 rounded-lg border border-err/40 bg-err/5 p-3 text-[11.5px] leading-relaxed text-fg-muted">
          <WifiOff size={15} className="mt-0.5 flex-none text-err" />
          <div>
            The agent will stop reporting telemetry and the endpoint will be marked offline in this simulation. A real deployment would require an out-of-band recovery procedure to re-enroll.
          </div>
        </div>
        <div className="mt-3 text-[10.5px] text-fg-subtle">
          Target: <Mono>{revokeTarget?.id}</Mono> · {revokeTarget?.os} · last heartbeat {revokeTarget ? ago(revokeTarget.lastHeartbeat) : '—'}
        </div>
      </Modal>

      <div className="mt-3 flex items-center gap-2 text-[10px] text-fg-subtle">
        <Cpu size={11} /> Fleet data is synthetic and resets on page reload.
        <Copy size={10} className="ml-auto" /> IDs and codes are safe to copy.
      </div>
    </div>
  )
}
