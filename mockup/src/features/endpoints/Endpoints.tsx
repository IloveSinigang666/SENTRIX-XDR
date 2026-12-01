import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Download, Monitor, Search, ShieldAlert, WifiOff } from 'lucide-react'
import { useData } from '../../stores/data'
import { useUi } from '../../stores/ui'
import { DataTable, type Column } from '../../components/DataTable'
import {
  Button, GenericPill, inputCls, OnlineDot, PageHead, RiskBar, Select, StatCard,
} from '../../components/ui'
import { HEALTH_CLASS } from '../../mock/constants'
import type { Endpoint } from '../../mock/types'
import { ago } from '../../lib/time'
import { toCsv } from '../../lib/csv'
import { download } from '../../lib/download'
import { cn } from '../../lib/cn'
import { LiveEndpoints } from './LiveEndpoints'

const GROUPS = ['all', 'Workstations', 'Servers', 'Kiosks']

export function Endpoints() {
  const navigate = useNavigate()
  const endpoints = useData((s) => s.endpoints)
  const auditAction = useData((s) => s.auditAction)
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const source = useUi((s) => s.session?.source)
  const [q, setQ] = useState('')
  const [status, setStatus] = useState('all')
  const [group, setGroup] = useState('all')
  const [health, setHealth] = useState('all')

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return endpoints.filter((e) => {
      if (status !== 'all' && e.status !== status) return false
      if (group !== 'all' && e.group !== group) return false
      if (health !== 'all' && e.health !== health) return false
      if (!needle) return true
      return `${e.id} ${e.hostname} ${e.ip} ${e.os} ${e.group}`.toLowerCase().includes(needle)
    })
  }, [endpoints, q, status, group, health])

  const online = endpoints.filter((e) => e.status === 'online').length
  const offline = endpoints.length - online
  const attention = endpoints.filter((e) => e.health === 'attention' || e.health === 'degraded').length
  const isolated = endpoints.filter((e) => e.isolated).length

  /* Live API session (Phase 1): server-backed inventory. The branch sits after
     every hook so the hook order is identical in both modes. */
  if (source === 'live') return <LiveEndpoints />

  const exportCsv = () => {
    const rows = filtered.map((e) => [
      e.id, e.hostname, e.os, e.ip, e.agentVersion, e.status, String(e.isolated),
      String(e.risk), e.health, e.group, String(e.cpu), String(e.mem), String(e.disk),
      new Date(e.lastHeartbeat).toISOString(),
    ])
    download(
      `aegis-endpoints-${new Date().toISOString().slice(0, 10)}.csv`,
      toCsv(['id', 'hostname', 'os', 'ip', 'agent', 'status', 'isolated', 'risk', 'health', 'group', 'cpu', 'mem', 'disk', 'lastHeartbeat'], rows),
      'text/csv;charset=utf-8',
    )
    const actor = session?.name ?? 'demo'
    auditAction('EXPORT_ENDPOINTS', `csv · ${rows.length} rows`, actor)
    pushToast('ok', 'Export ready', `${rows.length} endpoints written to CSV`)
  }

  const cols: Column<Endpoint>[] = [
    {
      key: 'host', header: 'Endpoint', sortValue: (e) => e.hostname,
      render: (e) => (
        <div className="flex items-center gap-2">
          <OnlineDot online={e.status === 'online'} />
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="truncate text-[12.5px] font-semibold">{e.hostname}</span>
              {e.isolated && <GenericPill className="pill-new !px-1.5 !text-[9px]">isolated</GenericPill>}
            </div>
            <div className="font-mono text-[10px] text-fg-subtle">{e.id} · {e.ip}</div>
          </div>
        </div>
      ),
    },
    { key: 'os', header: 'Operating system', sortValue: (e) => e.os, render: (e) => <span className="text-[12px] text-fg-muted">{e.os}</span> },
    { key: 'group', header: 'Group', sortValue: (e) => e.group, render: (e) => <span className="text-[12px] text-fg-muted">{e.group}</span> },
    { key: 'agent', header: 'Agent', sortValue: (e) => e.agentVersion, render: (e) => <span className="font-mono text-[11px] text-fg-muted">v{e.agentVersion}</span> },
    {
      key: 'health', header: 'Health', sortValue: (e) => e.health,
      render: (e) => <GenericPill className={cn(HEALTH_CLASS[e.health], 'capitalize')}>{e.health}</GenericPill>,
    },
    { key: 'risk', header: 'Risk', sortValue: (e) => e.risk, render: (e) => <RiskBar v={e.risk} width="w-12" /> },
    {
      key: 'telemetry', header: 'Telemetry', sortValue: (e) => e.telemetry,
      render: (e) => <span className={cn('font-mono text-[10.5px]', e.telemetry === 'reduced' ? 'text-warn' : 'text-fg-subtle')}>{e.telemetry}</span>,
    },
    {
      key: 'hb', header: 'Last heartbeat', sortValue: (e) => e.lastHeartbeat,
      render: (e) => <span className={cn('font-mono text-[10.5px]', e.status === 'offline' ? 'text-err' : 'text-fg-subtle')}>{e.status === 'offline' ? `${Math.floor((Date.now() - e.lastHeartbeat) / 60000)}m` : ago(e.lastHeartbeat)}</span>,
    },
  ]

  return (
    <div>
      <PageHead
        title="Endpoints"
        sub={`${endpoints.length} managed endpoints · synthetic inventory (SIM)`}
        actions={<Button size="sm" variant="ghost" onClick={exportCsv}><Download size={12} /> Export CSV</Button>}
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Online" value={online} sub="heartbeat < 60s" icon={<Monitor size={13} />} />
        <StatCard label="Offline" value={offline} sub="no recent heartbeat" icon={<WifiOff size={13} />} valueClass={offline ? 'text-warn' : undefined} />
        <StatCard label="Needs attention" value={attention} sub="health attention / degraded" icon={<ShieldAlert size={13} />} valueClass={attention ? 'text-warn' : undefined} />
        <StatCard label="Isolated" value={isolated} sub="simulated containment" icon={<WifiOff size={13} />} valueClass={isolated ? 'text-err' : undefined} />
      </div>

      <div className="rounded-xl border border-border bg-panel">
        <div className="flex flex-wrap items-center gap-2 border-b border-border p-2.5">
          <div className="relative min-w-[220px] flex-1 md:max-w-[320px]">
            <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle" />
            <input className={inputCls + ' pl-8'} placeholder="Search hostname, IP, OS, ID…" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <Select ariaLabel="Status" value={status} onChange={setStatus} options={[{ value: 'all', label: 'All statuses' }, { value: 'online', label: 'Online' }, { value: 'offline', label: 'Offline' }]} />
          <Select ariaLabel="Group" value={group} onChange={setGroup} options={GROUPS.map((g) => ({ value: g, label: g === 'all' ? 'All groups' : g }))} />
          <Select
            ariaLabel="Health"
            value={health}
            onChange={setHealth}
            options={[{ value: 'all', label: 'All health' }, { value: 'healthy', label: 'Healthy' }, { value: 'attention', label: 'Attention' }, { value: 'degraded', label: 'Degraded' }, { value: 'unknown', label: 'Unknown' }]}
          />
          <span className="ml-auto text-[11px] text-fg-subtle">{filtered.length} shown</span>
        </div>
        <div className="p-1.5">
          <DataTable
            columns={cols}
            rows={filtered}
            rowKey={(e) => e.id}
            onRowClick={(e) => navigate(`/endpoints/${e.id}`)}
            initialSortKey="risk"
            emptyText="No endpoints match the current filters."
          />
        </div>
      </div>
    </div>
  )
}
