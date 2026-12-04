import { useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  Activity, ArrowLeft, ChevronRight, Cpu, ExternalLink, HardDrive, Monitor,
  Network, PlayCircle, ShieldCheck, ShieldOff, Stethoscope, Wrench,
} from 'lucide-react'
import { useData } from '../../stores/data'
import { useUi } from '../../stores/ui'
import { LiveEndpointDetail } from './LiveEndpointDetail'
import { can } from '../../lib/rbac'
import { ago, dur, fmtTime } from '../../lib/time'
import { cn } from '../../lib/cn'
import type { Detection, ProcessNode, ResponseProposal } from '../../mock/types'
import { DET_STATUS_CLASS, DET_STATUS_LABEL, EVENT_TYPE_CLASS, HEALTH_CLASS, PROPOSAL_META } from '../../mock/constants'
import { DataTable, type Column } from '../../components/DataTable'
import {
  Badge, Button, EmptyState, GenericPill, KV, LogConsole, Modal, Mono, OnlineDot,
  PageHead, Progress, SectionTitle, SevBadge, StatusPill, Tabs, RiskBar,
} from '../../components/ui'
import { ProcessTree } from '../../components/ProcessTree'

function findNode(root: ProcessNode, pid: number): ProcessNode | null {
  if (root.pid === pid) return root
  for (const k of root.kids) {
    const hit = findNode(k, pid)
    if (hit) return hit
  }
  return null
}

export function EndpointDetail() {
  const { id } = useParams()
  const navigate = useNavigate()
  const session = useUi((s) => s.session)
  const endpoints = useData((s) => s.endpoints)
  const detections = useData((s) => s.detections)
  const events = useData((s) => s.events)
  const incidents = useData((s) => s.incidents)
  const proposals = useData((s) => s.proposals)
  const diagRuns = useData((s) => s.diagRuns)
  const treeFor = useData((s) => s.treeFor)
  const runDiagnostics = useData((s) => s.runDiagnostics)
  const proposeResponse = useData((s) => s.proposeResponse)
  const liftIsolation = useData((s) => s.liftIsolation)
  const setFocusDetection = useData((s) => s.setFocusDetection)
  const setFocusIncident = useData((s) => s.setFocusIncident)

  const [tab, setTab] = useState('overview')
  const [isolationOpen, setIsolationOpen] = useState(false)
  const [selectedPid, setSelectedPid] = useState<number | null>(null)

  const endpoint = endpoints.find((e) => e.id === id)
  const diag = endpoint ? diagRuns[endpoint.id] : undefined
  const tree = useMemo(() => (endpoint ? treeFor(endpoint.id) : null), [endpoint, treeFor])
  const selected = tree && selectedPid ? findNode(tree, selectedPid) : null

  const myDets = useMemo(() => (endpoint ? detections.filter((d) => d.endpointId === endpoint.id) : []), [detections, endpoint])
  const myEvents = useMemo(() => (endpoint ? events.filter((e) => e.endpointId === endpoint.id).slice(0, 40) : []), [events, endpoint])
  const myIncidents = useMemo(() => (endpoint ? incidents.filter((i) => i.endpointIds.includes(endpoint.id)) : []), [incidents, endpoint])
  const myProps = useMemo(() => (endpoint ? proposals.filter((p) => p.endpointId === endpoint.id) : []), [proposals, endpoint])
  const source = useUi((s) => s.session?.source)
  /* Live API session (Phase 2): real agent data instead of mock records. */
  if (source === 'live') return <LiveEndpointDetail />

  if (!endpoint) {
    return (
      <div>
        <PageHead title="Endpoint not found" back={<Button size="sm" variant="ghost" onClick={() => navigate('/endpoints')}><ArrowLeft size={13} /> Back</Button>} />
        <div className="rounded-xl border border-border bg-panel p-6">
          <EmptyState title={`No endpoint with ID “${id}”`} sub="It may have been removed from this simulated estate." icon={<Monitor size={18} />} />
        </div>
      </div>
    )
  }

  const actor = session?.name ?? 'demo'
  const role = session?.role
  const canRespond = can(role, 'respond')
  const canWrite = can(role, 'write')

  const detCols: Column<Detection>[] = [
    {
      key: 'title', header: 'Detection', sortValue: (d) => d.title,
      render: (d) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <Mono className="text-[10.5px] text-fg-subtle">{d.id}</Mono>
            <span className="truncate text-[12px] font-semibold">{d.title}</span>
          </div>
          <div className="mt-0.5 text-[10.5px] text-fg-subtle">{d.mitre !== 'none' ? `${d.mitre} · ${d.technique}` : d.technique} · {ago(d.ts)}</div>
        </div>
      ),
    },
    { key: 'sev', header: 'Severity', sortValue: (d) => d.sev, render: (d) => <SevBadge sev={d.sev} /> },
    { key: 'status', header: 'Status', sortValue: (d) => d.status, render: (d) => <StatusPill status={d.status} /> },
    { key: 'conf', header: 'Confidence', align: 'right', sortValue: (d) => d.confidence, render: (d) => <Mono className="text-fg-muted">{d.confidence}%</Mono> },
  ]

  const eventCols: Column<(typeof myEvents)[number]>[] = [
    { key: 'ts', header: 'Time', sortValue: (e) => e.ts, render: (e) => <Mono className="text-[10.5px] text-fg-subtle">{fmtTime(e.ts)}</Mono> },
    { key: 'type', header: 'Type', sortValue: (e) => e.type, render: (e) => <Badge className={cn(EVENT_TYPE_CLASS[e.type], 'text-[9px] normal-case tracking-normal')}>{e.type}</Badge> },
    { key: 'sum', header: 'Summary', render: (e) => <span className="font-mono text-[11px]">{e.summary}</span> },
    { key: 'sim', header: 'Source', render: (e) => <span className="text-[10px] text-fg-subtle">{e.sim ? 'live sim' : 'seed'}</span> },
  ]

  const diagLines = diag
    ? [
        ...diag.steps.slice(0, diag.idx).map((s) => ({ t: s, level: 'ok' as const })),
        ...(diag.done ? [{ t: 'All checks completed · agent reporting normally', level: 'ok' as const }] : [{ t: 'running…', level: 'info' as const }]),
      ]
    : []

  return (
    <div>
      <PageHead
        back={<Button size="sm" variant="ghost" onClick={() => navigate('/endpoints')} title="Back to endpoints"><ArrowLeft size={13} /></Button>}
        title={
          <span className="flex items-center gap-2">
            <OnlineDot online={endpoint.status === 'online'} />
            {endpoint.hostname}
            {endpoint.isolated && <GenericPill className="pill-new">isolated</GenericPill>}
          </span>
        }
        sub={`${endpoint.id} · ${endpoint.os} · ${endpoint.ip} · agent v${endpoint.agentVersion}`}
        actions={
          <>
            <Button size="sm" onClick={() => runDiagnostics(endpoint.id, actor)} disabled={!canWrite || (!!diag && !diag.done)} title={!canWrite ? 'Requires analyst or admin' : undefined}>
              <Stethoscope size={12} /> {diag && !diag.done ? 'Diagnostics running…' : 'Run diagnostics'}
            </Button>
            {endpoint.isolated ? (
              <Button size="sm" variant="danger" disabled={!canRespond} onClick={() => liftIsolation(endpoint.id, actor)}>
                <ShieldCheck size={12} /> Lift isolation
              </Button>
            ) : (
              <Button size="sm" variant="primary" disabled={!canRespond} onClick={() => setIsolationOpen(true)} title={!canRespond ? 'Requires analyst or admin' : undefined}>
                <ShieldOff size={12} /> Isolate host
              </Button>
            )}
          </>
        }
      />

      <div className="grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <div className="rounded-xl border border-border bg-panel p-3">
          <div className="text-[10.5px] font-bold uppercase tracking-wider text-fg-subtle">Risk score</div>
          <div className="mt-1.5 flex items-center gap-2"><RiskBar v={endpoint.risk} width="w-20" /></div>
          <div className="mt-1 text-[10.5px] text-fg-subtle">{endpoint.risk >= 70 ? 'Elevated - active investigation' : endpoint.risk >= 40 ? 'Moderate - monitor' : 'Low baseline risk'}</div>
        </div>
        <div className="rounded-xl border border-border bg-panel p-3">
          <div className="text-[10.5px] font-bold uppercase tracking-wider text-fg-subtle">Health</div>
          <div className="mt-2"><GenericPill className={cn(HEALTH_CLASS[endpoint.health], 'capitalize text-[11px]')}>{endpoint.health}</GenericPill></div>
          <div className="mt-1 text-[10.5px] text-fg-subtle">last heartbeat {ago(endpoint.lastHeartbeat)}</div>
        </div>
        <div className="rounded-xl border border-border bg-panel p-3">
          <div className="text-[10.5px] font-bold uppercase tracking-wider text-fg-subtle">Open detections</div>
          <div className="mt-1 font-mono text-[20px] font-semibold leading-none">{myDets.filter((d) => d.status === 'new' || d.status === 'in_progress').length}</div>
          <div className="mt-1 text-[10.5px] text-fg-subtle">{myDets.length} total on this host</div>
        </div>
        <div className="rounded-xl border border-border bg-panel p-3">
          <div className="text-[10.5px] font-bold uppercase tracking-wider text-fg-subtle">Telemetry</div>
          <div className={cn('mt-1 font-mono text-[15px] font-semibold capitalize', endpoint.telemetry === 'reduced' ? 'text-warn' : 'text-ok')}>{endpoint.telemetry}</div>
          <div className="mt-1 text-[10.5px] text-fg-subtle">{endpoint.group} · uptime {endpoint.uptimeH}h</div>
        </div>
      </div>

      <Tabs
        className="mt-4"
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'overview', label: 'Overview' },
          { id: 'processes', label: 'Processes', count: tree ? 1 : 0 },
          { id: 'detections', label: 'Detections', count: myDets.length },
          { id: 'events', label: 'Events', count: myEvents.length },
          { id: 'response', label: 'Response', count: myProps.length },
        ]}
      />

      {tab === 'overview' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-7">
            <SectionTitle>Endpoint identity</SectionTitle>
            <KV
              rows={[
                { k: 'Hostname', v: endpoint.hostname, mono: true },
                { k: 'Endpoint ID', v: endpoint.id, mono: true },
                { k: 'Operating system', v: endpoint.os },
                { k: 'IP address', v: endpoint.ip, mono: true },
                { k: 'Group', v: endpoint.group },
                { k: 'Agent version', v: `v${endpoint.agentVersion}`, mono: true },
                { k: 'Telemetry profile', v: endpoint.telemetry },
                { k: 'Uptime', v: `${endpoint.uptimeH} hours` },
                { k: 'Last heartbeat', v: `${fmtTime(endpoint.lastHeartbeat)} (${ago(endpoint.lastHeartbeat)})`, mono: true },
                { k: 'Isolation', v: endpoint.isolated ? 'Isolated - traffic blocked except EDR channel (simulated)' : 'None' },
              ]}
            />
          </div>

          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-5">
            <SectionTitle>Live resource usage</SectionTitle>
            {([
              { label: 'CPU', value: endpoint.cpu, icon: <Cpu size={12} /> },
              { label: 'Memory', value: endpoint.mem, icon: <Activity size={12} /> },
              { label: 'Disk', value: endpoint.disk, icon: <HardDrive size={12} /> },
            ] as const).map((m) => (
              <div key={m.label} className="mb-3 last:mb-0">
                <div className="mb-1 flex items-center gap-1.5 text-[11.5px] text-fg-muted">
                  {m.icon}<span>{m.label}</span>
                  <span className="ml-auto font-mono text-[11.5px] font-semibold text-fg">{m.value}%</span>
                </div>
                <Progress value={m.value} tone={m.value >= 85 ? 'err' : m.value >= 65 ? 'warn' : 'accent'} />
              </div>
            ))}
            <div className="mt-3 flex items-center gap-2 rounded-lg border border-dashed border-border p-2.5 text-[10.5px] text-fg-subtle">
              <Network size={13} className="flex-none" />
              Values drift on every simulated ingest tick (approx. 6 s).
            </div>
          </div>

          <div className="col-span-12 rounded-xl border border-border bg-panel p-4">
            <SectionTitle right={<Button size="sm" variant="ghost" onClick={() => setTab('detections')}>View all <ChevronRight size={11} /></Button>}>
              Latest detections on this host
            </SectionTitle>
            {myDets.slice(0, 5).map((d) => (
              <button
                key={d.id}
                onClick={() => { setFocusDetection(d.id); navigate('/detections') }}
                className="flex w-full items-center gap-2.5 border-b border-border/60 py-2 text-left last:border-0 hover:bg-panel-2"
              >
                <SevBadge sev={d.sev} />
                <Mono className="flex-none text-[10.5px] text-fg-subtle">{d.id}</Mono>
                <span className="min-w-0 flex-1 truncate text-[12px] font-semibold">{d.title}</span>
                <span className="hidden font-mono text-[10.5px] text-fg-subtle sm:block">{d.mitre}</span>
                <GenericPill className={cn(DET_STATUS_CLASS[d.status], 'text-[10px]')}>{DET_STATUS_LABEL[d.status]}</GenericPill>
                <span className="w-10 text-right font-mono text-[10.5px] text-fg-subtle">{ago(d.ts)}</span>
              </button>
            ))}
            {myDets.length === 0 && <div className="py-4 text-center text-[11.5px] text-fg-subtle">No detections recorded on this endpoint.</div>}
          </div>

          <div className="col-span-12 rounded-xl border border-border bg-panel p-4">
            <SectionTitle>Agent diagnostics</SectionTitle>
            {!diag && <div className="text-[11.5px] text-fg-subtle">No diagnostics run in this session. Run diagnostics to simulate a six-step agent health check.</div>}
            {diag && (
              <div>
                <div className="mb-2 flex items-center gap-2 text-[11.5px] text-fg-muted">
                  {diag.done ? <ShieldCheck size={13} className="text-ok" /> : <PlayCircle size={13} className="text-accent" />}
                  {diag.done ? 'Completed' : 'Running'} · {diag.idx}/{diag.steps.length} checks · {dur(Date.now() - diag.startedAt)}
                </div>
                <LogConsole lines={diagLines} title={`agent-diag ${endpoint.id}`} />
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'processes' && tree && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel p-3 lg:col-span-7">
            <SectionTitle right={<span className="text-[10.5px] text-fg-subtle">Click a process to inspect</span>}>Process tree</SectionTitle>
            <ProcessTree root={tree} selectedPid={selectedPid} onSelect={(n) => setSelectedPid(n.pid)} />
          </div>
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-5">
            {!selected && <EmptyState title="No process selected" sub="Select a node in the tree to see process details." icon={<Cpu size={18} />} />}
            {selected && (
              <div>
                <div className="flex items-center gap-2">
                  <span className={cn('h-2 w-2 rounded-full', selected.risk === 'high' ? 'bg-err' : selected.risk === 'medium' ? 'bg-warn' : 'bg-ok')} />
                  <span className="font-mono text-[13px] font-semibold">{selected.n}</span>
                  <Mono className="ml-auto text-fg-subtle">PID {selected.pid}</Mono>
                </div>
                <div className="mt-3">
                  <KV
                    rows={[
                      { k: 'Path', v: selected.path, mono: true },
                      { k: 'Parent PID', v: String(selected.ppid), mono: true },
                      { k: 'User', v: selected.user, mono: true },
                      { k: 'Signature', v: selected.sig === 'signed' ? 'Signed' : 'Unsigned' },
                      { k: 'Risk', v: selected.risk },
                      { k: 'Started', v: selected.created ?? 'n/a' },
                      { k: 'Hash', v: selected.hash ?? 'not captured', mono: true },
                    ]}
                  />
                </div>
                {selected.note && <div className="mt-3 rounded-lg border border-warn/40 bg-warn/5 p-2.5 text-[11.5px] text-fg-muted">{selected.note}</div>}
                {!!selected.net?.length && (
                  <div className="mt-3">
                    <SectionTitle>Network</SectionTitle>
                    {selected.net.map((n) => (
                      <div key={n.d} className="flex items-center gap-2 border-b border-border/60 py-1.5 font-mono text-[11px] last:border-0">
                        <Network size={11} className="text-fg-subtle" />
                        {n.d}
                        <span className="ml-auto text-[10px] text-fg-subtle">{n.p}</span>
                      </div>
                    ))}
                  </div>
                )}
                {!!selected.dets?.length && (
                  <div className="mt-3">
                    <SectionTitle>Related detections</SectionTitle>
                    {selected.dets.map((did) => (
                      <button
                        key={did}
                        onClick={() => { setFocusDetection(did); navigate('/detections') }}
                        className="flex w-full items-center gap-2 py-1.5 text-left font-mono text-[11px] text-accent hover:underline"
                      >
                        <ExternalLink size={11} /> {did}
                      </button>
                    ))}
                  </div>
                )}
                {selected.risk === 'high' && (
                  <Button
                    className="mt-3 w-full"
                    variant="danger"
                    disabled={!canRespond}
                    onClick={() => proposeResponse('killproc', endpoint.id, `Terminate ${selected.n} (PID ${selected.pid}) and descendants (simulated).`, actor, `Terminate process tree (${selected.n} ${selected.pid})`)}
                  >
                    <Wrench size={12} /> Propose termination
                  </Button>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'detections' && (
        <div className="mt-3 rounded-xl border border-border bg-panel p-1.5">
          <DataTable
            columns={detCols}
            rows={myDets}
            rowKey={(d) => d.id}
            onRowClick={(d) => { setFocusDetection(d.id); navigate('/detections') }}
            initialSortKey="ts"
            emptyText="No detections recorded on this endpoint."
          />
        </div>
      )}

      {tab === 'events' && (
        <div className="mt-3 rounded-xl border border-border bg-panel p-1.5">
          <DataTable
            columns={eventCols}
            rows={myEvents}
            rowKey={(e) => e.id}
            onRowClick={() => navigate('/events')}
            initialSortKey="ts"
            emptyText="No telemetry events on this endpoint in the retained window."
          />
        </div>
      )}

      {tab === 'response' && (
        <div className="mt-3 grid grid-cols-12 gap-3">
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-7">
            <SectionTitle>Response actions for this endpoint</SectionTitle>
            {myProps.length === 0 && <div className="py-4 text-center text-[11.5px] text-fg-subtle">No response proposals reference this endpoint.</div>}
            {myProps.map((p) => (
              <ProposalRow key={p.id} p={p} />
            ))}
          </div>
          <div className="col-span-12 rounded-xl border border-border bg-panel p-4 lg:col-span-5">
            <SectionTitle>Linked incidents</SectionTitle>
            {myIncidents.length === 0 && <div className="py-4 text-center text-[11.5px] text-fg-subtle">No incidents include this endpoint.</div>}
            {myIncidents.map((i) => (
              <button
                key={i.id}
                onClick={() => { setFocusIncident(i.id); navigate('/incidents') }}
                className="flex w-full items-center gap-2 border-b border-border/60 py-2 text-left last:border-0 hover:bg-panel-2"
              >
                <Mono className="text-[10.5px] text-fg-subtle">{i.id}</Mono>
                <span className="min-w-0 flex-1 truncate text-[12px] font-semibold">{i.title}</span>
                <SevBadge sev={i.sev} />
              </button>
            ))}
          </div>
        </div>
      )}

      <Modal
        open={isolationOpen}
        onClose={() => setIsolationOpen(false)}
        title={`Isolate ${endpoint.hostname}?`}
        footer={
          <>
            <Button variant="ghost" onClick={() => setIsolationOpen(false)}>Cancel</Button>
            <Button
              variant="primary"
              onClick={() => {
                proposeResponse('isolate', endpoint.id, `Block all network traffic except the EDR channel on ${endpoint.hostname}. Simulated - no real change is made.`, actor, `Isolate host ${endpoint.hostname}`)
                setIsolationOpen(false)
              }}
            >
              Create isolation proposal
            </Button>
          </>
        }
      >
        <p className="text-[12.5px] leading-relaxed text-fg-muted">
          Isolation is a <b>two-step simulated workflow</b>: the request is recorded as a response proposal and must be approved in the Response Center before the endpoint is marked isolated.
        </p>
        <ul className="mt-3 space-y-1.5 text-[11.5px] text-fg-muted">
          <li>· Blocks inbound/outbound traffic except the agent control channel</li>
          <li>· Leaves the endpoint powered on for memory capture</li>
          <li>· Creates an audit entry and notifies incident responders</li>
        </ul>
        <div className="mt-3 rounded-lg border border-dashed border-warn/50 bg-warn/5 p-2.5 text-[11px] text-fg-muted">
          Simulation only - no host will actually be isolated.
        </div>
      </Modal>

      {myIncidents.length > 0 && (
        <div className="mt-3 text-center">
          <Link to="/incidents" className="text-[11px] text-fg-subtle hover:text-accent">View all incidents →</Link>
        </div>
      )}
    </div>
  )
}

function ProposalRow({ p }: { p: ResponseProposal }) {
  const meta = PROPOSAL_META[p.type]
  return (
    <div className="flex items-center gap-2.5 border-b border-border/60 py-2 last:border-0">
      <GenericPill className={p.status === 'pending' ? 'pill-progress' : p.status === 'executing' ? 'pill-contained' : p.status === 'completed' ? 'pill-resolved' : 'pill-fp'}>
        {p.status}
      </GenericPill>
      <div className="min-w-0 flex-1">
        <div className="truncate text-[12px] font-semibold">{p.title}</div>
        <div className="text-[10.5px] text-fg-subtle">{p.id} · {meta?.label ?? p.type} · by {p.by} · {ago(p.ts)}</div>
      </div>
    </div>
  )
}
