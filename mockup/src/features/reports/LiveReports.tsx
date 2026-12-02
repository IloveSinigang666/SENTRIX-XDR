/* Reports on live data: server builds artefacts from real tables. The library,
   type metadata and outline mirror the mock; delivery preferences are local. */
import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  BarChart3, CalendarClock, Download, FileText, Mail, Plus, ShieldAlert, ListChecks,
} from 'lucide-react'
import { liveApi, type LiveReport } from '../../lib/liveApi'
import { useUi } from '../../stores/ui'
import { can } from '../../lib/rbac'
import { download } from '../../lib/download'
import { ago, fmtDate } from '../../lib/time'
import { cn } from '../../lib/cn'
import {
  Button, EmptyState, Field, GenericPill, inputCls, Modal, Mono, PageHead, SectionTitle,
  Select, StatCard,
} from '../../components/ui'

const TYPE_META: Record<string, { label: string; desc: string; icon: typeof FileText }> = {
  posture: { label: 'Security posture', desc: 'Estate risk, detections, incidents and coverage trends.', icon: BarChart3 },
  detections: { label: 'Detection summary', desc: 'Severity mix and detection volume from the live detections table.', icon: FileText },
  incidents: { label: 'Incident summary', desc: 'Open and closed incidents with their linked detections.', icon: ShieldAlert },
  endpoints: { label: 'Fleet inventory', desc: 'Endpoint inventory, agent versions and health from Postgres.', icon: ListChecks },
}

const OUTLINE: Record<string, string[]> = {
  posture: ['Executive summary', 'Endpoint inventory & health', 'Detection volume by severity', 'Open incidents & risk', 'Coverage gaps', 'Recommended actions'],
  detections: ['Window summary', 'Severity distribution', 'Top endpoints', 'Top techniques', 'New detections'],
  incidents: ['Incident overview', 'Detection timeline', 'Linked evidence', 'Response actions', 'Open questions'],
  endpoints: ['Scope and methodology', 'Endpoint inventory', 'Agent versions & health', 'Isolation status', 'Exceptions'],
}

const TYPES = Object.keys(TYPE_META)

export function LiveReports() {
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const canWrite = can(session?.role, 'write')

  const [type, setType] = useState('posture')
  const [name, setName] = useState(`Security posture — ${fmtDate(Date.now())}`)
  const [open, setOpen] = useState<LiveReport | null>(null)
  const [busy, setBusy] = useState(false)
  const [delivery, setDelivery] = useState(() => {
    try { return localStorage.getItem('aegis-live-report-delivery') ?? 'off' } catch { return 'off' }
  })

  const { data, isLoading, isError, error, isFetching, refetch } = useQuery({
    queryKey: ['live-reports'],
    queryFn: liveApi.reports,
    retry: 1,
  })

  const reports = data?.items ?? []
  const totalChars = reports.reduce((a, r) => a + (r.body?.length ?? 0), 0)

  const generate = async () => {
    if (!name.trim()) return
    setBusy(true)
    try {
      const rep = await liveApi.createReport(name.trim(), type)
      pushToast('ok', 'Report generated', `${rep.name} — built from live database tables`)
      setName(`${TYPE_META[type].label} — ${fmtDate(Date.now())}`)
      await refetch()
      setOpen(rep)
    } catch (e) {
      pushToast('err', 'Generation failed', e instanceof Error ? e.message : 'unknown error')
    } finally {
      setBusy(false)
    }
  }

  const downloadReport = async (id: string, reportName: string) => {
    try {
      const rep = await liveApi.report(id)
      const fname = reportName.replace(/[^a-z0-9]+/gi, '-').toLowerCase()
      download(`${fname}.txt`, rep.body ?? '', 'text/plain;charset=utf-8')
      pushToast('ok', 'Report downloaded', `${reportName} (live data)`)
    } catch (e) {
      pushToast('err', 'Download failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const openReport = async (id: string) => {
    try {
      setOpen(await liveApi.report(id))
    } catch (e) {
      pushToast('err', 'Open failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const saveDelivery = (v: string) => {
    setDelivery(v)
    try { localStorage.setItem('aegis-live-report-delivery', v) } catch { /* ignore */ }
    pushToast('ok', 'Delivery preference saved', v === 'off' ? 'On-demand generation only' : `Browser reminder: ${v}`)
  }

  const outline = useMemo(() => OUTLINE[type] ?? [], [type])

  return (
    <div>
      <PageHead
        title="Reports"
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> live reports · computed from real database tables
          </span>
        }
        actions={
          <Button size="sm" variant="ghost" disabled={reports.length === 0} onClick={() => void downloadReport(reports[0].id, reports[0].name)}>
            <Download size={12} /> Latest .txt
          </Button>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Generated reports" value={reports.length} sub="stored in Postgres" icon={<FileText size={13} />} />
        <StatCard label="Report types" value={TYPES.length} sub="server-side builders" icon={<BarChart3 size={13} />} />
        <StatCard label="Stored volume" value={`${(totalChars / 1024).toFixed(1)} KB`} sub="report body text" icon={<FileText size={13} />} />
        <StatCard label="Latest" value={reports[0] ? ago(new Date(reports[0].createdAt).getTime()) : '—'} sub={reports[0]?.name ?? 'no reports yet'} icon={<CalendarClock size={13} />} />
      </div>

      <div className="grid grid-cols-12 gap-3">
        <div className="col-span-12 lg:col-span-4">
          <div className="rounded-xl border border-border bg-panel p-3.5">
            <SectionTitle>Generate a report</SectionTitle>
            <Field label="Report type">
              <Select
                ariaLabel="Report type"
                value={type}
                onChange={(v) => {
                  setType(v)
                  setName(`${TYPE_META[v].label} — ${fmtDate(Date.now())}`)
                }}
                options={TYPES.map((t) => ({ value: t, label: TYPE_META[t].label }))}
                className="w-full"
              />
            </Field>
            <Field label="Report name" hint="Stored verbatim and used for the download filename.">
              <input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} disabled={!canWrite} />
            </Field>
            <div className="mb-3 rounded-lg border border-border bg-bg p-2.5 text-[10.5px] leading-snug text-fg-muted">
              {TYPE_META[type].desc}
            </div>
            <Button variant="primary" className="w-full" disabled={!canWrite || busy || !name.trim()} onClick={() => void generate()}>
              <Plus size={12} /> {busy ? 'Generating…' : `Generate ${TYPE_META[type].label}`}
            </Button>
            {!canWrite && <div className="mt-2 text-center text-[10px] text-fg-subtle">Read-only role — generation disabled.</div>}
          </div>

          <div className="mt-3 rounded-xl border border-border bg-panel p-3.5">
            <SectionTitle>Included sections</SectionTitle>
            <ol className="space-y-1.5">
              {outline.map((s, i) => (
                <li key={s} className="flex items-center gap-2 text-[11px] text-fg-muted">
                  <span className="flex h-4 w-4 flex-none items-center justify-center rounded-full bg-panel-2 font-mono text-[9px] text-fg-subtle">{i + 1}</span>
                  {s}
                </li>
              ))}
            </ol>
          </div>

          <div className="mt-3 rounded-xl border border-border bg-panel p-3.5">
            <div className="flex items-center gap-1.5"><Mail size={13} className="text-fg-subtle" /><SectionTitle>Delivery</SectionTitle></div>
            <Select
              ariaLabel="Delivery cadence"
              value={delivery}
              onChange={saveDelivery}
              options={[
                { value: 'off', label: 'On demand only' },
                { value: 'daily', label: 'Daily reminder (local)' },
                { value: 'weekly', label: 'Weekly reminder (local)' },
              ]}
              className="w-full"
            />
            <div className="mt-2 rounded-lg border border-dashed border-border p-2.5 text-[10px] leading-snug text-fg-subtle">
              The API has no mail scheduler. This preference is stored in your browser and only drives the reminder label.
            </div>
          </div>
        </div>

        <div className="col-span-12 lg:col-span-8">
          <div className="rounded-xl border border-border bg-panel">
            <div className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
              <div className="text-[12.5px] font-bold">Report library</div>
              <span className="text-[10.5px] text-fg-subtle">{reports.length} artefacts · {isFetching ? 'refreshing…' : 'live'}</span>
            </div>

            {isLoading && <div className="p-8 text-center text-[12px] text-fg-subtle">Loading reports…</div>}
            {isError && <div className="p-4 text-[12px] text-fg-muted">Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.</div>}
            {!isLoading && !isError && reports.length === 0 && (
              <div className="p-4"><EmptyState title="No reports yet" sub="Generate one from the left panel — the server computes it from live tables." icon={<FileText size={18} />} /></div>
            )}

            {!isLoading && !isError && reports.length > 0 && (
              <div className="grid gap-2 p-2 sm:grid-cols-2">
                {reports.map((r) => {
                  const meta = TYPE_META[r.type] ?? TYPE_META.posture
                  const Icon = meta.icon
                  return (
                    <div
                      key={r.id}
                      className="rounded-lg border border-border bg-bg p-3 transition-colors hover:border-accent"
                    >
                      <button onClick={() => void openReport(r.id)} className="w-full text-left">
                        <div className="flex items-start gap-2">
                          <span className="mt-0.5 flex h-7 w-7 flex-none items-center justify-center rounded-md bg-accent-soft text-accent"><Icon size={14} /></span>
                          <span className="min-w-0 flex-1">
                            <span className="block truncate text-[12px] font-semibold">{r.name}</span>
                            <span className="mt-0.5 block text-[10px] text-fg-subtle">{meta.label} · {r.createdBy}</span>
                          </span>
                          <GenericPill className="pill-resolved text-[9px]">{r.status}</GenericPill>
                        </div>
                        <div className="mt-2 line-clamp-2 whitespace-pre-wrap text-[10.5px] leading-snug text-fg-muted">
                          {(r.body ?? '').split('\n').slice(0, 2).join(' ')}
                        </div>
                      </button>
                      <div className="mt-2 flex items-center gap-2">
                        <Mono className="text-[9.5px] text-fg-subtle">{ago(new Date(r.createdAt).getTime())}</Mono>
                        <Button size="sm" variant="ghost" className="ml-auto !px-1.5 !py-0.5 !text-[10px]" onClick={() => void downloadReport(r.id, r.name)}>
                          <Download size={10} /> .txt
                        </Button>
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </div>

          <div className="mt-3 rounded-xl border border-border bg-panel p-3.5">
            <SectionTitle>How reports are built</SectionTitle>
            <div className="grid gap-2 text-[11px] leading-snug text-fg-muted sm:grid-cols-2">
              <div className="rounded-lg border border-border bg-bg p-2.5"><b className="text-fg">SQL aggregates.</b> The server queries endpoints, detections and incidents directly; there is no client-side stitching.</div>
              <div className="rounded-lg border border-border bg-bg p-2.5"><b className="text-fg">Immutable artefact.</b> Each generation stores the body text in the reports table, so later data changes do not rewrite history.</div>
              <div className={cn('rounded-lg border p-2.5', 'border-border bg-bg')}><b className="text-fg">Role-gated.</b> Generating requires the analyst or admin role; every generation is written to the audit ledger.</div>
              <div className="rounded-lg border border-border bg-bg p-2.5"><b className="text-fg">Download.</b> The .txt download re-fetches the stored body by id, not a cached copy.</div>
            </div>
          </div>
        </div>
      </div>

      <Modal
        open={!!open}
        onClose={() => setOpen(null)}
        title={open?.name ?? 'Report'}
        wide
        footer={
          open ? (
            <div className="flex justify-end gap-2">
              <Button variant="ghost" onClick={() => setOpen(null)}>Close</Button>
              <Button variant="primary" onClick={() => { void downloadReport(open.id, open.name) }}>
                <Download size={12} /> Download .txt
              </Button>
            </div>
          ) : null
        }
      >
        {open && (
          <div>
            <div className="flex items-center gap-2">
              <GenericPill className="pill-resolved">{open.status}</GenericPill>
              <Mono className="text-[10.5px] text-fg-subtle">{open.id.slice(0, 8)}…</Mono>
              <span className="ml-auto text-[10.5px] text-fg-subtle">{TYPE_META[open.type]?.label ?? open.type}</span>
            </div>
            <pre className="mt-3 max-h-[420px] overflow-auto rounded-lg border border-border bg-bg p-3 font-mono text-[10.5px] leading-relaxed text-fg-muted">{open.body}</pre>
          </div>
        )}
      </Modal>
    </div>
  )
}
