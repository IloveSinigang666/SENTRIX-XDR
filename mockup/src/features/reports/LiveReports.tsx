/* Reports on live data (Phase 4): server builds investigation reports from
   real tables (endpoints, detections, incidents, events). */
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Download, FileText, Plus } from 'lucide-react'
import { liveApi, type LiveReport } from '../../lib/liveApi'
import { useUi } from '../../stores/ui'
import { can } from '../../lib/rbac'
import { download } from '../../lib/download'
import { ago } from '../../lib/time'
import {
  Button, EmptyState, GenericPill, Modal, Mono, PageHead, Select,
} from '../../components/ui'

const TYPES = [
  { id: 'posture', label: 'Security posture' },
  { id: 'detections', label: 'Detection summary' },
  { id: 'incidents', label: 'Incident summary' },
  { id: 'endpoints', label: 'Fleet inventory' },
]

export function LiveReports() {
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const canWrite = can(session?.role, 'write')

  const [type, setType] = useState('posture')
  const [open, setOpen] = useState<LiveReport | null>(null)

  const { data, isLoading, isError, error, isFetching, refetch } = useQuery({
    queryKey: ['live-reports'],
    queryFn: liveApi.reports,
    retry: 1,
  })

  const generate = async () => {
    try {
      const rep = await liveApi.createReport('', type)
      pushToast('ok', 'Report generated', `${rep.name} — built from live database tables`)
      await refetch()
      setOpen(rep)
    } catch (e) {
      pushToast('err', 'Generation failed', e instanceof Error ? e.message : 'unknown error')
    }
  }

  const downloadReport = async (id: string, name: string) => {
    try {
      const rep = await liveApi.report(id)
      const fname = name.replace(/[^a-z0-9]+/gi, '-').toLowerCase()
      download(`${fname}.txt`, rep.body ?? '', 'text/plain;charset=utf-8')
      pushToast('ok', 'Report downloaded', `${name} (live data)`)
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
          <span className={!canWrite ? 'pointer-events-none opacity-60' : ''}>
            <Button size="sm" variant="primary" disabled={isFetching} onClick={() => void generate()}>
              <Plus size={12} /> Generate {TYPES.find((t) => t.id === type)?.label}
            </Button>
          </span>
        }
      />

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Select
          ariaLabel="Report type"
          value={type}
          onChange={setType}
          options={TYPES.map((t) => ({ value: t.id, label: t.label }))}
          className="w-[210px]"
        />
        {!canWrite && <span className="text-[10px] text-warn">analyst role required to generate</span>}
        <span className="ml-auto text-[11px] text-fg-subtle">{data?.items.length ?? 0} reports stored</span>
      </div>

      {isLoading && <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Loading reports…</div>}
      {isError && <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.</div>}

      {!isLoading && !isError && (data?.items.length ?? 0) === 0 && (
        <div className="rounded-xl border border-border bg-panel p-6">
          <EmptyState title="No reports yet" sub="Generate one from the selector above — the server computes it from live tables." icon={<FileText size={18} />} />
        </div>
      )}

      {!isLoading && !isError && (data?.items.length ?? 0) > 0 && (
        <div className="overflow-hidden rounded-xl border border-border bg-panel">
          <div className="overflow-x-auto">
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  {['Report', 'Type', 'By', 'Created', ''].map((h) => (
                    <th key={h} className="border-b border-border px-2.5 py-2 text-left text-[10px] font-bold uppercase tracking-wider text-fg-subtle">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {(data?.items ?? []).map((r) => (
                  <tr key={r.id} onClick={() => void openReport(r.id)} className="cursor-pointer border-b border-border/60 last:border-0 hover:bg-panel-2">
                    <td className="px-2.5 py-2">
                      <div className="flex items-center gap-2">
                        <FileText size={13} className="text-fg-subtle" />
                        <span className="text-[12.5px] font-semibold">{r.name}</span>
                      </div>
                    </td>
                    <td className="px-2.5 py-2"><Mono className="text-[10.5px] text-fg-muted">{r.type}</Mono></td>
                    <td className="px-2.5 py-2 text-[11px] text-fg-muted">{r.createdBy}</td>
                    <td className="px-2.5 py-2"><Mono className="text-[10px] text-fg-subtle">{ago(new Date(r.createdAt).getTime())}</Mono></td>
                    <td className="px-2.5 py-2 text-right">
                      <span onClick={(e) => e.stopPropagation()} className="inline-block">
                        <Button size="sm" variant="ghost" onClick={() => { void downloadReport(r.id, r.name) }}>
                          <Download size={11} /> .txt
                        </Button>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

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
              <span className="ml-auto text-[10.5px] text-fg-subtle">{open.type}</span>
            </div>
            <pre className="mt-3 max-h-[420px] overflow-auto rounded-lg border border-border bg-bg p-3 font-mono text-[10.5px] leading-relaxed text-fg-muted">{open.body}</pre>
          </div>
        )}
      </Modal>
    </div>
  )
}
