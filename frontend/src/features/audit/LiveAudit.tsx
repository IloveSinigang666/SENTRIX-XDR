/* Audit Log on the live API: append-only SHA-256 chain maintained by the
   server. Only administrators may read it (enforced by the API). */
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { CheckCircle2, Download, Link2, Lock, Search, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react'
import { liveApi, type LiveAuditEntry } from '../../lib/liveApi'
import { useUi } from '../../stores/ui'
import { ago, fmtTime } from '../../lib/time'
import { cn } from '../../lib/cn'
import { toCsv } from '../../lib/csv'
import { download } from '../../lib/download'
import { DataTable, type Column } from '../../components/DataTable'
import {
  Badge, Button, CopyBtn, Drawer, GenericPill, inputCls, KV, Mono, PageHead, Select, StatCard,
} from '../../components/ui'

const RESULT_CLASS: Record<LiveAuditEntry['result'], string> = {
  success: 'pill-resolved',
  warning: 'pill-progress',
  failure: 'pill-new',
}

export function LiveAudit() {
  const navigate = useNavigate()
  const session = useUi((s) => s.session)
  const pushToast = useUi((s) => s.pushToast)
  const isAdmin = session?.role === 'admin'

  const [q, setQ] = useState('')
  const [result, setResult] = useState('all')
  const [selected, setSelected] = useState<LiveAuditEntry | null>(null)

  const { data, isLoading, isError, error, isFetching, refetch } = useQuery({
    queryKey: ['live-audit', q, result],
    queryFn: () => liveApi.audit({ q: q || undefined, result: result === 'all' ? undefined : result, limit: 500 }),
    enabled: isAdmin,
    retry: 1,
  })

  const entries = data?.items ?? []
  const integrity = data?.integrity
  const warnings = entries.filter((e) => e.result !== 'success').length

  const cols: Column<LiveAuditEntry>[] = useMemo(() => [
    { key: 'ts', header: 'Time', sortValue: (e) => e.ts, render: (e) => <Mono className="whitespace-nowrap text-[10.5px] text-fg-muted">{fmtTime(new Date(e.ts).getTime())}</Mono> },
    { key: 'actor', header: 'Actor', sortValue: (e) => e.actor, render: (e) => <span className={cn('text-[11.5px] font-semibold', e.actor === 'system' ? 'text-fg-subtle' : 'text-fg')}>{e.actor}</span> },
    { key: 'action', header: 'Action', sortValue: (e) => e.action, render: (e) => <Mono className="text-[10.5px] text-fg-muted">{e.action}</Mono> },
    { key: 'target', header: 'Target', render: (e) => <span className="block max-w-[280px] truncate text-[11px] text-fg-muted">{e.target || '-'}</span> },
    { key: 'result', header: 'Result', sortValue: (e) => e.result, render: (e) => <GenericPill className={cn(RESULT_CLASS[e.result], 'capitalize')}>{e.result}</GenericPill> },
    {
      key: 'hash', header: 'Chain', render: (e) => (
        <span className="flex items-center gap-1 font-mono text-[9.5px] text-fg-subtle">
          <span className="text-fg-subtle/70">{e.prevHash.slice(0, 6)}</span>
          <Link2 size={9} />
          <span className="text-fg-muted">{e.hash.slice(0, 8)}</span>
        </span>
      ),
    },
  ], [])

  if (!isAdmin) {
    return (
      <div>
        <PageHead title="Audit Log" sub="Tamper-evident activity ledger" />
        <div className="rounded-xl border border-border bg-panel p-8">
          <div className="mx-auto max-w-md text-center">
            <div className="mx-auto mb-3 flex h-11 w-11 items-center justify-center rounded-xl bg-warn/15 text-warn"><Lock size={20} /></div>
            <div className="text-[14px] font-bold">Administrator access required</div>
            <p className="mt-1 text-[12px] leading-relaxed text-fg-muted">
              The audit ledger is restricted to the <b>admin</b> role. Sign in with the administrator account to inspect the live hash chain.
            </p>
            <div className="mt-4 flex justify-center gap-2">
              <Button size="sm" variant="ghost" onClick={() => navigate('/')}>Back to overview</Button>
              <Button size="sm" variant="ghost" onClick={() => navigate('/settings')}>View RBAC matrix</Button>
            </div>
            <div className="mt-4 text-[10px] text-fg-subtle">Current role: {session?.role ?? 'signed out'} · server-enforced</div>
          </div>
        </div>
      </div>
    )
  }

  const exportCsv = () => {
    const rows = entries.map((e) => [e.id, new Date(e.ts).toISOString(), e.actor, e.action, e.target, e.ip, e.result, e.prevHash, e.hash])
    download(`aegis-audit-${new Date().toISOString().slice(0, 10)}.csv`, toCsv(['id', 'timestamp', 'actor', 'action', 'target', 'ip', 'result', 'prevHash', 'hash'], rows), 'text/csv;charset=utf-8')
    pushToast('ok', 'Audit export ready', `${rows.length} entries written to CSV`)
  }

  return (
    <div>
      <PageHead
        title="Audit Log"
        sub={
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> live append-only ledger · SHA-256 chain · {integrity?.entries ?? 0} entries
          </span>
        }
        actions={
          <div className="flex gap-2">
            <Button size="sm" variant="ghost" onClick={() => void refetch()} disabled={isFetching}>
              {isFetching ? 'Refreshing…' : 'Refresh'}
            </Button>
            <Button size="sm" variant="ghost" onClick={exportCsv} disabled={entries.length === 0}><Download size={12} /> Export CSV</Button>
          </div>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <StatCard label="Ledger entries" value={integrity?.entries ?? entries.length} sub="since genesis" icon={<Link2 size={13} />} />
        <StatCard
          label="Chain integrity"
          value={integrity?.ok ? 'verified' : 'broken'}
          sub={integrity?.ok ? 'every link recomputed' : `break at ${integrity?.brokenAt ?? 'unknown'}`}
          icon={integrity?.ok ? <ShieldCheck size={13} /> : <ShieldAlert size={13} />}
          valueClass={integrity?.ok ? 'text-ok' : 'text-err'}
        />
        <StatCard label="Warnings / failures" value={warnings} sub="non-success entries on this page" icon={<ShieldAlert size={13} />} valueClass={warnings ? 'text-warn' : undefined} />
        <StatCard label="Head hash" value={(integrity?.head ?? 'genesis0').slice(0, 8)} sub="latest chained digest" icon={<CheckCircle2 size={13} />} />
      </div>

      <div className={cn('mb-3 flex items-start gap-2 rounded-xl border p-3 text-[11px] leading-snug', integrity?.ok ? 'border-ok/40 bg-ok/5 text-fg-muted' : 'border-err/40 bg-err/5 text-fg-muted')}>
        {integrity?.ok ? <ShieldCheck size={15} className="mt-px flex-none text-ok" /> : <XCircle size={15} className="mt-px flex-none text-err" />}
        <div>
          {integrity?.ok ? (
            <>
              <b className="text-fg">Chain verified.</b> Each entry stores the SHA-256 of its predecessor plus its own fields; the server recomputed every digest in order and matched the stored values.
            </>
          ) : (
            <>
              <b className="text-fg">Chain verification failed at {integrity?.brokenAt ?? 'unknown'}.</b> A record may have been altered or reordered. The API reports the first broken link.
            </>
          )}
        </div>
      </div>

      <div className="mb-2 flex flex-wrap items-center gap-2">
        <div className="relative min-w-[220px] flex-1 md:max-w-[340px]">
          <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle" />
          <input className={inputCls + ' pl-8'} placeholder="Search actor, action, target, hash…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <Select ariaLabel="Result" value={result} onChange={setResult} options={[{ value: 'all', label: 'All results' }, { value: 'success', label: 'Success' }, { value: 'warning', label: 'Warning' }, { value: 'failure', label: 'Failure' }]} />
        <Badge className="sev-info border border-info/30">ADMIN ONLY</Badge>
        <span className="ml-auto text-[11px] text-fg-subtle">{entries.length} shown</span>
      </div>

      {isLoading && <div className="rounded-xl border border-border bg-panel p-8 text-center text-[12px] text-fg-subtle">Loading ledger…</div>}
      {isError && <div className="rounded-xl border border-err/40 bg-err/5 p-4 text-[12px] text-fg-muted">Live API unreachable: {error instanceof Error ? error.message : 'unknown error'}.</div>}

      {!isLoading && !isError && (
        <div className="rounded-xl border border-border bg-panel p-1.5">
          <DataTable
            columns={cols}
            rows={entries}
            rowKey={(e) => e.id}
            onRowClick={(e) => setSelected(e)}
            maxHeightClass="max-h-[540px]"
            emptyText="No audit entries match the filters."
          />
        </div>
      )}

      <Drawer
        open={!!selected}
        onClose={() => setSelected(null)}
        width="560px"
        title={selected ? <div><Mono className="text-[10.5px] text-fg-subtle">audit-{selected.id}</Mono><div className="font-mono text-[12.5px] font-semibold">{selected.action}</div></div> : null}
        footer={selected ? <div className="flex items-center justify-between"><CopyBtn text={selected.hash} label="Copy hash" /><span className="text-[10px] text-fg-subtle">append-only · {ago(new Date(selected.ts).getTime())}</span></div> : null}
      >
        {selected && (
          <div>
            <GenericPill className={cn(RESULT_CLASS[selected.result], 'capitalize')}>{selected.result}</GenericPill>
            <div className="mt-3">
              <KV
                rows={[
                  { k: 'Entry ID', v: selected.id, mono: true },
                  { k: 'Timestamp', v: `${fmtTime(new Date(selected.ts).getTime())} · ${new Date(selected.ts).toISOString()}`, mono: true },
                  { k: 'Actor', v: selected.actor },
                  { k: 'Source IP', v: selected.ip || '-', mono: true },
                  { k: 'Action', v: selected.action, mono: true },
                  { k: 'Target', v: selected.target || '-', mono: true },
                ]}
              />
            </div>
            <div className="mt-4 rounded-lg border border-border bg-bg p-3">
              <div className="text-[10px] font-bold uppercase tracking-wider text-fg-subtle">Hash chain</div>
              <div className="mt-2 space-y-2">
                <div>
                  <div className="text-[9.5px] text-fg-subtle">previous hash</div>
                  <div className="break-all font-mono text-[10.5px] text-fg-muted">{selected.prevHash}</div>
                </div>
                <div className="flex items-center gap-1 text-fg-subtle"><Link2 size={11} /><span className="text-[9.5px]">SHA-256(prev | ts | actor | action | target | result | ip)</span></div>
                <div>
                  <div className="text-[9.5px] text-fg-subtle">this entry hash</div>
                  <div className="break-all font-mono text-[10.5px] text-accent">{selected.hash}</div>
                </div>
              </div>
            </div>
            <div className="mt-4 rounded-lg border border-dashed border-border p-2.5 text-[10px] leading-snug text-fg-subtle">
              The ledger is written by the API on every mutation and login. Appends are serialized with a Postgres advisory lock so concurrent requests cannot fork the chain.
            </div>
            {integrity && !integrity.ok && (
              <div className="mt-2 flex items-center gap-1.5 text-[10.5px] text-err"><XCircle size={11} /> Entry participates in a broken chain.</div>
            )}
          </div>
        )}
      </Drawer>
    </div>
  )
}
