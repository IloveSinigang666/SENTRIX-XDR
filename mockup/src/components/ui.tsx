/* ============================================================
   Design-system primitives. Dense, enterprise, token-driven.
   ============================================================ */
import { useEffect, useState, type ReactNode } from 'react'
import { Check, Copy, X } from 'lucide-react'
import { cn } from '../lib/cn'
import { copyText } from '../lib/download'
import { DET_STATUS_CLASS, DET_STATUS_LABEL, SEV_CLASS, SEV_LABEL } from '../mock/constants'
import type { DetStatus, Sev } from '../mock/types'

/* ---------- buttons ---------- */
type BtnVariant = 'primary' | 'default' | 'ghost' | 'danger'

export function Button({
  children, onClick, variant = 'default', size = 'md', disabled, title, className, type = 'button',
}: {
  children: ReactNode
  onClick?: () => void
  variant?: BtnVariant
  size?: 'sm' | 'md'
  disabled?: boolean
  title?: string
  className?: string
  type?: 'button' | 'submit'
}) {
  const base = 'inline-flex items-center justify-center gap-1.5 rounded-lg font-semibold transition-colors whitespace-nowrap border'
  const variants: Record<BtnVariant, string> = {
    primary: 'bg-accent text-accent-contrast border-accent hover:opacity-90',
    default: 'bg-panel-2 text-fg border-border hover:border-fg-subtle',
    ghost: 'bg-transparent text-fg-muted border-transparent hover:bg-panel-2 hover:text-fg',
    danger: 'bg-transparent text-err border-err/60 hover:bg-err/10',
  }
  const sizes = { sm: 'px-2.5 py-1 text-[11.5px]', md: 'px-3 py-1.5 text-[12.5px]' }
  return (
    <button
      type={type}
      className={cn(base, variants[variant], sizes[size], disabled && 'opacity-40 cursor-not-allowed', className)}
      onClick={disabled ? undefined : onClick}
      disabled={disabled}
      title={title ?? (disabled ? 'Requires a higher role (demo RBAC)' : undefined)}
    >
      {children}
    </button>
  )
}

/* ---------- badges / pills ---------- */
export function Badge({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-1 rounded-md border border-transparent px-1.5 py-[1px] text-[10.5px] font-semibold uppercase tracking-wide whitespace-nowrap', className)}>
      {children}
    </span>
  )
}

export function SevBadge({ sev, className }: { sev: Sev; className?: string }) {
  return <Badge className={cn(SEV_CLASS[sev], className)}>{SEV_LABEL[sev]}</Badge>
}

export function StatusPill({ status, className }: { status: DetStatus; className?: string }) {
  return (
    <span className={cn('inline-flex items-center rounded-full px-2 py-[1px] text-[11px] font-semibold whitespace-nowrap', DET_STATUS_CLASS[status], className)}>
      {DET_STATUS_LABEL[status]}
    </span>
  )
}

export function GenericPill({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cn('inline-flex items-center rounded-full px-2 py-[1px] text-[11px] font-semibold whitespace-nowrap', className)}>{children}</span>
}

export function OnlineDot({ online, className }: { online: boolean; className?: string }) {
  return <span className={cn('inline-block h-2 w-2 rounded-full', online ? 'bg-ok' : 'bg-fg-subtle', className)} />
}

export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cn('font-mono text-[11.5px]', className)}>{children}</span>
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="rounded border border-border bg-panel-2 px-1.5 py-0.5 font-mono text-[10.5px] text-fg-muted">{children}</kbd>
}

/* ---------- inputs ---------- */
export const inputCls =
  'h-8 w-full rounded-lg border border-border bg-bg px-2.5 text-[12.5px] text-fg outline-none transition-colors placeholder:text-fg-subtle focus:border-accent'

export function Select({
  value, onChange, options, className, ariaLabel,
}: {
  value: string
  onChange: (v: string) => void
  options: { value: string; label: string }[]
  className?: string
  ariaLabel?: string
}) {
  return (
    <select
      aria-label={ariaLabel}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      className={cn(
        'h-8 rounded-lg border border-border bg-bg px-2 text-[12.5px] text-fg outline-none focus:border-accent',
        className,
      )}
    >
      {options.map((o) => (
        <option key={o.value} value={o.value}>{o.label}</option>
      ))}
    </select>
  )
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="mb-3 block">
      <span className="mb-1 block text-[11.5px] font-semibold text-fg-muted">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-[10.5px] text-fg-subtle">{hint}</span>}
    </label>
  )
}

export function Toggle({ checked, onChange, disabled }: { checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      disabled={disabled}
      onClick={(e) => {
        e.stopPropagation()
        onChange(!checked)
      }}
      className={cn(
        'relative inline-flex h-[18px] w-8 flex-none items-center rounded-full transition-colors',
        checked ? 'bg-ok' : 'bg-panel-2 ring-1 ring-inset ring-border',
        disabled && 'opacity-40 cursor-not-allowed',
      )}
    >
      <span className={cn('inline-block h-3 w-3 transform rounded-full bg-white transition-transform', checked ? 'translate-x-[15px]' : 'translate-x-[3px]')} />
    </button>
  )
}

/* ---------- stat card ---------- */
export function StatCard({ label, value, sub, icon, onClick, valueClass }: {
  label: string; value: ReactNode; sub?: ReactNode; icon?: ReactNode; onClick?: () => void; valueClass?: string
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        'group flex flex-col rounded-xl border border-border bg-panel p-3.5 text-left transition-colors',
        onClick ? 'hover:border-accent cursor-pointer' : 'cursor-default',
      )}
    >
      <span className="flex items-center gap-2 text-[11.5px] font-semibold text-fg-muted">
        {icon && <span className="flex h-6 w-6 items-center justify-center rounded-md bg-panel-2 text-fg-muted">{icon}</span>}
        {label}
      </span>
      <span className={cn('mt-2 font-mono text-[22px] font-semibold leading-none tracking-tight text-fg', valueClass)}>{value}</span>
      {sub && <span className="mt-1.5 text-[11px] text-fg-subtle">{sub}</span>}
    </button>
  )
}

/* ---------- progress ---------- */
export function Progress({ value, className, tone }: { value: number; className?: string; tone?: 'accent' | 'ok' | 'warn' | 'err' }) {
  const color = tone === 'ok' ? 'bg-ok' : tone === 'warn' ? 'bg-warn' : tone === 'err' ? 'bg-err' : 'bg-accent'
  return (
    <div className={cn('h-1.5 w-full overflow-hidden rounded-full bg-panel-2', className)}>
      <div className={cn('h-full rounded-full transition-all duration-300', color)} style={{ width: `${Math.max(0, Math.min(100, value))}%` }} />
    </div>
  )
}

/* ---------- key/value ---------- */
export function KV({ rows, className }: { rows: { k: string; v: ReactNode; mono?: boolean }[]; className?: string }) {
  return (
    <dl className={cn('grid grid-cols-[minmax(0,112px)_minmax(0,1fr)] gap-x-2.5 gap-y-1.5 text-[12.5px]', className)}>
      {rows.map((r, i) => (
        <div key={i} className="contents">
          <dt className="min-w-0 text-fg-subtle">{r.k}</dt>
          <dd className={cn('min-w-0 break-words text-fg', r.mono && 'font-mono text-[11.5px]')}>{r.v}</dd>
        </div>
      ))}
    </dl>
  )
}

/* ---------- modal ---------- */
export function Modal({ open, onClose, title, children, footer, wide }: {
  open: boolean; onClose: () => void; title: string; children: ReactNode; footer?: ReactNode; wide?: boolean
}) {
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  if (!open) return null
  return (
    <div
      className="fixed inset-0 z-[100] grid place-items-center bg-black/60 p-5 anim-fade"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <div className={cn('flex max-h-[84vh] w-full flex-col overflow-hidden rounded-xl border border-border bg-panel shadow-2xl', wide ? 'max-w-2xl' : 'max-w-lg')}>
        <div className="flex items-center justify-between border-b border-border px-4 py-3">
          <h3 className="text-[14px] font-bold">{title}</h3>
          <button onClick={onClose} className="rounded-md p-1 text-fg-subtle hover:bg-panel-2 hover:text-fg"><X size={16} /></button>
        </div>
        <div className="overflow-y-auto px-4 py-4">{children}</div>
        {footer && <div className="flex justify-end gap-2 border-t border-border px-4 py-3">{footer}</div>}
      </div>
    </div>
  )
}

/* ---------- drawer (slide-over) ---------- */
export function Drawer({ open, onClose, title, children, width = '540px', footer }: {
  open: boolean; onClose: () => void; title: ReactNode; children: ReactNode; width?: string; footer?: ReactNode
}) {
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  if (!open) return null
  return (
    <div className="fixed inset-0 z-[90] bg-black/45 anim-fade" onClick={(e) => { if (e.target === e.currentTarget) onClose() }}>
      <aside className="absolute right-0 top-0 flex h-full flex-col border-l border-border bg-panel shadow-2xl anim-slide" style={{ width: `min(${width}, 94vw)` }}>
        <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
          <div className="min-w-0">{title}</div>
          <button onClick={onClose} className="flex-none rounded-md p-1 text-fg-subtle hover:bg-panel-2 hover:text-fg"><X size={16} /></button>
        </div>
        <div className="flex-1 overflow-y-auto p-4">{children}</div>
        {footer && <div className="border-t border-border px-4 py-3">{footer}</div>}
      </aside>
    </div>
  )
}

/* ---------- tabs ---------- */
export function Tabs({ tabs, active, onChange, className }: {
  tabs: { id: string; label: string; count?: number }[]
  active: string
  onChange: (id: string) => void
  className?: string
}) {
  return (
    <div className={cn('flex gap-0.5 overflow-x-auto border-b border-border', className)}>
      {tabs.map((t) => (
        <button
          key={t.id}
          onClick={() => onChange(t.id)}
          className={cn(
            '-mb-px whitespace-nowrap border-b-2 px-3 py-2 text-[12.5px] font-semibold transition-colors',
            active === t.id ? 'border-accent text-accent' : 'border-transparent text-fg-muted hover:text-fg',
          )}
        >
          {t.label}
          {typeof t.count === 'number' && <span className="ml-1.5 rounded-full bg-panel-2 px-1.5 py-px text-[10.5px] text-fg-subtle">{t.count}</span>}
        </button>
      ))}
    </div>
  )
}

/* ---------- log console ---------- */
export function LogConsole({ lines, className, title }: {
  lines: { t: string; level: 'info' | 'ok' | 'warn' | 'err' }[]
  className?: string
  title?: string
}) {
  const levelColor = { info: 'text-fg-muted', ok: 'text-ok', warn: 'text-warn', err: 'text-err' }
  return (
    <div className={cn('overflow-hidden rounded-lg border border-border bg-bg', className)}>
      {title && <div className="border-b border-border px-3 py-1.5 font-mono text-[10.5px] uppercase tracking-widest text-fg-subtle">{title}</div>}
      <div className="max-h-56 overflow-y-auto p-3 font-mono text-[11px] leading-relaxed">
        {lines.length === 0 && <span className="text-fg-subtle">Waiting for output…</span>}
        {lines.map((l, i) => (
          <div key={i} className={levelColor[l.level]}>
            <span className="select-none pr-2 text-fg-subtle">{String(i + 1).padStart(2, '0')}</span>
            {l.t}
          </div>
        ))}
      </div>
    </div>
  )
}

/* ---------- empty state ---------- */
export function EmptyState({ title, sub, icon }: { title: string; sub?: string; icon?: ReactNode }) {
  return (
    <div className="py-10 text-center">
      {icon && <div className="mx-auto mb-2.5 flex h-10 w-10 items-center justify-center rounded-xl bg-panel-2 text-fg-subtle">{icon}</div>}
      <div className="text-[13px] font-semibold text-fg-muted">{title}</div>
      {sub && <div className="mt-1 text-[11.5px] text-fg-subtle">{sub}</div>}
    </div>
  )
}

/* ---------- copy button ---------- */
export function CopyBtn({ text, label }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <button
      type="button"
      onClick={async () => {
        const ok = await copyText(text)
        if (ok) {
          setCopied(true)
          setTimeout(() => setCopied(false), 1500)
        }
      }}
      className="inline-flex items-center gap-1 rounded-md border border-border px-1.5 py-0.5 text-[10.5px] font-semibold text-fg-subtle hover:text-fg"
      title="Copy to clipboard"
    >
      {copied ? <Check size={11} className="text-ok" /> : <Copy size={11} />}
      {label ?? (copied ? 'Copied' : 'Copy')}
    </button>
  )
}

/* ---------- json viewer ---------- */
export function JsonView({ value, className = 'max-h-72', wrap = false }: { value: unknown; className?: string; wrap?: boolean }) {
  const raw = JSON.stringify(value, null, 2)
  const html = raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"([^"\\]*(?:\\.[^"\\]*)*)"(\s*:)?/g, (_m, str: string, colon?: string) =>
      colon ? `<span class="text-[color:var(--info)]">"${str}"</span>${colon}` : `<span class="text-[color:var(--ok)]">"${str}"</span>`,
    )
    .replace(/\b(true|false|null)\b/g, '<span class="text-[#c084fc]">$1</span>')
    .replace(/\b(-?\d+(?:\.\d+)?)\b/g, '<span class="text-[color:var(--warn)]">$1</span>')
  return <pre className={cn('overflow-auto rounded-lg border border-border bg-bg p-3 font-mono text-[11px] leading-relaxed', wrap && 'whitespace-pre-wrap break-all', className)} dangerouslySetInnerHTML={{ __html: html }} />
}

/* ---------- misc ---------- */
export function PageHead({ title, sub, actions, back }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode; back?: ReactNode }) {
  return (
    <div className="mb-4 flex items-start justify-between gap-4">
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          {back}
          <h1 className="truncate text-[18px] font-bold tracking-tight">{title}</h1>
        </div>
        {sub && <p className="mt-0.5 text-[12px] text-fg-muted">{sub}</p>}
      </div>
      {actions && <div className="flex flex-none items-center gap-2">{actions}</div>}
    </div>
  )
}

export function SectionTitle({ children, right }: { children: ReactNode; right?: ReactNode }) {
  return (
    <div className="mb-2 flex items-center justify-between gap-2">
      <h3 className="text-[11px] font-bold uppercase tracking-[0.08em] text-fg-subtle">{children}</h3>
      {right}
    </div>
  )
}

export function Avatar({ name, className }: { name: string; className?: string }) {
  const initials = name.split(/[\s.]+/).filter(Boolean).map((p) => p[0]).slice(0, 2).join('').toUpperCase()
  return (
    <span className={cn('flex h-7 w-7 flex-none items-center justify-center rounded-full bg-accent text-[10.5px] font-bold text-accent-contrast', className)}>{initials}</span>
  )
}

export function MonoBadge({ children }: { children: ReactNode }) {
  return <span className="rounded border border-border bg-panel-2 px-1.5 py-px font-mono text-[10.5px] text-fg-muted">{children}</span>
}

export function riskTone(v: number): string {
  return v >= 70 ? 'bg-err' : v >= 40 ? 'bg-warn' : 'bg-ok'
}

export function RiskBar({ v, width = 'w-14' }: { v: number; width?: string }) {
  return (
    <span className="flex items-center gap-2">
      <span className={cn('h-1.5 overflow-hidden rounded-full bg-panel-2', width)}>
        <span className={cn('block h-full rounded-full', riskTone(v))} style={{ width: `${Math.min(100, Math.max(2, v))}%` }} />
      </span>
      <span className="font-mono text-[11.5px] text-fg">{v}</span>
    </span>
  )
}

export function MiniGauge({ label, v }: { label: string; v: number }) {
  const tone = v >= 85 ? 'bg-err' : v >= 65 ? 'bg-warn' : 'bg-info'
  return (
    <span className="flex items-center gap-1.5 font-mono text-[10.5px] text-fg-subtle" title={`${label}: ${v}%`}>
      <span className={cn('h-1 w-8 overflow-hidden rounded-full bg-panel-2')}>
        <span className={cn('block h-full rounded-full', tone)} style={{ width: `${v}%` }} />
      </span>
      {label} {v}%
    </span>
  )
}
