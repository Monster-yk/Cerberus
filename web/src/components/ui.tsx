import { Component, type ButtonHTMLAttributes, type ErrorInfo, type ReactNode } from 'react'
import type { Severity, TriageStatus } from '@/api/client'
import { label } from '@/lib/format'

const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(' ')
export { cx }

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & { variant?: 'primary' | 'secondary' | 'danger' | 'ghost' }

export function Button({ variant = 'secondary', className, ...rest }: ButtonProps) {
  const styles: Record<NonNullable<ButtonProps['variant']>, string> = {
    primary: 'bg-indigo-600 text-white hover:bg-indigo-500 disabled:bg-indigo-300',
    secondary:
      'border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:hover:bg-slate-800',
    danger: 'bg-red-600 text-white hover:bg-red-500 disabled:bg-red-300',
    ghost: 'text-slate-700 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800',
  }
  return (
    <button
      type="button"
      className={cx('inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium disabled:cursor-not-allowed', styles[variant], className)}
      {...rest}
    />
  )
}

const sevStyle: Record<Severity, string> = {
  critical: 'bg-red-700 text-white',
  high: 'bg-orange-600 text-white',
  medium: 'bg-amber-300 text-amber-950',
  low: 'bg-slate-200 text-slate-800 dark:bg-slate-700 dark:text-slate-100',
  info: 'bg-sky-100 text-sky-900 dark:bg-sky-900 dark:text-sky-100',
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={cx('inline-block rounded px-1.5 py-0.5 text-xs font-semibold uppercase', sevStyle[severity])}>{severity}</span>
}

const statusStyle: Record<string, string> = {
  open: 'text-red-700 dark:text-red-300',
  acknowledged: 'text-amber-700 dark:text-amber-300',
  false_positive: 'text-slate-500',
  wont_fix: 'text-slate-500',
  fixed: 'text-green-700 dark:text-green-400',
  queued: 'text-slate-600 dark:text-slate-300',
  running: 'text-indigo-700 dark:text-indigo-300',
  succeeded: 'text-green-700 dark:text-green-400',
  failed: 'text-red-700 dark:text-red-300',
  cancelled: 'text-slate-500',
}

export function StatusBadge({ status }: { status: TriageStatus | string }) {
  return (
    <span className={cx('inline-flex items-center gap-1 text-sm font-medium capitalize', statusStyle[status] ?? '')}>
      <span aria-hidden className="inline-block size-2 rounded-full bg-current" />
      {label(status)}
    </span>
  )
}

export function RiskBadge({ score }: { score: number }) {
  const tone = score >= 75 ? 'bg-red-700 text-white' : score >= 40 ? 'bg-orange-500 text-white' : score > 0 ? 'bg-amber-200 text-amber-950' : 'bg-green-100 text-green-900'
  return (
    <span title="Risk score (placeholder until Phase 8)" className={cx('inline-block min-w-10 rounded-full px-2 py-0.5 text-center text-xs font-bold', tone)}>
      {score}
    </span>
  )
}

export function Card({ title, children, className }: { title?: string; children: ReactNode; className?: string }) {
  return (
    <section className={cx('rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900', className)}>
      {title && <h2 className="mb-3 text-sm font-semibold text-slate-600 dark:text-slate-300">{title}</h2>}
      {children}
    </section>
  )
}

export function Skeleton({ rows = 5 }: { rows?: number }) {
  return (
    <div role="status" aria-label="Loading" className="animate-pulse space-y-2">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="h-6 rounded bg-slate-200 dark:bg-slate-800" />
      ))}
    </div>
  )
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="rounded-lg border border-dashed border-slate-300 p-8 text-center dark:border-slate-700">
      <p className="font-medium">{title}</p>
      {children && <div className="mt-1 text-sm text-slate-500">{children}</div>}
    </div>
  )
}

export function ErrorMessage({ error }: { error: unknown }) {
  const msg = error instanceof Error ? error.message : 'Something went wrong.'
  return (
    <div role="alert" className="rounded-md border border-red-300 bg-red-50 p-3 text-sm text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200">
      {msg}
    </div>
  )
}

export function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
      <h1 className="text-xl font-semibold">{title}</h1>
      <div className="flex flex-wrap items-center gap-2">{children}</div>
    </div>
  )
}

type EBState = { error: Error | null }

/** ErrorBoundary keeps one broken page from blanking the whole app. */
export class ErrorBoundary extends Component<{ children: ReactNode }, EBState> {
  override state: EBState = { error: null }

  static getDerivedStateFromError(error: Error): EBState {
    return { error }
  }

  override componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('UI error', error, info.componentStack)
  }

  override render() {
    if (this.state.error) {
      return (
        <div className="p-6">
          <ErrorMessage error={this.state.error} />
          <Button className="mt-3" onClick={() => this.setState({ error: null })}>
            Try again
          </Button>
        </div>
      )
    }
    return this.props.children
  }
}

export const inputClass =
  'rounded-md border border-slate-300 bg-white px-2 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-900'
