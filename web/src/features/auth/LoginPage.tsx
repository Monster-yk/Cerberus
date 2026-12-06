import { Navigate, useSearchParams } from 'react-router-dom'
import { useMe } from './useMe'

export default function LoginPage() {
  const me = useMe()
  const [params] = useSearchParams()
  if (me.data) return <Navigate to="/" replace />
  const noOrg = params.get('reason') === 'no-org'
  return (
    <main className="grid min-h-screen place-items-center p-4">
      <div className="w-full max-w-sm rounded-xl border border-slate-200 p-8 text-center shadow-sm dark:border-slate-800">
        <img src="/favicon.svg" alt="" className="mx-auto mb-4 size-12" />
        <h1 className="mb-1 text-2xl font-semibold">Cerberus</h1>
        <p className="mb-6 text-sm text-slate-500">Security findings for your pull requests.</p>
        {noOrg && (
          <p role="alert" className="mb-4 text-sm text-amber-700 dark:text-amber-300">
            Your account has no organization yet. Install the Cerberus GitHub App on an account, then sign in again.
          </p>
        )}
        {/* A plain link: the OAuth flow is a full-page redirect. */}
        <a
          href="/auth/github/login"
          className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2.5 font-medium text-white hover:bg-slate-700 dark:bg-white dark:text-slate-900 dark:hover:bg-slate-200"
        >
          <svg aria-hidden viewBox="0 0 16 16" className="size-5 fill-current">
            <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z" />
          </svg>
          Sign in with GitHub
        </a>
      </div>
    </main>
  )
}
