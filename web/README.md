# Cerberus dashboard (`web/`)

React 19 + TypeScript (strict) + Vite, Tailwind CSS 4, React Router,
TanStack Query/Table/Virtual, Recharts, React Flow, react-hook-form + zod.

```sh
npm ci
npm run dev        # http://localhost:5173, proxies /v1 and /auth to :8080
npm test           # Vitest + Testing Library + MSW (no backend needed)
npm run build      # web/dist, embedded into the Go api binary
npm run gen:api    # regenerate src/api/schema.d.ts from ../api/openapi.yaml
npm run e2e        # Playwright against a running stack (see the CI e2e job)
```

## Layout

Feature folders. Everything a page needs lives next to it; only truly shared
code sits outside `features/`.

```
src/
  api/         client.ts (fetch wrapper, ApiError, types) + generated schema.d.ts
  components/  shared UI primitives (buttons, badges, cards, states)
  layout/      app shell: sidebar, org switcher, theme
  lib/         pure helpers (formatting, theme)
  features/
    auth/      login page, route guard, useMe/roles
    dashboard/ KPIs and trend chart
    repos/     repositories table, repository settings
    scans/     history, live progress (SSE), dependencies and graph
    findings/  list with URL filters, bulk triage, detail and triage form
    rules/     rule catalogue with per-repository toggles
    admin/     notifications, API keys, audit log
  test/        MSW handlers, fixtures, render helpers
e2e/           Playwright specs and seed SQL
```

Conventions:

- API types come only from `schema.d.ts`; changing `openapi.yaml` and
  regenerating makes TypeScript point at every broken call site (CI checks
  the file is up to date).
- Server state lives in TanStack Query; filters that should be shareable live
  in the URL (`useSearchParams`), not component state.
- Untrusted text (titles, file names, snippets) is rendered as React text.
  There is no `dangerouslySetInnerHTML` anywhere; keep it that way.
- Mutations send `X-Requested-By: cerberus` (the CSRF guard); `api/client.ts`
  does it for you.
