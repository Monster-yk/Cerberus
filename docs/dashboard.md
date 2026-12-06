# Dashboard architecture

## Serving: embedded in the API binary

Decision: **embed `web/dist` with `go:embed`** (package `web`) instead of a
separate static host. One URL serves the UI and the API, so the session
cookie is same-origin (`SameSite=Lax` is enough, no CORS for the UI), there
is one artifact to deploy, and UI and API versions cannot drift. The Docker
build has a Node stage that runs `npm ci && npm run build` before `go build`.

The handler serves files from `dist/`, falls back to `index.html` for client
routes, gives content-hashed `assets/*` a one-year immutable cache, and
returns 404 JSON for unknown `/v1/*` and `/auth/*` paths. Without a built UI
(`dist/` holding only `.gitkeep`) every UI path is 404 and the API still works.

## Security headers

| Header | Value |
|---|---|
| Content-Security-Policy (UI) | `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: https://avatars.githubusercontent.com; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'` |
| Content-Security-Policy (API) | `default-src 'none'; frame-ancestors 'none'` |
| Strict-Transport-Security | `max-age=63072000; includeSubDomains` |
| X-Content-Type-Options | `nosniff` |
| X-Frame-Options | `DENY` |
| Referrer-Policy | `no-referrer` |
| Permissions-Policy | camera, microphone, geolocation, payment disabled |
| Cross-Origin-Opener-Policy | `same-origin` |

The Vite build emits no inline scripts, so `script-src 'self'` holds. React
sets `style` through the CSSOM, which `style-src 'self'` allows.

## XSS

Finding titles, file paths, messages and snippets come from scanned
repositories, so they are attacker-controlled. They are only ever rendered as
React text nodes; the code view adds line numbers without generating HTML.
Tests (Vitest and Playwright) render `<script>` and `onerror` payloads and
assert nothing executes. Alerts escape Slack mrkdwn and strip CR/LF from
email headers.

## Live progress

`GET /v1/scans/{id}/stream` is Server-Sent Events. The handler polls the
scan's status in Postgres once a second and writes an event only when it
changes, so it works on any API replica without shared state. It extends the
write deadline per event (the server's 30 s `WriteTimeout` would cut the
stream otherwise) and ends when the scan is terminal or after 30 minutes. In
React, `useScanStream` opens an `EventSource` in an effect and closes it on
unmount or when the scan ends.

## Performance

- Route-level code splitting: every page is a lazy chunk; the graph view
  (React Flow) is a separate chunk loaded on demand.
- The findings list is virtualised (TanStack Virtual), with pages of up to
  200 (API maximum 500). Only visible rows are in the DOM.
- Aggregates: the trend chart reads `finding_stats_daily`, a materialized
  view refreshed `CONCURRENTLY` every 15 minutes by the API. The overview
  KPIs query only each repository's latest default-branch scan, using
  `scans_baseline_idx` and `findings_scan_idx`.
- Build output (gzip): app shell 115 KB, findings page 14 KB, dashboard
  (Recharts) 115 KB, graph (React Flow) 80 KB.

## Accessibility

Skip link, labelled landmarks and controls, `aria-sort` on sortable headers,
`aria-pressed` on filter chips, `aria-live` for scan progress, visible focus
rings, and status shown as text as well as colour. Dark mode follows the OS
or a saved choice. The layout collapses to a single column with a menu
button on small screens (Playwright runs a Pixel 7 profile).

Not yet measured here: an axe scan and a Lighthouse run need a browser
against the running stack. Record the scores in this file when they are run.
