# Authentication and authorization

## Login: GitHub OAuth with state and PKCE

```mermaid
sequenceDiagram
    participant B as Browser
    participant C as Cerberus API
    participant G as GitHub
    B->>C: GET /auth/github/login
    C->>C: state, verifier = random; challenge = S256(verifier)
    C->>B: 302 github.com/login/oauth/authorize?state&code_challenge<br/>Set-Cookie cerberus_oauth=state.verifier (10 min, HttpOnly, Path=/auth/github)
    B->>G: consent
    G->>B: 302 /auth/github/callback?code&state
    B->>C: GET /auth/github/callback (+ cerberus_oauth cookie)
    C->>C: constant-time compare state with cookie
    C->>G: POST /login/oauth/access_token (code, code_verifier, client secret)
    G->>C: user access token
    C->>G: GET /user, GET /user/installations
    C->>C: upsert user; add membership (member) for each org whose<br/>GitHub App installation the user can see
    C->>B: 302 / + Set-Cookie __Host-cerberus_session (new ID)
```

A forged callback fails the state check (it cannot read the HttpOnly state
cookie), and an intercepted `code` is useless without the verifier.

Configuration (`AUTH_MODE=github`): `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`
from the GitHub App's "user authorization" settings, and `PUBLIC_URL`; the
callback URL is `$PUBLIC_URL/auth/github/callback`. `AUTH_MODE=none` makes
every request the owner of the default org and is for local development only;
the API logs a warning at startup.

## Sessions and API keys

See [ADR 0003](adr/0003-sessions-not-jwt.md). The middleware
(`internal/auth`) accepts either:

- `Authorization: Bearer cerb_...`: looked up by SHA-256 hash, so comparison
  is by hash equality in an index, not a timing-sensitive string compare.
  Revoked or expired keys get 401. `last_used_at` is updated.
- The session cookie: idle and absolute timeouts are checked on every
  request; activity is recorded at most once a minute.

A session with no org membership gets 403 and the UI explains how to install
the App.

## Roles and scopes

| Role | Can |
|---|---|
| viewer | read everything in the org |
| member | + triage findings, start scans |
| admin | + repository settings, rules, notifications, API keys, audit log, add/remove repositories |
| owner | everything (also the `AUTH_MODE=none` principal) |

API keys have scopes instead: `read`, `write` (member-level actions) and
`admin` (admin-level). Handlers call `auth.Require(ctx, role, scope)`.

## CSRF

Cookie-authenticated `POST/PUT/PATCH/DELETE` without `X-Requested-By` are
rejected with 403 (`/auth/logout` included). Bearer requests are exempt
because browsers never attach them automatically.

## Audit log

Every mutation through the dashboard API writes `audit_log` (actor or API
key, action, target, JSON metadata, IP, request ID): triage (single and
bulk), API key create/revoke, rule toggles, repository settings and
notification settings. Admins read it at `/v1/audit` and in the UI.
