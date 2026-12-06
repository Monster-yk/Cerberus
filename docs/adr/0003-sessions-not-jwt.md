# ADR 0003: Server-side sessions for the dashboard, hashed API keys for automation

Status: Accepted

## Context

The dashboard needs browser login (GitHub OAuth), and the CLI and CI need
non-interactive credentials. Security review must be able to cut off a stolen
credential at once.

## Decision

- **Browser:** a random 256-bit session ID in a `__Host-cerberus_session`
  cookie (`HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`). Postgres stores
  only `sha256(id)` in `sessions`, with the user, active org, `last_seen_at`
  and `expires_at`. Idle timeout 12 h, absolute lifetime 7 days, both
  configurable. Every login issues a new ID and deletes the old one.
- **Automation:** API keys `cerb_` + 240 random bits. Shown once; the database
  keeps `sha256(key)`, a short display prefix, scopes (`read`, `write`,
  `admin`), optional expiry and revocation time.
- **CSRF:** `SameSite=Lax` plus a required `X-Requested-By` header on
  cookie-authenticated requests that change state. Cross-site forms cannot
  set custom headers, and CORS only allows listed origins to send it.

## Consequences

- Logout and revocation are instant (delete or mark the row), unlike JWTs.
- One indexed lookup per request; acceptable at our scale and cheaper than
  JWT deny-lists.
- A database dump does not reveal usable sessions or keys.
- Plain-http development needs `SESSION_INSECURE=true` (drops `Secure` and
  the `__Host-` prefix); config validation refuses a non-https `PUBLIC_URL`
  otherwise.
