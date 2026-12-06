# Auth concepts (step 142 reading notes)

| | Server sessions | JWT access tokens |
|---|---|---|
| Where state lives | Server (DB/Redis), cookie holds a random ID | In the signed token itself |
| Revocation | Delete the session row: instant | Hard: wait for expiry or keep a deny-list |
| Size per request | Small cookie | Larger header |
| Good for | Browser dashboards | Service-to-service, short-lived API access |

**Cerberus plan:** the React dashboard uses an **HttpOnly, Secure, SameSite=Lax session cookie** backed by Postgres (instant logout and revocation). The CLI and CI use **API keys**, stored hashed and shown once. Sign-in uses **GitHub OAuth**.

## OAuth 2.0 authorization-code flow (with PKCE)

```mermaid
sequenceDiagram
    participant B as Browser
    participant C as Cerberus API
    participant G as GitHub
    B->>C: GET /auth/login
    C->>B: 302 to GitHub /authorize?client_id&redirect_uri&state&code_challenge
    B->>G: User signs in and approves
    G->>B: 302 to /auth/callback?code&state
    B->>C: GET /auth/callback?code&state
    C->>C: Check state matches the cookie (CSRF defence)
    C->>G: POST /access_token (code + client_secret + code_verifier)
    G->>C: access_token
    C->>G: GET /user (who is this?)
    C->>B: Set-Cookie session=...; 302 to dashboard
```

Key points: `state` prevents CSRF on the callback; PKCE stops a stolen `code` being redeemed; the GitHub token never reaches the browser.
