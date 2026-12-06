# Schema v1 (ERD)

```mermaid
erDiagram
  ORGS ||--o{ MEMBERSHIPS : has
  USERS ||--o{ MEMBERSHIPS : joins
  ORGS ||--o{ REPOSITORIES : owns
  REPOSITORIES ||--o{ SCANS : has
  SCANS ||--o{ FINDINGS : produces
  REPOSITORIES ||--o{ FINDINGS : "has (denormalised)"

  ORGS {
    uuid id PK
    text slug UK
    text name
    timestamptz created_at
    timestamptz updated_at
  }
  USERS {
    uuid id PK
    text email UK
    text name
    timestamptz created_at
    timestamptz updated_at
  }
  MEMBERSHIPS {
    uuid org_id PK,FK
    uuid user_id PK,FK
    text role "owner|admin|member|viewer"
    timestamptz created_at
  }
  REPOSITORIES {
    uuid id PK
    uuid org_id FK
    text full_name "unique per org"
    text url
    text default_branch
    timestamptz created_at
    timestamptz updated_at
  }
  SCANS {
    uuid id PK
    uuid org_id FK
    uuid repository_id FK
    text commit_sha
    text status "queued|running|succeeded|failed|cancelled"
    text trigger
    text idempotency_key "unique per org"
    timestamptz started_at
    timestamptz finished_at
    timestamptz created_at
    timestamptz updated_at
  }
  FINDINGS {
    uuid id PK
    uuid org_id FK
    uuid scan_id FK
    uuid repository_id FK
    text scanner
    text rule_id
    text severity
    text title
    text file_path
    int line
    text fingerprint "unique per scan"
    text status
    timestamptz created_at
    timestamptz updated_at
  }
```

## Design decisions

- **UUID primary keys** (`gen_random_uuid()`): IDs don't leak row counts and are safe to merge across tenants and environments.
- **`timestamptz` everywhere**, never `timestamp`, to avoid timezone bugs.
- **`org_id` on every tenant-owned table**, including `scans` and `findings`, even though it's reachable through joins. This makes tenant filters cheap and lets Row-Level Security policies (Phase 8) be one line per table.
- **CHECK constraints for enums** (status, severity, role) instead of Postgres `ENUM` types: they're easier to change in a migration.
- **`findings.fingerprint`** is a stable hash of (rule, file, normalised match), so the same issue can be tracked across scans. It's unique per scan; across scans it's indexed per repository for "new vs existing" diffs.
- **`scans.idempotency_key`** is unique per org, so a retried `POST /v1/scans` creates one row (step 136).
- **`ON DELETE CASCADE`** from org downwards: deleting a tenant removes all of its data.
