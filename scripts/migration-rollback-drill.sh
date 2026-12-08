#!/usr/bin/env bash
# Practise a rollback on a scratch database: apply all migrations, roll the
# newest back, and re-apply it. Every Down section must work.
#   SCRATCH_URL=postgres://.../cerberus_drill scripts/migration-rollback-drill.sh
set -euo pipefail
: "${SCRATCH_URL:?set SCRATCH_URL (a throwaway database)}"
export DATABASE_URL="$SCRATCH_URL"
go run ./cmd/migrate up
go run ./cmd/migrate down
go run ./cmd/migrate up
echo "rollback drill OK"
