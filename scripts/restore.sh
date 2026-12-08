#!/usr/bin/env bash
# Restore a dump into an EMPTY database and check it.
#   TARGET_URL=postgres://.../cerberus_restore scripts/restore.sh backups/cerberus-....dump
# Refuses to touch a database that already has tables, so it cannot
# overwrite production by accident.
set -euo pipefail
: "${TARGET_URL:?set TARGET_URL (an empty database)}"
dump="${1:?usage: restore.sh <dump>}"
if [[ -f "$dump.sha256" ]]; then sha256sum --check --quiet "$dump.sha256"; fi
tables=$(psql "$TARGET_URL" -Atc "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")
if [[ "$tables" != "0" ]]; then
  echo "refusing: target already has $tables tables" >&2
  exit 1
fi
pg_restore --no-owner --no-privileges --exit-on-error --dbname="$TARGET_URL" "$dump"
psql "$TARGET_URL" -v ON_ERROR_STOP=1 -Atc "SELECT 'migration version ' || max(version_id) FROM goose_db_version WHERE is_applied"
for t in orgs repositories scans findings; do
  echo "$t: $(psql "$TARGET_URL" -Atc "SELECT count(*) FROM $t")"
done
echo "restore OK"
