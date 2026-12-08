#!/usr/bin/env bash
# Back up the Cerberus database to a compressed, timestamped custom-format dump.
#   DATABASE_URL=postgres://... scripts/backup.sh [out-dir]
# Keeps the newest $KEEP dumps (default 14). Verify with scripts/restore.sh
# against a scratch database regularly: an untested backup is a hope.
set -euo pipefail
: "${DATABASE_URL:?set DATABASE_URL}"
out="${1:-./backups}"
keep="${KEEP:-14}"
mkdir -p "$out"
umask 077 # dumps contain findings and hashed credentials
file="$out/cerberus-$(date -u +%Y%m%dT%H%M%SZ).dump"
pg_dump --format=custom --compress=9 --no-owner --no-privileges --file="$file.partial" "$DATABASE_URL"
mv "$file.partial" "$file"
sha256sum "$file" > "$file.sha256"
pg_restore --list "$file" > /dev/null # the archive is readable
echo "backup: $file ($(du -h "$file" | cut -f1))"
ls -1t "$out"/cerberus-*.dump 2>/dev/null | tail -n +"$((keep + 1))" | while read -r old; do
  rm -f -- "$old" "$old.sha256"
done
