#!/usr/bin/env bash
set -euo pipefail
umask 077

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
backup_dir="${1:-$repo_dir/backups}"
mkdir -p "$backup_dir"
backup_dir="$(cd "$backup_dir" && pwd)"
cd "$repo_dir"

archive="$(mktemp -d "$backup_dir/maegis-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")"
stack=(docker compose --env-file .env.production -f deploy/compose.production.yml)
"${stack[@]}" exec -T postgres \
  sh -c 'pg_dump --format=custom --no-owner --no-privileges --username "$POSTGRES_USER" "$POSTGRES_DB"' \
  > "$archive/database.partial"
"${stack[@]}" exec -T postgres pg_restore --list < "$archive/database.partial" > /dev/null

cd "$archive"
mv database.partial database.dump
sha256sum database.dump > database.dump.sha256
sha256sum --check --status database.dump.sha256
printf '%s\n' "$archive/database.dump"
