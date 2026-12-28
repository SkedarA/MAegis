#!/usr/bin/env bash
# Restore only into a new disconnected container. Never accepts a database URL.
set -euo pipefail
dump="${1:?Provide a trusted dump path}"
expected="$(cut -d' ' -f1 < "$dump.sha256")"
actual="$(sha256sum < "$dump" | cut -d' ' -f1)"
[[ "$expected" == "$actual" ]] || { echo "Backup checksum mismatch" >&2; exit 1; }

container="$(docker run --rm --detach --network none --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_PASSWORD="$(openssl rand -hex 32)" postgres:17-alpine)"
trap 'docker stop "$container" > /dev/null' EXIT
for attempt in {1..60}; do
  if docker exec "$container" pg_isready -h 127.0.0.1 -U postgres -q; then break; fi
  sleep 1
done
docker exec -i "$container" pg_restore --exit-on-error --single-transaction \
  --no-owner --no-privileges -U postgres -d postgres < "$dump"
docker exec -i "$container" psql -X -U postgres -d postgres -v ON_ERROR_STOP=1 <<'SQL'
SELECT version_num FROM alembic_version;
SELECT (SELECT count(*) FROM projects) AS projects,
       (SELECT count(*) FROM investigations) AS investigations,
       (SELECT count(*) FROM incidents) AS findings,
       (SELECT count(*) FROM evidence_items) AS evidence,
       (SELECT count(*) FROM score_snapshots) AS snapshots,
       (SELECT count(*) FROM audit_events) AS events;
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM score_snapshots s
    CROSS JOIN LATERAL json_array_elements_text(s.data->'evidence_ids') AS refs(id)
    LEFT JOIN evidence_items e ON e.id=refs.id AND e.incident_id=s.incident_id
    WHERE e.id IS NULL
  ) THEN RAISE EXCEPTION 'Missing evidence in a score snapshot'; END IF;
  IF EXISTS (
    SELECT 1 FROM investigation_findings l JOIN investigations c ON c.id=l.investigation_id
    JOIN incidents i ON i.id=l.incident_id JOIN protected_brands b ON b.id=i.brand_id
    WHERE c.tenant_id<>i.tenant_id OR c.project_id<>b.project_id OR l.active<>(c.status='open')
  ) THEN RAISE EXCEPTION 'Inconsistent investigation membership'; END IF;
END $$;
SQL
