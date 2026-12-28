#!/usr/bin/env bash
# CI-only disposable stack. The discovery loop is never started.
set -euo pipefail
export MAEGIS_API_KEY="$(openssl rand -hex 32)"
export MAEGIS_OWNER_PASSWORD="$(openssl rand -hex 24)"
stack=(docker compose --project-name "maegis-test-$$" --env-file .env.production.example
       -f deploy/compose.production.yml -f tests/compose.fixture.yml)
trap '"${stack[@]}" down -v' EXIT
"${stack[@]}" build web api migrate discovery-worker
"${stack[@]}" up -d --wait --wait-timeout 180 web source-fixture
"${stack[@]}" run --rm --no-deps -T discovery-worker python - <<'PY'
import urllib.request
from pathlib import Path
assert any(line.split()[1] == "00000000" for line in Path("/proc/net/route").read_text().splitlines()[1:])
assert urllib.request.urlopen("http://source-fixture:8080/", timeout=5).status == 200
PY
"${stack[@]}" exec -T web node --input-type=module - <<'JS'
import assert from "node:assert/strict";
const { MAEGIS_OWNER_EMAIL: email, MAEGIS_OWNER_PASSWORD: password } = process.env;
const url = "http://127.0.0.1:3000/api/incidents";
const headers = { authorization: "Basic " + Buffer.from(email + ":" + password).toString("base64") };
assert.equal((await fetch(url)).status, 401);
const queue = await (await fetch(url, {headers})).json();
assert.equal(queue.mode, "live");
assert.equal(queue.totals.total, 0);
assert.deepEqual(queue.incidents, []);
JS
archive="$(mktemp -d)/fixture.dump"
"${stack[@]}" exec -T postgres sh -c 'pg_dump -Fc --no-owner --no-privileges -U "$POSTGRES_USER" "$POSTGRES_DB"' > "$archive"
sha256sum "$archive" > "$archive.sha256"
bash deploy/verify-backup.sh "$archive"
"${stack[@]}" stop api
"${stack[@]}" exec -T web node --input-type=module - <<'JS'
import assert from "node:assert/strict";
const { MAEGIS_OWNER_EMAIL: email, MAEGIS_OWNER_PASSWORD: password } = process.env;
const headers = { authorization: "Basic " + Buffer.from(email + ":" + password).toString("base64") };
const response = await fetch("http://127.0.0.1:3000/api/incidents", {headers});
assert.equal(response.status, 503);
assert.equal((await response.json()).mode, "unavailable");
JS
