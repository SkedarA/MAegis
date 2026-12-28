#!/bin/bash
# Only run in an ephemeral GitHub-hosted CI environment.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || exit 1
sh deploy/server.sh init
sh deploy/server.sh config --format json | python3 -c '
import sys, json
services=json.load(sys.stdin)["services"]
assert not services["api"].get("ports")
assert services["web"]["ports"][0]["host_ip"]=="127.0.0.1"
'
sh deploy/server.sh build api web
sh deploy/server.sh up -d --wait --no-build --wait-timeout 180 web
sh deploy/server.sh exec -T web node --input-type=module - <<'JS'
import assert from "node:assert/strict";
const { MAEGIS_OWNER_EMAIL: email, MAEGIS_OWNER_PASSWORD: password } = process.env;
const headers = {authorization: "Basic " + Buffer.from(email + ":" + password).toString("base64")};
const url = "http://127.0.0.1:3000/api/projects";
assert.equal((await fetch(url)).status,401);
const response=await fetch(url,{headers});
assert.equal(response.status,200);
const data = await response.json();
assert.equal(data.monitor,true);
assert.deepEqual(data.projects, []);
assert.deepEqual(data.templates, []);
JS
sh deploy/server.sh stop
python3 deploy/transfer.py export --server backups/test.zip
if python3 deploy/transfer.py restore backups/test.zip; then exit 1; fi
# Rehearse recovery only on the disposable hosted runner.
sh deploy/server.sh down -v
sh deploy/server.sh create --no-build api
python3 deploy/transfer.py restore backups/test.zip
sh deploy/server.sh up -d --wait --no-build --wait-timeout 180 web
