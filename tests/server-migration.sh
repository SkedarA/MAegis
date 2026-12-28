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
sh deploy/server.sh create --no-build api
# Create a disposable desktop workspace with a real migrated schema.
docker tag maegis-server-monitor:local maegis-monitor:local
docker run --rm -i --network none -v maegis-desktop_workspace:/data -v maegis-desktop_trademarks:/osim \
  -e MAEGIS_DATABASE_URL=sqlite:////data/workspace.sqlite maegis-monitor:local sh -ec 'alembic upgrade head && python -' <<'PY'
from app.database import SessionLocal
from app.models import Project, Organization, ProtectedBrand
from pathlib import Path
with SessionLocal() as db:
    db.add(Organization(id="maegis-desktop", name="Test"))
    db.commit()
    db.add(Project(id="fixture", tenant_id="maegis-desktop", name="Test", status="paused"))
    db.add(ProtectedBrand(tenant_id="maegis-desktop", project_id="fixture", name="Example", canonical_name="example", monitoring_enabled=False))
    db.commit()
Path("/osim/catalog.json").write_text('{"sources": {}, "checked": "fixture"}')
PY
python3 deploy/transfer.py export backups/test.zip
python3 deploy/transfer.py restore backups/test.zip
if python3 deploy/transfer.py restore backups/test.zip; then exit 1; fi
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
assert.equal(data.projects[0].name,"Test");
JS
sh deploy/server.sh exec -T api python -c "from app.osim import search; assert search('example')['checked']=='fixture'"
