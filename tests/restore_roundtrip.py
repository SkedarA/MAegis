"""Run with PostgreSQL client tools and a dedicated local MAEGIS_TEST_DATABASE_URL."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from uuid import uuid4

import psycopg
from psycopg import sql
from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services/api"))


def create_fixture(url):
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from app.models import BackgroundJob, Incident, Candidate
    from app.findings import apply_score
    from app.scoring import score_signals
    from app.project_routes import CreateProject, create_project
    from app.investigations import Change, OpenCase, change, open_investigation
    from app.security import Principal
    from app.worker import add_evidence

    db_engine = create_engine(url)
    config = Config(str(ROOT / "services/api/alembic.ini"))
    with db_engine.begin() as conn:
        config.attributes["connection"] = conn
        command.upgrade(config, "head")
    owner = Principal("fixture", "owner@example.test", "administrator", "owner@example.test", "Owner")
    with Session(db_engine, expire_on_commit=False) as db:
        project = create_project(CreateProject(name="Restore test", protected_name="Example",
                                 official_domains=["example.test"], confirmed=True, status="active"), db, owner)
        case = open_investigation(OpenCase(project_id=project["id"], domain="fixture.test",
                                           note="Original note"), db, owner)
        job = db.query(BackgroundJob).one()
        add_evidence(db, job, "fixture", "local", {"sample": "restore test"})
        finding = db.query(Incident).one()
        apply_score(db, finding, db.get(Candidate, finding.candidate_id), score_signals([]), "fixture")
        db.commit()
        change(case["id"], Change(action="close", body="Preserve this decision"), db, owner)
    db_engine.dispose()


def history(url):
    with psycopg.connect(url.set(drivername="postgresql").render_as_string(hide_password=False)) as conn:
        rows = {}
        for table in ("projects", "protected_brands", "investigations", "investigation_findings", "incidents",
                      "score_snapshots", "incident_notes", "audit_events", "evidence_items", "background_jobs"):
            query = sql.SQL("SELECT to_jsonb(t) FROM {} AS t ORDER BY to_jsonb(t)::text").format(sql.Identifier(table))
            rows[table] = [row[0] for row in conn.execute(query)]
        assert rows["investigations"][0]["rationale"] == "Preserve this decision"
        assert rows["evidence_items"][0]["raw_hash"]
        assert any(row["data"]["evidence_ids"] == [rows["evidence_items"][0]["id"]]
                   for row in rows["score_snapshots"])
        assert any(row["payload"].get("body") == "Original note" for row in rows["audit_events"])
        return json.dumps(rows, sort_keys=True)


def main():
    admin = make_url(os.environ["MAEGIS_TEST_DATABASE_URL"])
    if admin.host not in ("127.0.0.1", "localhost") or admin.query:
        raise ValueError("This test requires a dedicated local PostgreSQL database")
    source = admin.set(database="fixture_" + uuid4().hex)
    target = admin.set(database="restored_" + uuid4().hex)
    created = []
    with psycopg.connect(admin.set(drivername="postgresql").render_as_string(hide_password=False),
                         autocommit=True) as conn, tempfile.TemporaryDirectory() as folder:
        try:
            for db in (source, target):
                conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(db.database)))
                created.append(db.database)
            create_fixture(source)
            original = history(source)
            archive = Path(folder) / "database.dump"
            env = dict(os.environ, PGHOST=admin.host, PGPORT=str(admin.port or 5432),
                       PGUSER=admin.username, PGPASSWORD=admin.password or "")
            subprocess.run(["pg_dump", "--format=custom", "--no-owner", "--no-privileges",
                            "-f", archive, source.database], env=env, check=True)
            checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
            subprocess.run(["pg_restore", "--list", archive], env=env, check=True, stdout=subprocess.DEVNULL)
            assert checksum == hashlib.sha256(archive.read_bytes()).hexdigest()
            subprocess.run(["pg_restore", "--exit-on-error", "--single-transaction", "--no-owner",
                            "--no-privileges", "-d", target.database, archive], env=env, check=True)
            assert original == history(target)
            print("PostgreSQL restore matched all ten history tables")
        finally:
            for database in created:
                conn.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(database)))


if __name__ == "__main__":
    main()
