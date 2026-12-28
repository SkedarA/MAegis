"""Exercise only synthetic data in an isolated schema. Never use the application DB."""
import asyncio
import csv
import io
from datetime import timedelta
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from pathlib import Path
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, inspect, select, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app import main, worker, job_queue
from app.inbox import deliver_inbox
from app.models import utcnow, EvidenceItem
from app.config import get_settings
from app.database import get_db
from app.detection import DETECTOR_VERSION
from app.models import AnalystAccount, BackgroundJob, Candidate, Incident, Investigation, Observation, Project, ScoreSnapshot, ProtectedBrand, WorkerHeartbeat

OWNER = "owner@example.test"
KEY = "synthetic-service-key-for-integration-only"
HEADERS = {"X-API-Key": KEY, "X-User-Email": OWNER}
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def database():
    url = os.getenv("MAEGIS_TEST_DATABASE_URL")
    if url:
        engine = create_engine(url)
        assert engine.dialect.name == "postgresql"
        schema = "test_" + uuid4().hex
        with engine.begin() as conn:
            conn.execute(text(f"CREATE SCHEMA {schema}"))
        test_engine = create_engine(url, connect_args={"options": f"-csearch_path={schema}"})
    else:
        test_engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    try:
        yield test_engine
    finally:
        test_engine.dispose()
        if url:
            with engine.begin() as conn:
                conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
            engine.dispose()


def upgrade(engine):
    config = Config(str(ROOT / "alembic.ini"))
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
        command.check(config)


def seed_legacy_database(database):
    config = Config(str(ROOT / "alembic.ini"))
    with database.begin() as conn:
        config.attributes["connection"] = conn
        command.upgrade(config, "0001")
        conn.execute(text("DROP TABLE alembic_version"))
        conn.execute(text("""
            INSERT INTO protected_brands
            (id, tenant_id, name, canonical_name, official_domains, trademarks, keywords,
             permitted_variations, monitoring_enabled, created_at)
            VALUES ('original', 'test', 'Example', 'example', '["example.test"]', '[]', '[]', '[]',
                    false, CURRENT_TIMESTAMP)
        """))
        conn.execute(Candidate.__table__.insert().values(
            id="candidate", tenant_id="test", brand_id="original", domain="suspicious.test",
            unicode_domain="suspicious.test", source="fixture"
        ))
        conn.execute(text("""
            INSERT INTO incidents
            (id, tenant_id, brand_id, candidate_id, title, domain, status, severity, risk_score, confidence,
             summary, decision_rationale, detector_version, created_at, updated_at)
            VALUES ('original-case','test','original','candidate','Existing case','suspicious.test',
                    'CONFIRMED','HIGH',30,0.5,'reviewed','Keep this review','legacy',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)
        """))
        conn.execute(Observation.__table__.insert().values(
            id="observation", tenant_id="test", brand_id="original", domain="suspicious.test",
            source="fixture", raw_hash="f" * 64
        ))


def test_adopt_populated_database(database):
    seed_legacy_database(database)
    upgrade(database)
    upgrade(database)
    with Session(database) as db:
        assert db.get(ProtectedBrand, "original").monitoring_enabled is False
        assert db.scalar(text("select version_num from alembic_version")) == "0006"
        assert db.get(ProtectedBrand, "original").project.status == "paused"
        case = db.get(Incident, "original-case")
        assert case.brand_id == "original" and case.decision_rationale == "Keep this review"
        assert db.get(Observation, "observation").brand_id == case.brand_id
        assert db.scalar(select(Investigation)).rationale == "Keep this review"
        assert case.calculated_severity == "low" and case.severity_override == "high"
        assert db.scalar(select(ScoreSnapshot)).data["detector"] == "legacy"


def test_reject_incomplete_legacy_schema(database):
    with database.begin() as connection:
        connection.execute(text("create table incidents (id varchar(36) primary key)"))
    with pytest.raises(RuntimeError, match="differs"):
        upgrade(database)
    assert "incidents" in inspect(database).get_table_names()


@pytest.fixture
def client(database, monkeypatch):
    upgrade(database)
    factory = sessionmaker(database, expire_on_commit=False)
    monkeypatch.setattr(worker, "SessionLocal", factory)
    settings = get_settings()
    monkeypatch.setattr(settings, "api_key", KEY)
    monkeypatch.setattr(settings, "owner_email", OWNER)
    monkeypatch.setattr(settings, "tenant_id", "private")

    def sessions():
        with factory() as db:
            yield db

    main.app.dependency_overrides[get_db] = sessions
    try:
        with TestClient(main.app) as api:
            yield api
    finally:
        main.app.dependency_overrides.pop(get_db)


def test_private_owner(client, database):
    path = "/api/v1/analysts"
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"X-API-Key": KEY}).status_code == 403
    assert client.get(path, headers={**HEADERS, "X-User-Email": "other@example.test"}).status_code == 403
    assert client.get(path, headers={**HEADERS, "X-Tenant-ID": "other"}).status_code == 403
    assert client.post("/api/v1/brands", json={}).status_code == 401
    assert client.get(path, headers=HEADERS).json()["me"]["email"] == OWNER
    assert client.post(path, headers=HEADERS).status_code == 405
    with Session(database) as db:
        account = db.scalar(select(AnalystAccount))
        account.active = False
        db.commit()
        assert client.get(path, headers=HEADERS).status_code == 403
        account.active, account.role = True, "viewer"
        db.commit()
        assert client.get(path, headers={**HEADERS, "X-Role": "administrator"}).status_code == 403


def brand(client, name):
    response = client.post("/api/v1/brands", headers=HEADERS, json={
        "name": name, "official_domains": [name.lower() + ".test"], "legitimate_interest_confirmed": True,
    })
    assert response.status_code == 201
    return response.json()["id"]


def test_repeated_submission_and_triage_survive_enrichment(client, database):
    first, second = brand(client, "Example"), brand(client, "Second")
    client.headers.update(HEADERS)

    def submit(brand_id):
        response = client.post("/api/v1/submissions", json={"brand_id": brand_id, "value": "example-login.test"})
        assert response.status_code == 201
        return response.json()

    finding = submit(first)
    assert finding["detector_version"] == DETECTOR_VERSION
    assert submit(first)["id"] == finding["id"]
    assert submit(second)["id"] != finding["id"]
    path = "/api/v1/incidents/" + finding["id"]
    response = client.post(path + "/triage", json={
        "status": "investigating", "severity": "critical", "rationale": "Review by owner",
    })
    assert response.status_code == 200
    with Session(database) as db:
        assert db.scalar(select(func.count()).select_from(BackgroundJob)) == 2
        job = next(item for item in db.scalars(select(BackgroundJob)) if item.payload["incident_id"] == finding["id"])
        with patch.object(worker, "fetch_dns", AsyncMock(return_value={})), patch.object(
            worker, "fetch_rdap", AsyncMock(return_value={})
        ):
            asyncio.run(worker.enrich_incident(db, job))
        db.commit()
        assert db.get(Incident, finding["id"]).decision_rationale == "Review by owner"
    assert client.get(path).json()["severity"] == "critical"
    with Session(database) as db:
        worker.persist_finding(db, db.get(ProtectedBrand, first), "example-login.test", "fixture", "a" * 64,
                               {"verdicts": {"overall": {"malicious": True}}})
        db.commit()
    assert client.get(path).json()["severity"] == "critical"
    assert len(client.get(path + "/evidence").json()) == 3


def test_worker_degradation_is_visible(client, database):
    worker.update_worker_heartbeat("fixture", "degraded", last_error="controlled outage")
    status = client.get("/api/v1/runtime/worker", headers=HEADERS).json()
    assert status["fresh"] and status["status"] == "degraded"
    with Session(database) as db:
        assert db.get(WorkerHeartbeat, "discovery").instance_id == "fixture"

def test_controlled_source_success_then_outage(client, database, monkeypatch):
    class Source(BaseHTTPRequestHandler):
        available = True

        def do_GET(self):
            self.send_response(200 if self.available else 503)
            self.end_headers()
            if self.available:
                self.wfile.write(b'[{"name_value":"example-login-secure.test"}]')

    brand(client, "Example")
    client.headers.update(HEADERS)

    def connectors():
        return {row["type"]: row for row in client.get("/api/v1/connectors").json()}

    for name, row in connectors().items():
        if name != "certificate_transparency" and row["enabled"]:
            assert client.patch("/api/v1/connectors/" + row["id"], json={"enabled": False}).is_success

    with ThreadingHTTPServer(("127.0.0.1", 0), Source) as server:
        monkeypatch.setenv("NO_PROXY", "127.0.0.1")
        monkeypatch.setattr(get_settings(), "ct_search_url", f"http://127.0.0.1:{server.server_port}/")
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            asyncio.run(worker.poll_live_sources())
            before = connectors()["certificate_transparency"]
            assert before["status"] == "healthy"
            assert before["observations_seen"] == 1
            assert before["last_success_at"]
            project = client.get("/api/v1/projects").json()["projects"][0]
            assert project["check_state"] == "complete" and project["last_success_at"]
            Source.available = False
            assert client.patch(PROJECTS + "/" + project["id"], json={"action": "retry"}).is_success
            asyncio.run(worker.poll_live_sources())
            after = connectors()["certificate_transparency"]
            assert after["status"] == "degraded"
            assert after["last_success_at"] == before["last_success_at"]
            assert "503" in after["last_error"]
            failed = client.get("/api/v1/projects").json()["projects"][0]
            assert failed["check_state"] == "degraded"
            assert failed["last_success_at"] == project["last_success_at"]
            for _ in range(2):
                response = client.patch(PROJECTS + "/" + project["id"], json={"action": "retry"})
                assert response.json()["check_state"] == "queued"
            Source.available = True
            asyncio.run(worker.poll_live_sources())
            recovered = client.get(PROJECTS).json()["projects"]
            assert len(recovered) == 1 and recovered[0]["check_state"] == "complete"
            with Session(database) as db:
                assert db.scalar(select(func.count()).select_from(Observation)) == 1
        finally:
            server.shutdown()
            thread.join()

PROJECTS = "/api/v1/projects"


def project_data(name):
    return {"name": name + " portfolio", "protected_name": name,
            "official_domains": [f"{name.lower()}{n}.test" for n in range(10)],
            "keywords": ["Login", "support", "login"], "status": "active", "confirmed": True}


def test_project_lifecycle_and_templates(client, database):
    client.headers.update(HEADERS)
    payload = project_data("Alpha")
    token = str(uuid4())
    created = client.post(PROJECTS, json=dict(payload, request_id=token)).json()
    assert created["id"] == token and created["check_state"] == "queued"
    assert client.post(PROJECTS, json=dict(payload, request_id=token)).json() == created
    assert client.post(PROJECTS, json=dict(payload, request_id=token, name="Different")).status_code == 409
    assert len(client.get(PROJECTS).json()["projects"]) == 1
    assert client.post(PROJECTS, json=dict(payload, confirmed=False)).status_code == 422
    beta = client.post(PROJECTS, json=project_data("Beta")).json()
    path = PROJECTS + "/" + token
    assert client.patch(path, json={"action": "pause"}).json()["status"] == "paused"
    with Session(database) as db:
        assert db.get(ProtectedBrand, beta["brand_id"]).monitoring_enabled
        assert not db.get(ProtectedBrand, created["brand_id"]).monitoring_enabled
    payload["name"] = "New project name"
    payload["official_domains"] = ["new.test", "ALPHA1.test."]
    assert client.put(path, json=payload).json()["brand_id"] == created["brand_id"]
    assert client.patch(path, json={"action": "pin"}).is_success
    assert client.post("/api/v1/project-templates", json={
        "name": "Standard", "project_id": token, "is_default": True,
    }).is_success
    data = client.get(PROJECTS).json()
    assert data["projects"][0]["official_domains"] == ["new.test", "alpha1.test"]
    assert data["projects"][0]["protected_name"] == "Alpha"
    assert data["templates"][0]["keywords"] == ["login", "support"]
    assert "official_domains" not in data["templates"][0]
    assert client.patch(path, json={"action": "archive"}).json()["status"] == "archived"
    assert client.post("/api/v1/submissions", json={
        "brand_id": created["brand_id"], "value": "example.test"
    }).status_code == 409
    assert client.patch(path, json={"action": "restore"}).json()["status"] == "paused"
    edits = [row for row in client.get("/api/v1/audit-events").json() if row["action"] == "project.edited"]
    assert edits[0]["payload"]["added"] == ["new.test"]
    assert len(edits[0]["payload"]["removed"]) == 9


def test_scope_preview_and_shared_confirmation(client):
    client.headers.update(HEADERS)
    assert client.post(PROJECTS, json=project_data("Alpha")).is_success
    preview = client.post(PROJECTS + "/preview", json={
        "official_domains": ["ALPHA1.test.", "alpha1.test", "www.alpha1.test", "münchen.test",
                             "xn--mnchen-3ya.test", "a..b", "127.0.0.1", "https://example.test"]
    }).json()
    assert preview["domains"] == ["alpha1.test", "www.alpha1.test", "xn--mnchen-3ya.test"]
    reasons = [item["reason"] for item in preview["issues"]]
    assert reasons.count("duplicate") == 2 and reasons.count("invalid") == 3
    assert "covered by parent" in reasons
    assert len(preview["shared"]) == 2
    payload = dict(project_data("Beta"), official_domains=["www.alpha1.test"])
    assert client.post(PROJECTS, json=payload).status_code == 409
    assert client.post(PROJECTS, json=dict(payload, shared_confirmed=True)).is_success
    draft = dict(project_data("Draft"), official_domains=[], confirmed=False, status="draft")
    assert client.post(PROJECTS, json=draft).json()["check_state"] == "idle"
    assert client.post(PROJECTS, json=dict(draft, official_domains=["*.bad"])).status_code == 422


def test_queue_pagination_and_scope(client, database):
    client.headers.update(HEADERS)
    first, second = [client.post(PROJECTS, json=project_data(name)).json() for name in ("Alpha", "Beta")]
    with Session(database) as db:
        for index in range(600):
            brand_id = (first if index < 550 else second)["brand_id"]
            domain = f"case{index}.test"
            db.add(Candidate(id=str(index), brand_id=brand_id, tenant_id="private", domain=domain,
                             unicode_domain=domain, source="fixture"))
            db.add(Incident(id=str(index), tenant_id="private", candidate_id=str(index), brand_id=brand_id,
                            domain=domain, title="Example", risk_score=600-index))
        db.add(Project(id="foreign", name="Other", tenant_id="other", status="paused"))
        db.commit()
    queue = "/api/v1/queue"
    scoped = {"project_id": first["id"], "size": 100}
    page = client.get(queue, params={**scoped, "page": 6}).json()
    assert page["totals"]["total"] == 550 and page["totals"]["new"] == 550
    assert len(page["items"]) == 50 and page["items"][0]["id"] == "500"
    export = client.get(PROJECTS + "/" + first["id"] + "/export")
    assert len(list(csv.DictReader(io.StringIO(export.text)))) == 550
    assert client.get(queue, params={"view": "Unassigned"}).json()["totals"]["total"] == 600
    assert client.get(queue, params={"query": "case599."}).json()["items"][0]["project_id"] == second["id"]
    assert client.get(queue, params={**scoped, "query": "case599."}).json()["totals"]["total"] == 0
    assert client.get(queue, params={"project_id": "foreign"}).status_code == 404
    assert client.patch(PROJECTS + "/foreign", json={"action": "pin"}).status_code == 404
    assert client.patch(PROJECTS + "/" + first["id"], json={"action": "archive"}).is_success
    assert client.get(queue, params=scoped).json()["totals"]["total"] == 550
    assert client.get("/api/v1/incidents/500").status_code == 200


def test_shared_source_replays_are_local_to_each_project_and_domain(client, database):
    client.headers.update(HEADERS)
    first = client.post(PROJECTS, json=project_data("Alpha")).json()
    second = client.post(PROJECTS, json=dict(project_data("Alpha"), name="Another", shared_confirmed=True)).json()
    with Session(database) as db:
        for project in (first, second):
            brand = db.get(ProtectedBrand, project["brand_id"])
            for name in ("one.test", "two.test", "ONE.test"):
                worker.persist_finding(db, brand, name, "fixture", "a" * 64, {})
        db.commit()
        assert set(db.execute(select(Observation.brand_id, Observation.domain))) == {
            (p["brand_id"], d) for p in (first, second) for d in ("one.test", "two.test")
        }


def test_keyword_triage_is_project_scoped_and_survives_enrichment(client, database):
    client.headers.update(HEADERS)
    first = client.post(PROJECTS, json=dict(project_data("Nordhaven"), keywords=["Factura"])).json()
    other = client.post(PROJECTS, json=dict(project_data("Nordhaven"), name="Other", shared_confirmed=True)).json()
    with Session(database) as db:
        for project in (first, other):
            protected = db.get(ProtectedBrand, project["brand_id"])
            worker.persist_finding(db, protected, "nordhaven-factura.test", "fixture", "a" * 64, {})
            worker.persist_finding(db, protected, "unrelated-login.test", "fixture", "b" * 64,
                                   {"verdicts": {"overall": {"malicious": True}}})
            worker.persist_finding(db, protected, "login.nordhaven1.test", "fixture", "c" * 64, {})
        db.commit()
        assert db.scalar(select(func.count()).select_from(Observation)) == 6
        incident = db.scalars(select(Incident)).one()
        assert (incident.brand_id, incident.domain) == (first["brand_id"], "nordhaven-factura.test")
        assert "factura" in incident.summary
        job = db.scalars(select(BackgroundJob)).one()
        with patch.object(worker, "fetch_dns", AsyncMock(return_value={})), patch.object(
            worker, "fetch_rdap", AsyncMock(return_value={})
        ):
            asyncio.run(worker.enrich_incident(db, job))
        db.commit()
        snapshots = list(db.scalars(select(ScoreSnapshot)))
        assert len(snapshots) == 2
        for snapshot in snapshots:
            assert snapshot.data["detector"] == DETECTOR_VERSION
            assert snapshot.data["score"] == incident.risk_score >= 45
            assert "factura" in snapshot.data["summary"]
            assert "brand_with_intent" in {s["signal"] for s in snapshot.data["contributions"]}

    manual = client.post("/api/v1/submissions", json={
        "brand_id": first["brand_id"], "value": "factura-nordhaven.test",
    }).json()
    assert manual["risk_score"] == snapshots[0].data["score"]
    assert "factura" in manual["summary"]


def test_catalog_preserves_custom_projects(client, monkeypatch):
    from app import brand_enrollment
    from app.brand_catalog import CatalogBrand

    client.headers.update(HEADERS)
    catalog = [CatalogBrand("example", "Example", "test", ("example.test",), ("Example",))]
    monkeypatch.setattr(brand_enrollment, "get_catalog", lambda keys: catalog)
    path = "/api/v1/brand-catalog/enroll"
    payload = {"legitimate_interest_confirmed": True}
    assert client.post(path, json=payload).json()["created"] == 1
    project = client.get(PROJECTS).json()["projects"][0]
    assert client.put(PROJECTS + "/" + project["id"], json=dict(project_data("Edited"), status="paused")).is_success
    assert client.post(path, json=payload).json()["created"] == 0
    projects = client.get(PROJECTS).json()["projects"]
    assert len(projects) == 1 and projects[0]["status"] == "paused"
    assert projects[0]["official_domains"] == project_data("Edited")["official_domains"]


CASES = "/api/v1/investigations"


def test_grouped_investigation_lifecycle(client, database):
    client.headers.update(HEADERS)
    project, other = [client.post(PROJECTS, json=project_data(n)).json() for n in ("Alpha", "Beta")]

    def finding(domain, source=project):
        return client.post("/api/v1/submissions", json={"brand_id": source["brand_id"], "value": domain}).json()["id"]

    a, b = finding("alpha-one.test"), finding("alpha-two.test")
    foreign = finding("beta.test", other)
    base = {"project_id": project["id"]}
    assert client.post(CASES, json=dict(base, finding_ids=[a, foreign])).status_code == 422
    first = client.post(CASES, json=dict(base, title="Paired", finding_ids=[a])).json()["id"]
    path = CASES + "/" + first
    assert client.post(CASES, json=dict(base, finding_ids=[a])).json()["id"] == first
    assert client.post(CASES, json=dict(base, finding_ids=[a, b])).status_code == 409
    assert client.post(CASES, json=dict(base, finding_ids=[b], investigation_id=first)).is_success
    assert client.post(CASES, json={"project_id": other["id"], "finding_ids": [foreign],
                                    "investigation_id": first}).status_code == 409
    second = client.post(CASES, json=dict(base, domain="third.test", note="Separate report")).json()["id"]
    assert client.post(CASES, json=dict(base, domain="THIRD.test.")).json()["id"] == second
    assert len(client.get(CASES, params=base).json()) == 2
    assert next(p for p in client.get(PROJECTS).json()["projects"]
                if p["id"] == project["id"])["open_investigations"] == 2
    assert client.get(CASES, params={"query": "alpha-two"}).json()[0]["count"] == 2
    assert client.get(CASES, params={"project_id": other["id"]}).json() == []
    assert client.get(CASES + "/missing").status_code == 404
    assert client.patch(path, json={"action": "assign"}).is_success
    assert client.patch(path, json={"action": "note", "body": "Evidence checked"}).is_success
    assert client.patch(path, json={"action": "close"}).status_code == 422
    assert client.patch(path, json={"action": "close", "body": "Reviewed today", "severity": "high"}).is_success
    closed = client.get(path).json()
    assert closed["assigned_to"] == OWNER and closed["status"] == "closed" and not closed["needs_review"]
    assert client.get(CASES + "/" + second).json()["status"] == "open"
    assert client.get("/api/v1/incidents/" + a).json()["status"] == "new"
    assert client.patch(path, json={"action": "reopen", "body": "New information"}).is_success
    assert client.get(path).json()["severity_override"] == "high"
    assert client.patch(path, json={"action": "close", "body": "Reviewed again"}).is_success
    assert client.post(CASES, json=dict(base, finding_ids=[a], investigation_id=second)).is_success
    assert client.patch(path, json={"action": "reopen", "body": "Another review"}).status_code == 409
    assert len(client.get(CASES, params={"finding_id": a}).json()) == 2
    history = client.get(path).json()["timeline"]
    assert any(e["data"].get("body") == "Evidence checked" for e in history)
    assert sum(e["kind"] == "investigation.close" for e in history) == 2
    assert client.get("/api/v1/queue", params={"query": "alpha-one"}).json()["items"][0]["investigation_id"] == second


def test_closed_case_receives_evidence_without_reopening(client, database):
    client.headers.update(HEADERS)
    project = client.post(PROJECTS, json=project_data("Alpha")).json()
    payload = {"project_id": project["id"], "domain": "xn--mnchen-3ya.test"}
    path = CASES + "/" + client.post(CASES, json=payload).json()["id"]
    incident_id = client.get(path).json()["findings"][0]["id"]
    decision = {"status": "closed", "severity": "critical", "rationale": "Original assessment"}
    triage = "/api/v1/incidents/" + incident_id + "/triage"
    assert client.post(triage, json=decision).is_success
    assert client.patch(path, json={"action": "close", "body": "Review finished"}).is_success
    version = client.get(path).json()["version"]
    with Session(database) as db:
        job = db.scalar(select(BackgroundJob))
        with patch.object(worker, "fetch_dns", AsyncMock(return_value={})), patch.object(
            worker, "fetch_rdap", AsyncMock(return_value={})
        ):
            asyncio.run(worker.enrich_incident(db, job))
        db.commit()
    assert client.post("/api/v1/submissions", json={
        "brand_id": project["brand_id"], "value": "münchen.test"
    }).json()["id"] == incident_id
    case = client.get(path).json()
    assert case["status"] == "closed" and case["needs_review"]
    assert client.patch(path, json={"action": "reopen", "body": "Missed evidence", "version": version}).status_code == 409
    assert client.get(CASES).json()[0]["needs_review"]
    row = case["findings"][0]
    assert row["latest"]["unicode_domain"] == "münchen.test"
    assert row["status"] == "closed" and row["severity"] == "critical"
    assert row["reviewed"]["evidence_ids"] == [] and len(row["latest"]["evidence_ids"]) == 2
    assert row["rationale"] == decision["rationale"] and row["calculated_severity"] != "critical"
    assert sum(e["kind"] == "score" for e in case["timeline"]) == 2
    assert sum(e["kind"] == "incident.resubmitted" for e in case["timeline"]) == 1
    assert client.post(triage, json=dict(decision, status="investigating")).status_code == 409
    cleared = client.post(triage, json=dict(decision, status="investigating", reopen=True, severity=None)).json()
    assert cleared["severity"] == cleared["calculated_severity"]


def test_concurrent_submissions(client, database):
    if database.dialect.name != "postgresql":
        pytest.skip("Uses PostgreSQL transaction locks")
    from concurrent.futures import ThreadPoolExecutor

    client.headers.update(HEADERS)
    project = client.post(PROJECTS, json=project_data("Alpha")).json()

    def post(index):
        if index % 2:
            return client.post(CASES, json={"project_id": project["id"], "domain": "same.test"}).json()["id"]
        return client.post("/api/v1/submissions", json={
            "brand_id": project["brand_id"], "value": "SAME.test."
        }).json()["id"]

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(post, range(12)))
    assert len(set(results[::2])) == len(set(results[1::2])) == 1
    assert client.get("/api/v1/queue").json()["totals"]["total"] == 1
    with Session(database) as db:
        assert db.scalar(select(func.count()).select_from(BackgroundJob)) == 1


def test_worker_and_operator_share_a_single_finding(client, database, monkeypatch):
    if database.dialect.name != "postgresql":
        pytest.skip("Uses PostgreSQL transaction locks")
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    client.headers.update(HEADERS)
    project = client.post(PROJECTS, json=project_data("Alpha")).json()
    monkeypatch.setattr(worker, "should_create_incident", lambda *args: True)
    ready = Barrier(2)

    def ingest():
        with Session(database) as db:
            brand = db.get(ProtectedBrand, project["brand_id"])
            ready.wait(timeout=10)
            worker.persist_finding(db, brand, "shared.test", "fixture", "a" * 64, {})
            db.commit()

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(ingest)
        ready.wait(timeout=10)
        submitted = client.post(CASES, json={"project_id": project["id"], "domain": "Shared.test."})
        future.result()
    assert submitted.is_success
    case = client.get(CASES + "/" + submitted.json()["id"]).json()
    assert case["count"] == 1
    assert len(case["findings"][0]["latest"]["evidence_ids"]) == 1
    with Session(database) as db:
        for model in (Candidate, Incident, BackgroundJob, Investigation):
            assert db.scalar(select(func.count()).select_from(model)) == 1


def test_duplicate_upgrade_stops_without_merging_history(database):
    seed_legacy_database(database)
    config = Config(str(ROOT / "alembic.ini"))
    with database.begin() as conn:
        config.attributes["connection"] = conn
        command.upgrade(config, "0002")
        conn.execute(text("""
            INSERT INTO incidents
            (id, tenant_id, brand_id, candidate_id, title, domain, status, severity, risk_score, confidence,
             summary, decision_rationale, detector_version, created_at, updated_at)
            VALUES ('duplicate','test','original','candidate','Duplicate','suspicious.test',
                    'NEW','LOW',30,0.5,'duplicate',NULL,'legacy',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)
        """))
    with pytest.raises(RuntimeError, match="duplicate active findings"):
        upgrade(database)
    with database.begin() as conn:
        assert conn.scalar(text("SELECT count(*) FROM incidents")) == 2
        assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "0002"
        conn.execute(text("UPDATE incidents SET status='CLOSED', decision_rationale='Linked duplicate' WHERE id='duplicate'"))
    upgrade(database)
    with Session(database) as db:
        assert db.get(Incident, "original-case").decision_rationale == "Keep this review"
        assert db.get(Incident, "duplicate").decision_rationale == "Linked duplicate"
        assert db.scalar(select(func.count()).select_from(Investigation)) == 2


def test_interrupted_claim_and_fenced_completion(client, database):
    client.headers.update(HEADERS)
    project = client.post(PROJECTS, json=project_data("Alpha")).json()
    finding = client.post("/api/v1/submissions", json={"brand_id": project["brand_id"], "value": "one.test"}).json()
    start = utcnow()
    with Session(database, expire_on_commit=False) as db:
        job = job_queue.claim(db, "private", start)
        first = (job.id, job.lease_id, job.attempts)
    with Session(database, expire_on_commit=False) as db:
        assert job_queue.claim(db, "private", start + timedelta(seconds=1)) is None
        assert job_queue.claim(db, "other", start + timedelta(hours=1)) is None
        now = start + timedelta(seconds=job_queue.LEASE_SECONDS + 1)
        claimed = job_queue.claim(db, "private", now)
        assert claimed.id == first[0] and claimed.lease_id != first[1] and claimed.attempts == 2
        second = (claimed.id, claimed.lease_id, claimed.attempts)
    with Session(database) as db:
        db.add(EvidenceItem(incident_id=finding["id"], tenant_id="private", source="fixture",
                            evidence_type="stale", raw_hash="1"*64))
        assert not job_queue.finish(db, "private", *first, now=now)
        assert not db.scalar(select(EvidenceItem))
        assert job_queue.finish(db, "private", *second, now=now)
    with Session(database) as db:
        assert db.get(BackgroundJob, first[0]).status == "complete"


def test_retries_bounded_failed_view_and_operator_retry(client, database, monkeypatch):
    client.headers.update(HEADERS)
    project = client.post(PROJECTS, json=project_data("Alpha")).json()
    client.post("/api/v1/submissions", json={"brand_id": project["brand_id"], "value": "sample.test"})
    assert client.get("/api/v1/jobs").json()["oldest_queued_at"]
    monkeypatch.setattr(worker, "enrich_incident", AsyncMock(side_effect=RuntimeError("private message")))
    for attempt in range(3):
        assert asyncio.run(worker.process_jobs())
        assert not asyncio.run(worker.process_jobs())
        with Session(database) as db:
            job = db.scalar(select(BackgroundJob))
            assert job.attempts == attempt + 1 and job.lease_id is None
            if attempt < 2:
                assert job.status == "queued" and job.run_after > job.created_at
                job.run_after = utcnow() - timedelta(seconds=1)
                db.commit()
    failed = client.get("/api/v1/jobs").json()
    assert not failed["oldest_queued_at"] and failed["failed"][0]["last_error"] == "RuntimeError"
    assert "private message" not in str(failed)
    path = "/api/v1/jobs/" + failed["failed"][0]["id"] + "/retry"
    assert client.post(path).is_success
    assert client.post(path).status_code == 409
    assert not client.get("/api/v1/jobs").json()["failed"]
    with Session(database) as db:
        job = db.scalar(select(BackgroundJob))
        job.status = "running"
        job.attempts = 3
        db.commit()
    assert not asyncio.run(worker.process_jobs())
    assert len(client.get("/api/v1/jobs").json()["failed"]) == 1


def test_rotation_persists_across_worker_sessions(client, monkeypatch):
    client.headers.update(HEADERS)
    monkeypatch.setattr(get_settings(), "discovery_brand_batch_size", 1)
    visited = []

    async def poll(db, brand, settings, outcomes, token):
        visited.append(brand.name)
        outcomes.append(True)

    monkeypatch.setattr(worker, "poll_brand", poll)
    for name in ("Alpha", "Beta", "Gamma"):
        assert client.post(PROJECTS, json=dict(project_data(name), interval_minutes=60)).is_success
    for _ in range(4):
        asyncio.run(worker.poll_live_sources())
    assert visited == ["Alpha", "Beta", "Gamma"]
    for row in client.get(PROJECTS).json()["projects"]:
        assert row["check_state"] == "complete" and row["next_check_at"] > row["last_success_at"]
        assert row["interval_minutes"] == 60
    assert client.post(PROJECTS, json=dict(project_data("Short"), interval_minutes=1)).status_code == 422


def test_daily_digest_and_opt_in_priority_alerts(client, database):
    client.headers.update(HEADERS)
    for name in ("Alpha", "Beta"):
        p = client.post(PROJECTS, json=dict(project_data(name), priority_alerts=name == "Alpha")).json()
        row = client.post("/api/v1/submissions", json={"brand_id": p["brand_id"], "value": name + ".test"}).json()
        assert client.post("/api/v1/incidents/" + row["id"] + "/triage", json={
            "status": "investigating", "severity": "high", "rationale": "Review this finding",
        }).is_success
    now = utcnow()
    with Session(database) as db:
        deliver_inbox(db, "private", now)
        deliver_inbox(db, "private", now)
        deliver_inbox(db, "another", now)
    path = "/api/v1/inbox"
    inbox = client.get(path).json()
    assert inbox["unread"] == 2
    alerts = [item for item in inbox["items"] if item["incident_id"]]
    assert len(alerts) == 1 and alerts[0]["body"] == "alpha.test"
    assert client.post(path + "/" + alerts[0]["id"] + "/read").is_success
    assert client.get(path).json()["unread"] == 1
    with Session(database) as db:
        deliver_inbox(db, "private", now + timedelta(days=1))
    assert client.get(path).json()["unread"] == 2


def test_scoped_report_and_spreadsheet_safe_export(client, database):
    client.headers.update(HEADERS)
    p = client.post(PROJECTS, json=dict(project_data("Alpha"), name="=1+1")).json()
    case_id = client.post(CASES, json={"project_id": p["id"], "domain": "alpha.test"}).json()["id"]
    b = client.post(PROJECTS, json=project_data("Beta")).json()
    client.post(CASES, json={"project_id": b["id"], "domain": "other.test"})
    with Session(database) as db:
        job = db.scalar(select(BackgroundJob).order_by(BackgroundJob.created_at))
        with patch.object(worker, "fetch_dns", AsyncMock(return_value={})), patch.object(
            worker, "fetch_rdap", AsyncMock(return_value={})
        ):
            asyncio.run(worker.enrich_incident(db, job))
        db.commit()
    report = client.get(CASES + "/" + case_id + "/report")
    assert report.headers["content-disposition"].startswith("attachment")
    case = report.json()["investigation"]
    ids = {e["data"]["id"] for e in case["timeline"] if e["kind"] == "evidence" and len(e["data"]["hash"]) == 64}
    assert ids and set(case["findings"][0]["latest"]["evidence_ids"]) == ids
    response = client.get(PROJECTS + "/" + p["id"] + "/export")
    rows = list(csv.DictReader(io.StringIO(response.content.decode("utf-8-sig"))))
    assert len(rows) == 1 and rows[0]["project"] == "'=1+1"
    assert rows[0]["open_investigation_id"] == case_id and rows[0]["domain"] == "alpha.test"
    assert client.get(PROJECTS + "/unknown/export").status_code == 404
    assert client.get(CASES + "/unknown/report").status_code == 404


def test_interrupted_enrichment_recovers_exactly_once(client, database, monkeypatch):
    client.headers.update(HEADERS)
    project = client.post(PROJECTS, json=project_data("Alpha")).json()
    case_id = client.post(CASES, json={"project_id": project["id"], "domain": "sample.test"}).json()["id"]
    path = CASES + "/" + case_id
    assert client.patch(path, json={"action": "close", "body": "Original decision"}).is_success
    monkeypatch.setattr(worker, "fetch_dns", AsyncMock(return_value={}))
    monkeypatch.setattr(worker, "fetch_rdap", AsyncMock(side_effect=asyncio.CancelledError))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(worker.process_jobs())
    with Session(database) as db:
        job = db.scalar(select(BackgroundJob))
        assert job.status == "running" and job.lease_id
        assert not db.scalar(select(EvidenceItem))
        job.lease_until = utcnow() - timedelta(seconds=1)
        db.commit()
    monkeypatch.setattr(worker, "fetch_rdap", AsyncMock(return_value={}))
    assert asyncio.run(worker.process_jobs())
    assert not asyncio.run(worker.process_jobs())
    case = client.get(path).json()
    assert case["status"] == "closed" and case["rationale"] == "Original decision"
    assert case["needs_review"] and len(case["findings"][0]["latest"]["evidence_ids"]) == 2
    with Session(database) as db:
        job = db.scalar(select(BackgroundJob))
        assert job.attempts == 2 and job.status == "complete" and job.lease_id is None
        assert db.scalar(select(func.count()).select_from(ScoreSnapshot)) == 2


def test_recheck_all_saved_observations_without_writes(client, database):
    client.headers.update(HEADERS)
    settings = project_data("Nordhaven")
    first = client.post(PROJECTS, json=settings).json()
    other = client.post(PROJECTS, json=project_data("Other")).json()
    url = f"{PROJECTS}/{first['id']}/observations"
    with Session(database) as db:
        target = db.get(ProtectedBrand, first["brand_id"])
        for host in ["nordhaven-factura.test", "nordhaven.test", "login.nordhaven1.test",
                     "nordhaven-login.test", "unrelated.test", "n\u043erdhaven.test"]:
            worker.persist_finding(db, target, host, "fixture", "a" * 64, {"hidden": "private-field"})
        worker.persist_finding(db, target, "nordhaven-factura.test", "second", "b" * 64, {})
        worker.persist_finding(db, db.get(ProtectedBrand, other["brand_id"]), "nordhaven.test", "foreign", "c" * 64, {})
        db.add(Observation(tenant_id="other-tenant", brand_id=target.id, source="outside", domain="other.test",
                           raw_hash="d" * 64, raw_payload={}))
        db.add(Observation(tenant_id=target.tenant_id, brand_id=target.id, source="legacy", domain="bad..test",
                           raw_hash="e" * 64, raw_payload={}))
        db.commit()
        assert db.scalar(select(func.count()).select_from(Incident)) == 2

    assert client.get(PROJECTS + "/missing/observations").status_code == 404
    assert client.get(url, params={"size": 201}).status_code == 422
    assert client.put(PROJECTS + "/" + first["id"], json=dict(settings, keywords=["factura"])).is_success
    query = {"size": 2}
    items = []
    for _ in range(5):
        response = client.get(url, params=query)
        assert response.is_success and "private-field" not in response.text and "foreign" not in response.text
        batch = response.json()
        assert batch["version"] == DETECTOR_VERSION and len(batch["items"]) <= 2
        items.extend(batch["items"])
        if not batch["next"]:
            break
        if "through" not in query:
            with Session(database) as db:
                worker.persist_finding(db, db.get(ProtectedBrand, first["brand_id"]), "zzz.test", "late", "f" * 64, {})
                db.commit()
        query.update(after=batch["next"], through=batch["through"])
    by_name = {item["display"]: item for item in items}
    assert len(by_name) == len(items) == 7
    changed = by_name["nordhaven-factura.test"]
    assert changed["match"] == "alert" and not changed["finding"] and changed["score"] == 48
    assert changed["sources"] == ["fixture", "second"] and changed["count"] == 2
    assert by_name["bad..test"]["match"] == "invalid"
    assert by_name["nordhaven.test"]["match"] == "possible"
    assert by_name["login.nordhaven1.test"]["match"] == "official"
    assert by_name["unrelated.test"]["match"] == "other"
    assert by_name["nordhaven-login.test"]["finding"]["status"] == "new"
    assert by_name["n\u043erdhaven.test"]["domain"].startswith("xn--")
    assert len(client.get(url).json()["items"]) == 8
    with Session(database) as db:
        for model in (Incident, Candidate, BackgroundJob, ScoreSnapshot):
            assert db.scalar(select(func.count()).select_from(model)) == 2
    client.headers.clear()
    assert client.get(url).status_code in (401, 403)


def test_published_disputes_replay_is_offline_and_private(client, database, monkeypatch):
    from datetime import date
    from urllib.parse import urlparse

    def unexpected_network(*args, **kwargs):
        pytest.fail("Replay must not contact a disputed hostname")

    monkeypatch.setattr("socket.getaddrinfo", unexpected_network)
    path = "/api/v1/published-cases"
    assert client.post(path, json={}).status_code in (401, 403)
    client.headers.update(HEADERS)
    assert client.post(path, json={"domain": "example.test"}).status_code == 422
    assert client.post(path, json={"keywords": ["x"] * 31}).status_code == 422
    result = client.post(path, json={"keywords": ["Shop", "shop", "delivery", "bank", "school", "invest", "france"]}).json()
    assert result["keywords"] == ["shop", "delivery", "bank", "school", "invest", "france"]
    assert result["version"] == DETECTOR_VERSION
    rows = result["cases"]
    assert len({row["ref"] for row in rows}) == len(rows) == 12
    assert sum(row["scope"] == "Romania" for row in rows) == 5
    for row in rows:
        date.fromisoformat(row["decided"])
        url = urlparse(row["url"])
        assert url.scheme == "https" and url.netloc == "www.wipo.int"
        assert url.path.split("/")[-1].split(".")[0] == row["ref"].lower()
    assert not any(row["consent"] for row in rows)
    assert {row["ref"] for row in rows if row["replay"]["action"] == "alert"} == {
        "DRO2012-0008", "D2020-1985", "D2015-1920", "D2021-2222", "D2013-1156",
    }
    reset = client.post(path, json={}).json()
    assert all(row["baseline"] == row["replay"] for row in reset["cases"])
    with Session(database) as db:
        for model in (Project, Observation, Incident, Investigation, BackgroundJob, EvidenceItem):
            assert db.scalar(select(func.count()).select_from(model)) == 0


def test_desktop_batch_is_local_and_atomic(client, database, monkeypatch):
    client.headers.update(HEADERS)
    monkeypatch.setattr(get_settings(), "desktop", True)
    project = project_data("Testbrand")
    assert client.post(PROJECTS, json=project).status_code == 409
    project["status"] = "paused"
    created = client.post(PROJECTS, json=project).json()
    path = PROJECTS + "/" + created["id"] + "/observations"
    assert client.post(path, json={"domains": ["host.test", "bad..test"]}).status_code == 422
    assert client.get(path).json()["items"] == []
    inputs = ["https://testbrand-login.test/account?auth=private", "Testbrand-login.test.", "testbrand0.test"]
    assert client.post(path, json={"domains": inputs}).json() == {"added": 2, "duplicates": 1}
    assert client.post(path, json={"domains": inputs}).json()["added"] == 0
    rows = client.get(path).json()["items"]
    assert {row["match"] for row in rows} == {"official", "alert"}
    assert client.post("/api/v1/submissions", json={"brand_id": created["brand_id"],
                       "value": "testbrand-login.test"}).status_code == 201
    with Session(database) as db:
        assert all(not row.url and not row.raw_payload for row in db.scalars(select(Observation)))
        assert db.scalar(select(func.count()).select_from(BackgroundJob)) == 0


def test_desktop_monitor_passive_and_deduplicated(client, database, monkeypatch):
    client.headers.update(HEADERS)
    monkeypatch.setattr(get_settings(), "desktop", True)
    monkeypatch.setattr(get_settings(), "desktop_monitor", True)
    created = client.post(PROJECTS, json=dict(project_data("Testbrand"), confirmed=False)).json()
    path = PROJECTS + "/" + created["id"]
    scan = worker.URLScanConnector.observation("urlscan", "testbrand-login.test",
        {"submitted_url": "https://testbrand-login.test/?private", "scan_id": "id"})
    lookup = AsyncMock(return_value=([scan], {}))
    monkeypatch.setattr(worker.URLScanConnector, "fetch", lookup)
    for source in (worker.CertPolska, worker.RomaniaSnapshot, worker.PhishTank, worker.URLScanTitles, worker.HostedCT):
        monkeypatch.setattr(source, "fetch", AsyncMock(return_value=([], {})))
    monkeypatch.setattr(worker.NewlyDetected, "fetch", AsyncMock(return_value=([], {})))
    monkeypatch.setattr(worker.PhishingArmy, "fetch", AsyncMock(return_value=([], {})))
    monkeypatch.setattr(worker.PhishingReports, "hosts", AsyncMock(return_value=(
        "login.testbrand0.test", "unrelated.test", "testbrand-support.test", "testbrand-support.test")))
    for _ in range(2):
        client.patch(path, json={"action": "retry"}).raise_for_status()
        asyncio.run(worker.poll_live_sources())
    row = client.get(PROJECTS).json()["projects"][0]
    assert row["check_state"] == "complete"
    assert row["observed_count"] == 2
    with Session(database) as db:
        rows = list(db.scalars(select(Observation)))
        assert len(rows) == 2
        assert all(not row.url and "private" not in str(row.raw_payload) for row in rows)
        assert db.scalar(select(func.count()).select_from(BackgroundJob)) == 0
        assert db.scalar(select(func.count()).select_from(Incident)) == 2
    client.patch(path, json={"action": "pause"}).raise_for_status()
    asyncio.run(worker.poll_live_sources())
    assert lookup.await_count == 2


def test_daily_ct_excludes_official_and_reuses_existing_incident(client, database, monkeypatch):
    client.headers.update(HEADERS)
    settings = get_settings()
    monkeypatch.setattr(settings, "desktop", True)
    monkeypatch.setattr(settings, "desktop_monitor", True)
    project = client.post(PROJECTS, json=dict(project_data("Testbrand"), confirmed=False)).json()
    daily = worker.DailyCT()
    primary = worker.CertificateTransparencyConnector()
    host = "testbrand-login.test"
    with daily.cache, Session(database) as db:
        brand = db.get(ProtectedBrand, project["brand_id"])
        official = brand.official_domains[0]
        primary.fetch = AsyncMock(return_value=([primary.observation(primary.name, host, {"id": 5})], {}))
        daily.fetch = AsyncMock(return_value=([
            daily.observation(daily.name, name, {"dataset_at": "2026-12-16"})
            for name in (host, official, "app." + official)], {"snapshot": "2026-12-16"}))
        for source in (primary, daily, daily):
            outcomes = []
            asyncio.run(worker.poll_source(db, brand, settings, outcomes, None, source, brand.canonical_name))
            assert outcomes == [True]
        assert db.scalar(select(func.count()).select_from(Incident)) == 1
        assert db.scalar(select(func.count()).select_from(Observation)) == 2
        assert db.scalar(select(func.count()).select_from(BackgroundJob)) == 0
        row = next(r for r in client.get("/api/v1/connectors").json() if r["type"] == daily.name)
        assert row["observations_seen"] == 1
        client.patch("/api/v1/connectors/" + row["id"], json={"enabled": False}).raise_for_status()
        db.expire_all()
        asyncio.run(worker.poll_source(db, brand, settings, [], None, daily, brand.canonical_name))
        assert daily.fetch.await_count == 2


def test_country_settings_and_market_replay(client, database):
    from app.markets import title_context
    client.headers.update(HEADERS)
    body = dict(project_data("Testbrand"), market="uk", affiliates=["Partner.test"])
    assert client.post(PROJECTS, json=dict(body, market="ZZ")).status_code == 422
    assert client.post(PROJECTS, json=dict(body, affiliates=["testbrand1.test"])).status_code == 422
    project = client.post(PROJECTS, json=body).json()
    path = PROJECTS + "/" + project["id"]
    portfolio = client.get(PROJECTS).json()
    assert len(portfolio["markets"]) == 251
    assert portfolio["projects"][0]["market"] == "GB"
    assert client.post("/api/v1/project-templates", json=dict(name="British", project_id=project["id"])).is_success
    assert client.get(PROJECTS).json()["templates"][0]["market"] == "GB"
    with Session(database) as db:
        for i, source in enumerate(("urlscan_titles", "urlscan", "phishtank")):
            db.add(Observation(tenant_id="private", brand_id=project["brand_id"], domain="partner.test",
                               source=source, raw_hash=str(i), raw_payload={"title_brand":"testbrand",
                               "title_context":title_context("Testbrand bonus verificare 100 RON")}))
        db.commit()
    assert client.post(path+"/observations", json={"domains":["testbrand-login.co.uk","testbrand-autentificare.ro"]}).is_success
    def results():
        return {r["domain"]:r for r in client.get(path+"/observations").json()["items"]}
    uk = results()
    assert "Market match" in uk["testbrand-login.co.uk"]["tags"]
    assert "Market match" not in uk["partner.test"]["tags"]
    assert client.put(path, json=dict(project_data("Testbrand"), market="ro")).is_success
    ro = results()
    assert "Market match" not in ro["testbrand-login.co.uk"]["tags"]
    assert ro["testbrand-autentificare.ro"]["score"] > uk["testbrand-autentificare.ro"]["score"]
    assert {"Market match","Local wording","Promotion with action","Known affiliate","Multiple sources"} <= set(ro["partner.test"]["tags"])
    assert ro["partner.test"]["score"] == 0
    assert client.put(path, json=project_data("Testbrand")).is_success
    assert client.get(PROJECTS).json()["projects"][0]["market"] == "RO"


def test_outside_hostname_filter(client, database):
    client.headers.update(HEADERS)
    project = client.post(PROJECTS, json=project_data("Testbrand")).json()
    with Session(database) as db:
        for i, host in enumerate(("landing.test", "login.test", "test-brand.test", "test.brand.test",
                                  "testbrand0.test", "irrelevant.test", "unrelated.test")):
            db.add(Observation(tenant_id="private", brand_id=project["brand_id"], domain=host,
                source="urlscan", raw_hash=str(i), raw_payload={"path_brand": "testbrand" if i < 5 else "oldname"}))
        db.commit()
    rows = client.get(PROJECTS + "/" + project["id"] + "/observations").json()["items"]
    assert {r["domain"] for r in rows if r["no_brand"]} == {"landing.test", "login.test"}
    assert {r["domain"] for r in rows if r["no_keywords"]} == {"landing.test"}
    assert all(r["match"] == "possible" and "URL path" in r["tags"] for r in rows if r["no_brand"])


def test_live_ct_cursor_survives_failed_commit_and_restart(client, database, monkeypatch):
    client.headers.update(HEADERS)
    settings = get_settings()
    monkeypatch.setattr(settings, "desktop", True)
    monkeypatch.setattr(settings, "desktop_monitor", True)
    project = client.post(PROJECTS, json=dict(project_data("Testbrand"), confirmed=False)).json()
    key = "willow/2027h1"
    connector = worker.LiveCT(key)
    connector.hosts_seen = {"testbrand-login.test": (1797494400000, 2)}
    with Session(database) as db:
        state = worker.get_connector_state(db, db.get(ProtectedBrand, project["brand_id"]), connector)
        state.checkpoint = {"streams": {key: {"next": 512, "head": 768}}}
        db.commit()
    with Session(database) as db, patch.object(db, "commit", side_effect=RuntimeError("interrupted")):
        with pytest.raises(RuntimeError):
            worker.commit_live_range(db, settings.tenant_id, key, connector, 512, 768, 768, None)
    with Session(database) as db:
        assert worker.live_state(db, settings.tenant_id).checkpoint["streams"][key]["next"] == 512
        assert not db.scalar(select(Observation))
    for _ in range(2):
        with Session(database) as db:
            worker.commit_live_range(db, settings.tenant_id, key, connector, 512, 768, 768, None)
    with Session(database) as db:
        state = worker.live_state(db, settings.tenant_id)
        assert state.checkpoint["streams"][key]["next"] == 768
        assert state.observations_seen == 1
        assert db.scalar(select(func.count()).select_from(Incident)) == 1


def test_saved_match_review_preserves_history(client, database, monkeypatch):
    client.headers.update(HEADERS)
    monkeypatch.setattr(get_settings(), "desktop", True)
    monkeypatch.setattr(get_settings(), "desktop_monitor", True)
    project = client.post(PROJECTS, json=dict(project_data("Testbrand"), keywords=[], confirmed=False)).json()
    with Session(database) as db:
        brand = db.get(ProtectedBrand, project["brand_id"])
        host = "test-brand-casino.test"
        for source in ("daily_ct", "live_ct"):
            worker.persist_finding(db, brand, host, source, source, {"domain": host})
        db.commit()
        assert not worker.review_saved_matches(db, brand)
        brand.keywords = ["casino"]
        assert worker.review_saved_matches(db, brand) == {host: 48}
        assert not db.scalar(select(Incident))
        worker.review_saved_matches(db, brand, apply=True)
        db.commit()
        assert not worker.review_saved_matches(db, brand, apply=True)
        assert db.scalar(select(func.count()).select_from(Incident)) == 1
        assert db.scalar(select(func.count()).select_from(Observation)) == 2
        assert db.scalar(select(func.count()).select_from(EvidenceItem)) == 1


def test_initial_scan_activation_replay_and_progress(client, database, monkeypatch):
    client.headers.update(HEADERS)
    for name in ("desktop", "desktop_monitor"):
        monkeypatch.setattr(get_settings(), name, True)
    previous = client.post(PROJECTS, json=dict(project_data("Previous"), status="paused")).json()
    with Session(database) as db:
        for host, source in [("northbank-login.test", "live_ct"), ("northbank-login.test", "urlscan"),
                             ("northbank0.test", "daily_ct"), ("northbank-payment.test", "local_import")]:
            db.add(Observation(tenant_id="private", brand_id=previous["brand_id"], domain=host,
                               source=source, raw_hash=source, raw_payload={"private": "do not copy"}))
        db.commit()
    body = project_data("Northbank")
    project = client.post(PROJECTS, json=dict(body, status="draft")).json()
    path = PROJECTS + "/" + project["id"]

    def current():
        return next(p for p in client.get(PROJECTS).json()["projects"] if p["id"] == project["id"])

    assert current()["initial_scan"] is None
    client.put(path, json=body).raise_for_status()
    initial = current()["initial_scan"]
    assert all(initial[k] == "queued" for k in ("saved", "daily", "reports", "certificates"))
    with worker.SessionLocal() as db:
        brand = db.get(ProtectedBrand, project["brand_id"])
        asyncio.run(worker.scan_saved(db, brand))
        asyncio.run(worker.scan_saved(db, brand))
        result = db.scalars(select(Observation).where(Observation.brand_id == brand.id)).one()
        assert result.domain == "northbank-login.test" and result.raw_payload == {"domain": result.domain}
    assert current()["open_count"] == 1
    assert current()["initial_scan"]["saved"] == "complete"

    async def reports(db, brand, settings, outcomes, token):
        outcomes.extend([True, False])

    monkeypatch.setattr(worker, "poll_brand", reports)
    asyncio.run(worker.poll_live_sources())
    assert current()["initial_scan"]["reports"] == "partial"
    history = AsyncMock(return_value=([], {}))
    monkeypatch.setattr(worker.CertificateTransparencyConnector, "fetch", history)
    monkeypatch.setattr(worker.DailyCT, "fetch", AsyncMock(return_value=([], {})))
    monkeypatch.setattr(worker, "wait_for_scan", AsyncMock(side_effect=asyncio.CancelledError))
    for daily in (True, False):
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(worker.desktop_certificates(daily=daily, initial_only=not daily))
    assert "failed_since" in history.call_args.args[1]
    result = current()["initial_scan"]
    assert result["daily"] == result["certificates"] == "complete"
    assert result["reports"] == "partial" and result["saved"] == "complete"
    retry = {"action": "retry_discovery"}
    client.patch(path, json=retry).raise_for_status()
    assert current()["initial_scan"] == {**result, "reports": "queued"}
    assert current()["check_state"] == "queued"
    assert client.patch(path, json=retry).status_code == 409
    with worker.SessionLocal() as db:
        worker.finish_scan_stage(db, project["id"], result["id"], "reports", [False], result["id"])
        worker.finish_scan_stage(db, project["id"], None, "reports", [True], "old-generation")
        assert current()["initial_scan"]["reports"] == "partial"
        worker.finish_scan_stage(db, project["id"], None, "reports", [True], result["id"])
        assert current()["initial_scan"]["reports"] == "complete"
    client.patch(path, json={"action": "pause"}).raise_for_status()
    assert client.patch(path, json=retry).status_code == 409
    assert current()["initial_scan"] is None
    client.put(path, json=body).raise_for_status()
    assert current()["initial_scan"]["id"] != initial["id"]
    with worker.SessionLocal() as db:
        assert not worker.scan_progress(db, project["id"], initial["id"], "saved", "complete")
    assert current()["initial_scan"]["saved"] == "queued"


def test_initial_history_retry_preserves_checkpoint(client, database, monkeypatch):
    client.headers.update(HEADERS)
    for name in ("desktop", "desktop_monitor"):
        monkeypatch.setattr(get_settings(), name, True)
    project = client.post(PROJECTS, json=project_data("DemoBrand")).json()
    path = PROJECTS + "/" + project["id"]
    connector = worker.CertificateTransparencyConnector(extended=True)
    connector.interval = 900
    with worker.SessionLocal() as db:
        brand = db.get(ProtectedBrand, project["brand_id"])
        state = worker.get_connector_state(db, brand, connector)
        state.checkpoint = {"brands": {brand.id: {"target": brand.canonical_name,
            "seen": ["demobrand.test"], "last_poll": utcnow().isoformat(),
            "failed_since": "2025-01-01T00:00:00+00:00"}}}
        scan = brand.project.initial_scan
        brand.project.initial_scan = {**scan, "certificates": "partial", "daily": "running", "reports": "complete"}
        db.commit()
    client.patch(path, json={"action":"retry_discovery"}).raise_for_status()
    with worker.SessionLocal() as db:
        brand = db.get(ProtectedBrand, project["brand_id"])
        status = brand.project.initial_scan
        assert status["certificates"] == "queued" and status["daily"] == "running"
        assert status["reports"] == "complete"
        connector.fetch = AsyncMock(side_effect=TimeoutError())
        outcomes = []
        asyncio.run(worker.poll_source(db, brand, get_settings(), outcomes, None,
                                      connector, brand.canonical_name, initial=status["id"]))
        assert outcomes == [False]
        checkpoint = worker.get_connector_state(db, brand, connector).checkpoint["brands"][brand.id]
        assert checkpoint["seen"] == ["demobrand.test"]
        assert checkpoint["failed_since"] == "2025-01-01T00:00:00+00:00"


def test_ct_total_outage_daily_fallback_and_replay(client, database, monkeypatch):
    import httpx

    client.headers.update(HEADERS)
    settings = get_settings()
    monkeypatch.setattr(settings, "desktop", True)
    monkeypatch.setattr(settings, "desktop_monitor", True)
    project = client.post(PROJECTS, json=project_data("Testbrand")).json()
    host = "testbrand-login.test"
    missed = "testbrand-verify.test"
    gap = "2020-01-01T00:00:00+00:00"
    request = httpx.Request("GET", "https://provider.test")
    outage = httpx.Response(502, request=request)
    records = httpx.Response(200, request=request, json=[
        {"id": 1, "name_value": host},
        {"id": 2, "name_value": missed, "not_after": "2021-01-01T00:00:00"},
    ])

    def poll(db, source):
        brand = db.get(ProtectedBrand, project["brand_id"])
        outcomes = []
        asyncio.run(worker.poll_source(db, brand, settings, outcomes, None, source, brand.canonical_name))
        return outcomes

    primary = worker.CertificateTransparencyConnector(extended=True)
    daily = worker.DailyCT()
    with daily.cache, Session(database) as db, patch("app.connectors.asyncio.sleep"), \
            patch("app.connectors.httpx.AsyncClient.get", side_effect=[outage] * 5):
        brand = db.get(ProtectedBrand, project["brand_id"])
        state = worker.get_connector_state(db, brand, primary)
        state.checkpoint = {"brands": {brand.id: {"target": brand.canonical_name,
            "last_poll": utcnow().isoformat(), "searches": {"keyword": {"gap_since": gap}}}}}
        db.commit()
        assert poll(db, primary) == [False]
        assert state.checkpoint["brands"][brand.id]["failed_since"] == gap
        assert state.status == "degraded"
        daily.fetch = AsyncMock(return_value=([daily.observation(daily.name, host, {})], {}))
        assert poll(db, daily) == [True]
        assert db.scalar(select(func.count()).select_from(Incident)) == 1

    with Session(database) as db, patch("app.connectors.httpx.AsyncClient.get", return_value=records) as get:
        primary = worker.CertificateTransparencyConnector(extended=True)
        assert poll(db, primary) == [True]
        assert all("exclude" not in call.kwargs["params"] for call in get.call_args_list)
        assert poll(db, primary) == [True]
        assert set(db.scalars(select(Observation.domain))) == {host, missed}
        assert db.scalar(select(func.count()).select_from(Incident)) == 2
        brand = db.get(ProtectedBrand, project["brand_id"])
        state = worker.get_connector_state(db, brand, primary)
        assert state.status == "healthy" and "failed_since" not in state.checkpoint["brands"][brand.id]


def test_unbranded_local_title_replay_and_manual_incident(client, database, monkeypatch):
    from app.markets import title_context
    client.headers.update(HEADERS)
    monkeypatch.setattr(get_settings(), "desktop", True)
    monkeypatch.setattr(get_settings(), "desktop_monitor", True)
    project = client.post(PROJECTS, json=dict(project_data("Vela-bet"), affiliates=["partner.ro"])).json()
    path = PROJECTS + "/" + project["id"]
    host = "example-fixture-987654.ro"
    payload = {"title_brand": "velabet", "title_context": title_context("Velabet - Recenzie detaliată în România: jocuri")}
    with Session(database) as db:
        brand = db.get(ProtectedBrand, project["brand_id"])
        for i, (domain, data) in enumerate([
            (host, payload), ("partner.ro", payload), ("news.test", payload),
            ("other.ro", dict(payload, title_brand="oldbrand")),
            ("partner-login.test", {"title_brand": "velabet", "title_context": title_context("Velabet review")}),
        ]):
            db.add(Observation(tenant_id=brand.tenant_id, brand_id=brand.id, domain=domain,
                               source="urlscan_titles", raw_hash=str(i), raw_payload=data))
        db.commit()
        assert worker.review_saved_matches(db, brand) == {host: 45}
        assert not db.scalar(select(Incident))
    client.patch(path, json={"action": "pause"}).raise_for_status()
    rows = {r["domain"]: r for r in client.get(path + "/observations").json()["items"]}
    assert rows[host]["match"] == "alert" and rows[host]["score"] == 45 and rows[host]["no_brand"]
    body = {"brand_id": project["brand_id"], "value": host}
    result = client.post("/api/v1/submissions", json=body).json()
    assert result["risk_score"] == 45
    client.post("/api/v1/incidents/" + result["id"] + "/triage", json={
        "status": "false_positive", "rationale": "Synthetic analyst decision",
    }).raise_for_status()
    repeated = client.post("/api/v1/submissions", json=body).json()
    assert repeated["id"] == result["id"] and repeated["status"] == "false_positive"
    with Session(database) as db:
        assert db.scalar(select(Project)).status == "paused"
        assert db.scalar(select(func.count()).select_from(EvidenceItem)) == 1
        assert db.scalar(select(EvidenceItem)).source == "urlscan_titles"
        assert not db.scalar(select(BackgroundJob))


def test_live_title_action_on_unbranded_page(client, database, monkeypatch):
    from app.markets import title_context
    client.headers.update(HEADERS)
    monkeypatch.setattr(get_settings(), "desktop", True)
    monkeypatch.setattr(get_settings(), "desktop_monitor", True)
    project = client.post(PROJECTS, json=project_data("Testbrand")).json()
    with Session(database) as db:
        brand = db.get(ProtectedBrand, project["brand_id"])
        for i, (host, title) in enumerate([
            ("unrelated.test", "Testbrand login"), ("review.test", "Testbrand login review"),
            ("mention.test", "Testbrand news"), ("testbrand0.test", "Testbrand login"),
        ]):
            worker.persist_finding(db, brand, host, "urlscan_titles", str(i),
                                   {"title_brand": "testbrand", "title_context": title_context(title)})
        db.commit()
        assert list(db.scalars(select(Incident.domain))) == ["unrelated.test"]


@pytest.mark.parametrize("reverse", [False, True])
def test_combined_title_ct_live_and_saved_review(client, database, monkeypatch, reverse):
    client.headers.update(HEADERS)
    for name in ("desktop", "desktop_monitor"):
        monkeypatch.setattr(get_settings(), name, True)
    project = client.post(PROJECTS, json=project_data("Testbrand")).json()
    path = PROJECTS + "/" + project["id"]
    title = {"title_brand": "testbrand", "title_context": {"cues": []}}
    pair = [("urlscan_titles", title), ("hosted_ct", {})]
    if reverse:
        pair.reverse()
    with Session(database) as db:
        brand = db.get(ProtectedBrand, project["brand_id"])
        for i, (source, payload) in enumerate(pair):
            worker.persist_finding(db, brand, "testbrand-xyz.test", source, str(i), payload)
            db.commit()
            assert db.scalar(select(func.count()).select_from(Incident)) == i
            for host in ("testbrand-jkl.test", "testbrand-abc.test"):
                db.add(Observation(tenant_id=brand.tenant_id, brand_id=brand.id, domain=host,
                                   source=source, raw_hash=str(i), raw_payload=payload))
        db.commit()
        assert worker.review_saved_matches(db, brand) == {"testbrand-jkl.test": 45, "testbrand-abc.test": 45}
    rows = client.get(path + "/observations").json()["items"]
    assert len(rows) == 3 and all(r["match"] == "alert" and r["score"] == 45 for r in rows)
    body = {"brand_id": project["brand_id"], "value": "testbrand-abc.test"}
    assert client.post("/api/v1/submissions", json=body).json()["risk_score"] == 45
    with Session(database) as db:
        brand = db.get(ProtectedBrand, project["brand_id"])
        assert worker.review_saved_matches(db, brand, apply=True) == {"testbrand-jkl.test": 45}
        db.commit()
        assert not worker.review_saved_matches(db, brand, apply=True)
        for incident in db.scalars(select(Incident)):
            assert {item.source for item in incident.evidence} == {"urlscan_titles", "hosted_ct"}
            assert incident.risk_score == 45
        assert db.scalar(select(func.count()).select_from(Incident)) == 3
        assert db.scalar(select(func.count()).select_from(EvidenceItem)) == 6


def test_repeated_titles_need_distinct_scans_and_dates(client, database, monkeypatch):
    client.headers.update(HEADERS)
    for key in ("desktop", "desktop_monitor"):
        monkeypatch.setattr(get_settings(), key, True)
    project = client.post(PROJECTS, json=dict(project_data("Testbrand"), affiliates=["affiliate.test"])).json()
    with Session(database) as db:
        brand = db.get(ProtectedBrand, project["brand_id"])
        for domain, target, cues in [
            ("landing.test", "testbrand", []), ("affiliate.test", "testbrand", []),
            ("news.test", "testbrand", ["Editorial language"]), ("partner.test", "testbrand", ["Affiliate language"]),
            ("stale.test", "oldbrand", []), ("testbrand0.test", "testbrand", []),
        ]:
            for i, (scan, time) in enumerate([("a", "2026-01-01T22:00Z"), ("a", "2026-01-01T22:00Z"),
                                               ("b", "2026-01-02T00:30+03:00"), ("c", "2026-01-02T12:00Z")]):
                payload = {"title_brand": target, "title_context": {"cues": cues}, "scan_id": scan, "observed_at": time}
                worker.persist_finding(db, brand, domain, "urlscan_titles", str(i), payload)
                db.commit()
                expected = domain == "landing.test" and i == 3
                assert bool(db.scalar(select(Incident.id).where(Incident.domain == domain))) == expected
        assert db.scalar(select(func.count()).select_from(EvidenceItem)) == 2


def test_visual_reference_and_worker(client, database, monkeypatch):
    import base64
    import httpx
    from PIL import Image, ImageDraw
    from app.visual import fingerprint, similarity

    client.headers.update(HEADERS)
    for name in ("desktop", "desktop_monitor"):
        monkeypatch.setattr(get_settings(), name, True)
    project = client.post(PROJECTS, json=dict(project_data("Testbrand"), affiliates=["partner.test"])).json()
    path = PROJECTS + "/" + project["id"]
    url = path + "/visual-reference"
    def capture(plain, encoding="PNG"):
        image = Image.new("RGB", (640, 480), "white")
        if not plain:
            draw = ImageDraw.Draw(image)
            for x in range(0, 640, 80):
                for y in range(0, 480, 60):
                    draw.rectangle((x, y, x + 79, y + 59), fill=(x % 230, y % 210, 80))
                    draw.rectangle((x, y, x + 36, y + 32), fill=(255 - x % 230, 255 - y % 210, 220))
        stream = io.BytesIO()
        image.save(stream, format=encoding)
        return stream.getvalue()

    raw = capture(False)
    signature = fingerprint(raw)
    assert similarity(signature, signature) == 100
    assert similarity(signature, fingerprint(capture(False, "JPEG"))) >= 84
    assert similarity(signature, dict(signature, ratio=0.5)) is None
    assert client.post(url, json={"image": base64.b64encode(capture(True)).decode()}).status_code == 422
    assert client.post(url, json={"image": "bad"}).status_code == 422
    client.patch(path, json={"action": "pause"}).raise_for_status()
    client.post(url, json={"image": base64.b64encode(raw).decode()}).raise_for_status()
    assert client.get(path + "/observations").json()["visual_reference"] == "Uploaded screenshot"
    assert signature["pixels"] not in client.get("/api/v1/connectors").text

    with Session(database) as db:
        brand = db.get(ProtectedBrand, project["brand_id"])
        for host in ("unrelated.test", "partner.test", "testbrand0.test", "redirect.test"):
            db.add(Observation(tenant_id=brand.tenant_id, brand_id=brand.id, domain=host,
                               source="urlscan", raw_hash=host,
                               raw_payload={"scan_id": str(uuid4()), "landing_host": "elsewhere.test" if host == "redirect.test" else host}))
        db.commit()
        async def mock_scan(self, request, **kwargs):
            assert str(request.url).startswith("https://urlscan.io/screenshots/")
            return httpx.Response(200, content=raw, request=request)
        with patch.object(httpx.AsyncClient, "send", autospec=True, side_effect=mock_scan) as get, patch("app.visual.asyncio.sleep"):
            asyncio.run(worker.poll_visual(db, brand))
            assert get.call_count == 0
            client.put(path, json=dict(project_data("Testbrand"), affiliates=["partner.test"])).raise_for_status()
            db.expire_all()
            asyncio.run(worker.poll_visual(db, brand))
            asyncio.run(worker.poll_visual(db, brand, force=True))
            assert get.call_count == 1
        incident = db.scalars(select(Incident)).one()
        assert incident.domain == "unrelated.test" and incident.risk_score == 60
        assert incident.evidence[0].payload["visual_score"] == 100
        assert "pixels" not in incident.evidence[0].payload
    rows = client.get(path + "/observations").json()["items"]
    lead = next(row for row in rows if row["domain"] == "unrelated.test")
    assert lead["match"] == "alert" and "Visual match" in lead["tags"]
    client.post(url, json={"image": None}).raise_for_status()
    assert client.get(path + "/observations").json()["visual_reference"] is None


def test_certificate_campaigns_cross_pages_without_merging_findings(client, database, monkeypatch):
    client.headers.update(HEADERS)
    monkeypatch.setattr(get_settings(), "desktop", True)
    monkeypatch.setattr(get_settings(), "desktop_monitor", True)
    project = client.post(PROJECTS, json=dict(project_data("Novabet"), market="RO", keywords=["casino"],
                                              affiliates=["novabet-ro.ro"])).json()
    path = PROJECTS + "/" + project["id"] + "/observations"
    with Session(database) as db:
        b = db.get(ProtectedBrand, project["brand_id"])
        for host in ("novabetromania.ro", "novabet-ro.pages.dev", "novabet-ro.ro", "novabet-review.ro"):
            for source in ("certificate_transparency", "daily_ct"):
                worker.persist_finding(db, b, host, source, "a" * 64, {"domain": host})
        db.commit()
        assert worker.review_saved_matches(db, b, apply=True) == {}
        cases = list(db.scalars(select(Incident)))
        assert {case.domain for case in cases} == {"novabetromania.ro", "novabet-ro.pages.dev"}
        assert len(cases) == 2 and all(case.severity.value == "medium" for case in cases)
        assert all(any(s.signal == "certificate_variant" for s in case.contributions) for case in cases)

    params = {"size": 1}
    rows = {}
    while True:
        batch = client.get(path, params=params).raise_for_status().json()
        rows.update({row["domain"]: row for row in batch["items"]})
        if not batch["next"]:
            break
        params.update(after=batch["next"], through=batch["through"])
    assert rows["novabetromania.ro"]["campaign_pattern"] == rows["novabet-ro.pages.dev"]["campaign_pattern"]
    assert rows["novabetromania.ro"]["match"] == "alert"
    assert "campaign_pattern" not in rows["novabet-ro.ro"]
    assert "campaign_pattern" not in rows["novabet-review.ro"]


def test_incident_campaign_scope_pagination_and_link_guards(client, database):
    client.headers.update(HEADERS)
    project, other = [client.post(PROJECTS, json=project_data(n)).json() for n in ("Alphabet", "Betanova")]
    def add(host, p=project):
        return client.post("/api/v1/submissions", json={"brand_id": p["brand_id"], "value": host}).json()["id"]

    a, b, closed, linked, singleton = [add(f"alphabet-{n}.test") for n in (10, 11, 12, 13, 123)]
    add("betanova-11.test", other)
    add("betanova-12.test", other)
    from app.models import IncidentStatus
    with Session(database) as db:
        db.get(Incident, closed).status = IncidentStatus.CLOSED
        db.commit()
    base = {"project_id": project["id"]}
    case = client.post(CASES, json=dict(base, finding_ids=[linked])).json()["id"]

    def queue(**params):
        return client.get("/api/v1/queue", params=dict(include_campaigns=True, size=1, **params)).raise_for_status().json()

    groups = queue()["campaigns"]
    assert len(groups) == 2 and groups[0]["domains"] == 4 and groups[0]["open"] == 3
    key = groups[0]["key"]
    first = queue(campaign=key)
    assert first["totals"]["total"] == 4 and first["items"][0]["campaign_key"] == key
    assert {row["id"] for row in first["eligible"]} == {a, b}
    assert queue(campaign=key, page=2)["items"][0]["id"] != first["items"][0]["id"]
    assert queue(campaign=key, query="-11")["eligible"] == [{"id": b, "domain": "alphabet-11.test"}]
    assert queue(campaign=key, project_id=other["id"])["totals"]["total"] == 0
    assert queue(campaign=key, view="Closed")["eligible"] == []
    for invalid in (closed, linked, singleton):
        assert client.post(CASES, json=dict(base, campaign=key, finding_ids=[a, invalid])).status_code == 409
    response = client.post(CASES, json=dict(base, campaign=key, investigation_id=case, finding_ids=[a, b]))
    assert response.json() == {"id": case, "added": 2}
    assert queue(campaign=key)["eligible"] == []
    assert queue(campaign=key, view="New")["totals"]["total"] == 3


def test_activity_campaign_consistent_across_observations_queue_and_investigation(client, database):
    client.headers.update(HEADERS)
    project = client.post(PROJECTS, json=dict(project_data("Novabet"), keywords=["casino"])).json()
    hosts = ["novabetcasino.com", "novabet-casino.net"]
    observations = PROJECTS + "/" + project["id"] + "/observations"
    client.post(observations, json={"domains": hosts}).raise_for_status()
    rows = client.get(observations).json()["items"]
    assert all(row["notes"] and row["finding"] is None for row in rows)
    ids = [client.post("/api/v1/submissions", json={"brand_id": project["brand_id"], "value": h}).json()["id"]
           for h in hosts]
    data = client.get("/api/v1/queue", params={"include_campaigns": True}).json()
    group, = data["campaigns"]
    assert all(group["basis"] in row["notes"] and group["label"] == row["campaign_pattern"] for row in rows)
    assert client.post(CASES, json={"project_id": project["id"], "campaign": group["key"],
                                   "finding_ids": ids}).json()["added"] == 2


def test_incident_categories_combined_filter_and_override(client, database):
    client.headers.update(HEADERS)
    p = client.post(PROJECTS, json=project_data("Testbrand")).json()
    hosts = ["testbrand-10.pages.dev", "testbrand-11.pages.dev", "testbrand-12.pages.dev",
             "testbrand-13.workers.dev", "testbrand-14.test"]
    ids = [client.post("/api/v1/submissions", json={"brand_id": p["brand_id"], "value": h}).json()["id"]
           for h in hosts]
    with Session(database) as db:
        b = db.get(ProtectedBrand, p["brand_id"])
        for i, (host, landing, title, year) in enumerate([
                (hosts[0], hosts[0], "This domain is for sale", 2026),
                (hosts[1], hosts[1], "Testbrand bonus", 2026),
                (hosts[1], hosts[1], "Domain parked", 2025),
                (hosts[2], hosts[0], "Buy this domain", 2026),
                (hosts[3], hosts[3], "Access denied", 2026)]):
            db.add(Observation(tenant_id=b.tenant_id, brand_id=b.id, source="urlscan", domain=host,
                raw_hash=str(i), raw_payload={"landing_host": landing, "page_title": title,
                                             "observed_at": f"{year}-01-01T10:00:00Z"}))
        db.commit()

    def queue(**kw):
        return client.get("/api/v1/queue", params=dict(categories=True, include_campaigns=True,
                          project_id=p["id"], **kw)).raise_for_status().json()

    first = queue(size=1)
    assert first["categories"]["hosting"]["Cloudflare Pages"] == 3
    assert first["categories"]["pages"]["Parked / for sale"] == 1
    assert first["categories"]["pages"]["Unknown"] == 2
    assert queue(page_type="Blocked / challenge")["items"][0]["category"]["hosting"] == "Cloudflare Workers"
    assert queue(page_type="Promotion")["items"][0]["id"] == ids[1]
    assert queue(page_type="Hide parked")["totals"]["total"] == 4
    key = first["campaigns"][0]["key"]
    group = queue(campaign=key, hosting="Cloudflare Pages", page_type="Parked / for sale")
    assert group["eligible"] == [{"id": ids[0], "domain": hosts[0]}]
    assert group["items"][0]["category"]["page_date"] == "2026-01-01"
    path = "/api/v1/incidents/" + ids[2] + "/page-category"
    assert client.post(path, json={"category": "wrong"}).status_code == 422
    client.post(path, json={"category": "Parked / for sale"}).raise_for_status()
    assert queue(page_type="Parked / for sale")["totals"]["total"] == 2
    assert queue(query=hosts[2])["items"][0]["category"]["page_source"] == "Analyst"
    client.post(path, json={"category": None}).raise_for_status()
    assert queue(page_type="Parked / for sale")["totals"]["total"] == 1
    assert queue(view="New")["totals"]["total"] == 5
    assert client.post("/api/v1/incidents/missing/page-category", json={"category": None}).status_code == 404


def test_page_history_pending_and_overrides(client, database, monkeypatch):
    import httpx
    from app import page_history as history
    client.headers.update(HEADERS)
    monkeypatch.setattr(get_settings(), "desktop_monitor", True)
    project = client.post(PROJECTS, json=project_data("Testbrand")).json()
    hosts = ["first.test", "second.test", "manual.test", "private.test"]
    ids = [client.post("/api/v1/submissions", json={"brand_id": project["brand_id"], "value": h}).json()["id"]
           for h in hosts]
    label = "/api/v1/incidents/" + ids[2] + "/page-category"
    client.post(label, json={"category": "Unknown"}).raise_for_status()
    with Session(database) as db:
        b = db.get(ProtectedBrand, project["brand_id"])
        for host in hosts:
            db.add(Observation(tenant_id=b.tenant_id, brand_id=b.id, domain=host,
                source="local_import" if host == "private.test" else "daily_ct", raw_payload={}, raw_hash="a"*64))
        state = worker.get_connector_state(db, b, history.PageHistory)
        db.commit()

        def run():
            asyncio.run(history.poll_history(db, state, None))

        req = httpx.Request("GET", "https://urlscan.io/")
        error = httpx.HTTPStatusError("limit", request=req, response=httpx.Response(429, headers={"Retry-After": "600"}))
        with patch.object(history, "search", side_effect=error) as search:
            run()
            assert search.call_args.args[1] == hosts[:2]
            assert state.status == "degraded" and state.checkpoint["entries"] == {}
            assert state.checkpoint["next_check"] > utcnow().timestamp() + 590
            run()
            assert search.await_count == 1

        state.checkpoint = {}
        db.commit()
        match = {"category": "Parked / for sale", "time": "2026-01-03T00:00:00+00:00"}
        with patch.object(history, "search", return_value=({hosts[0]: match}, True, 0, 30)):
            run()
        assert state.checkpoint["entries"][ids[1]]["limit"] == 1
        assert state.checkpoint["entries"][ids[0]]["category"] == "Parked / for sale"
        assert "entries" not in main.public_checkpoint(state)
        assert main.public_checkpoint(state)["window_days"] == 30
        result = client.get("/api/v1/queue", params={"categories": True, "page_type": "Parked / for sale"}).json()
        assert [x["id"] for x in result["items"]] == ids[:1]
        assert result["items"][0]["category"]["page_source"] == "urlscan archive"
        client.post(label.replace(ids[2], ids[0]), json={"category": "Coming soon"}).raise_for_status()
        assert client.get("/api/v1/queue", params={"page_type": "Coming soon"}).json()["totals"]["total"] == 1
        state.checkpoint = dict(state.checkpoint, next_check=0)
        db.commit()
        with patch.object(history, "search", return_value=({}, False, 0, 30)) as search:
            run()
            assert search.call_args.args[1] == [hosts[1]]
            state.checkpoint = dict(state.checkpoint, next_check=0)
            db.commit()
            run()
            assert search.await_count == 1
        assert db.scalar(select(func.count()).select_from(Incident)) == 4
        assert db.scalar(select(func.count()).select_from(Observation)) == 4

        older = worker.get_connector_state(db, b, history.WaybackHistory)
        db.commit()
        archived = dict(category="Promotion", time="2024-01-03T00:00:00+00:00",
                        capture="20240103000000/https://second.test/")
        with patch.object(history.wayback, "lookup", side_effect=error):
            asyncio.run(history.poll_history(db, older, None))
            assert older.status == "degraded"
            assert older.checkpoint["next_check"] > utcnow().timestamp() + 590
            assert older.checkpoint["brands"][b.id]["retrying"] == 1
            assert "category" not in older.checkpoint["entries"][ids[1]]
            older.checkpoint = {}
            db.commit()
        with patch.object(history.wayback, "lookup", return_value=archived) as lookup:
            asyncio.run(history.poll_history(db, older, None))
            lookup.assert_awaited_once_with(None, hosts[1])
            assert "entries" not in main.public_checkpoint(older)
            result = client.get("/api/v1/queue", params={"categories": True, "page_type": "Promotion"}).json()
            assert [x["id"] for x in result["items"]] == ids[1:2]
            assert result["items"][0]["category"]["page_source"] == "Wayback Machine"
            assert result["items"][0]["category"]["page_capture"] == archived["capture"]
            older.checkpoint = dict(older.checkpoint, next_check=0)
            db.commit()
            asyncio.run(history.poll_history(db, older, None))
            assert lookup.await_count == 1
        state.checkpoint = dict(state.checkpoint, entries={ids[1]: match})
        db.commit()
        assert client.get("/api/v1/queue", params={"page_type": "Promotion"}).json()["totals"]["total"] == 0


def test_operator_language_on_unrelated_hostname(client, database, monkeypatch):
    from app.markets import operator_context, title_context
    client.headers.update(HEADERS)
    monkeypatch.setattr(get_settings(), "desktop", True)
    monkeypatch.setattr(get_settings(), "desktop_monitor", True)
    project = client.post(PROJECTS, json=project_data("Testbrand")).json()
    with Session(database) as db:
        b = db.get(ProtectedBrand, project["brand_id"])
        b.project.affiliates = ["partner.test"]
        for n, (host, suffix) in enumerate([
            ("unrelated.test", "online casino"), ("review.test", "online casino review"),
            ("editor.test", "official casino news"), ("one.test", "casino"),
            ("partner.test", "official casino"), ("redirect.test", "official casino"),
            ("affiliate.test", "online casino affiliate"), ("testbrand0.test", "official casino")
        ]):
            title = "Testbrand " + suffix
            payload = dict(title_brand="testbrand", page_category="Other page",
                           observed_at=utcnow().isoformat(), landing_host="other.test" if n == 5 else host,
                           title_context=dict(title_context(title), roles=operator_context(title, "testbrand")))
            worker.persist_finding(db, b, host, "urlscan_titles", str(n), payload)
        db.commit()
        assert list(db.scalars(select(Incident.domain))) == ["unrelated.test"]
    q = client.get("/api/v1/queue", params={"priority": "Review first"}).json()
    assert q["items"][0]["category"]["page_type"] == "Operator language"
    assert q["categories"]["priorities"]["Review first"] == 1
    assert client.get("/api/v1/queue", params={"priority": "bogus"}).status_code == 422


def test_daily_page_watch_and_priority(client, database, monkeypatch):
    from app import page_history as history
    from app.models import IncidentStatus
    client.headers.update(HEADERS)
    monkeypatch.setattr(get_settings(), "desktop", True)
    monkeypatch.setattr(get_settings(), "desktop_monitor", True)
    project = client.post(PROJECTS, json=project_data("Testbrand")).json()
    host = "idle.test"
    iid = client.post("/api/v1/submissions", json={"brand_id": project["brand_id"], "value": host}).json()["id"]

    def queue(priority):
        return client.get("/api/v1/queue", params={"priority": priority, "categories": True}).json()

    with Session(database) as db:
        b = db.get(ProtectedBrand, project["brand_id"])
        db.add(Observation(tenant_id=b.tenant_id, brand_id=b.id, domain=host, source="urlscan",
               raw_payload=dict(landing_host=host, page_category="Parked / for sale",
                                observed_at=(utcnow()-timedelta(days=4)).isoformat()), raw_hash="a"*64))
        state = worker.get_connector_state(db, b, history.PageHistory)
        db.commit()
        assert queue("Watch")["totals"]["total"] == 1
        score = db.get(Incident, iid).risk_score
        def poll():
            state.checkpoint = dict(state.checkpoint, next_check=0)
            db.commit()
            asyncio.run(history.poll_history(db, state, None))
        with patch.object(history, "search", return_value=({}, False, 0, 30)) as search:
            poll()
            poll()
            assert search.await_count == 1
        cp = state.checkpoint
        entry = dict(cp["entries"][iid], checked=utcnow().timestamp()-86401)
        state.checkpoint = dict(cp, entries={iid:entry})
        result = dict(category="Account access", time=utcnow().isoformat())
        with patch.object(history, "search", return_value=({host:result}, False, 0, 30)):
            poll()
        assert queue("Review first")["items"][0]["id"] == iid
        changed = queue("Page changed")["items"][0]["category"]
        assert changed["previous_type"] == "Parked / for sale"
        assert changed["page_type"] == "Account access"
        assert db.get(Incident, iid).risk_score == score
        db.get(Incident, iid).status = IncidentStatus.CLOSED
        db.commit()
        assert queue("Review first")["totals"]["total"] == 0
        assert queue("Resolved")["totals"]["total"] == 1
        client.post(f"/api/v1/incidents/{iid}/page-category", json={"category":"Unknown"}).raise_for_status()
        assert queue("Page changed")["totals"]["total"] == 0


def test_changes_use_capture_order():
    from app.page_history import newest
    a = dict(category="Unavailable", time="2025-01-01T10:00:00+00:00")
    b = dict(category="Promotion", time="2026-01-01T10:00:00+00:00")
    assert newest(a,b) == newest(b,a) == dict(b, inactive=a)
    assert newest(b,dict(a,time="2026-02-01T10:00:00+00:00"))["category"] == "Unavailable"


def test_visual_campaign_overlap_scope_and_revalidation(client, database):
    from app.visual import VisualSimilarity, scope_key
    client.headers.update(HEADERS)
    project, other = [client.post(PROJECTS, json=project_data(n)).json() for n in ("Alphabet", "Betanova")]
    def add(host, p=project):
        return client.post("/api/v1/submissions", json={"brand_id": p["brand_id"], "value": host}).json()["id"]

    hosts = ["alphabet-10.test", "alphabet-11.test", "unrelated.test", "outsider.test"]
    a, b, c, outsider = [add(h) for h in hosts]
    add(hosts[0], other)
    add(hosts[1], other)
    with Session(database) as db:
        brand = db.get(ProtectedBrand, project["brand_id"])
        state = worker.get_connector_state(db, brand, VisualSimilarity)
        def alert(*peers):
            return dict(peers={hosts[i]: "similar" for i in peers}, scan=str(uuid4()), app=False)
        alerts = dict(zip(hosts, [alert(1), alert(0, 2), alert(1), alert(2)]))
        state.checkpoint = {"brands": {brand.id: {"scope": scope_key(brand), "alerts": alerts}}}
        db.commit()

    def queue(**params):
        return client.get("/api/v1/queue", params=dict(include_campaigns=True, size=1, **params)).raise_for_status().json()

    groups = queue()["campaigns"]
    group = next(g for g in groups if g.get("kind") == "visual")
    assert group["domains"] == 3 and "indirect" in group["basis"]
    key = group["key"]
    assert queue(campaign=key, project_id=other["id"])["totals"]["total"] == 0
    assert {r["id"] for r in queue(campaign=key)["eligible"]} == {a,b,c}
    row = queue(campaign=key, query="alphabet-10")["items"][0]
    assert row["visual_campaign_key"] == key and row["campaign_key"] != key
    assert queue(campaign=row["campaign_key"])["totals"]["total"] == 2
    case = dict(project_id=project["id"], campaign=key)
    assert client.post(CASES, json=dict(case, finding_ids=[a,outsider])).status_code == 409
    assert client.post(CASES, json=dict(case, finding_ids=[a,c])).json()["added"] == 2
    assert queue(campaign=key)["eligible"] == [{"id": b,"domain": hosts[1]}]
    with Session(database) as db:
        db.get(ProtectedBrand, project["brand_id"]).project.affiliates = [hosts[2]]
        db.commit()
    assert queue(campaign=key)["totals"]["total"] == 0
    assert client.post(CASES, json=dict(case, finding_ids=[b])).status_code == 409


def test_infrastructure_campaign_evidence_and_revalidation(client, database):
    from app.infrastructure import merge_reports
    client.headers.update(HEADERS)
    project, other = [client.post(PROJECTS, json=project_data(n)).json() for n in ("Alphabet", "Betanova")]
    names = ["first.test", "second.test", "third.test", "fourth.test", "fifth.test"]
    def add(host, p=project):
        return client.post("/api/v1/submissions", json={"brand_id": p["brand_id"], "value": host}).json()["id"]

    a, b, c, d, e = map(add, names)
    add(names[0], other)
    add(names[1], other)

    def report(origin, landing=None, title="Alphabet international login", query="", ip="8.8.8.8", days=0):
        landing = landing or origin
        return dict(_id=str(uuid4()), task=dict(url="https://" + origin,
                    time=(utcnow() - timedelta(days=days)).isoformat()),
                    page=dict(domain=landing, url="https://" + landing + query,
                              status="200", ip=ip, title=title))

    tag = "?btag=code1234&token=secret"
    rows = [report(names[0]), report(names[1], query=tag),
            report(names[2], title="Alphabet new offers", query=tag),
            report(names[3], "promo.test"), report(names[4], "promo.test"),
            report(names[2], days=31), report(names[2], title="Alphabet just a moment"),
            report(names[2], ip="127.0.0.1")]
    data = merge_reports({}, rows, "alphabet")
    assert len(data) == 6 and "hosting" not in data[rows[-1]["_id"]]
    assert all(value not in str(data) for value in ("secret", "code1234", "8.8.8.8", "international"))
    with Session(database) as db:
        brand = db.get(ProtectedBrand, project["brand_id"])
        state = worker.get_connector_state(db, brand, worker.URLScanConnector)
        state.checkpoint = {"brands": {brand.id: {"target": "alphabet", "infrastructure": data}}}
        assert "infrastructure" not in main.public_checkpoint(state)["brands"][brand.id]
        db.commit()

    def queue(**params):
        return client.get("/api/v1/queue", params=dict(include_campaigns=True, **params)).raise_for_status().json()

    groups = [g for g in queue()["campaigns"] if g.get("kind") == "infrastructure"]
    assert len(groups) == 3
    keys = {g["label"].split(" - ")[0]: g["key"] for g in groups}
    for label, expected in (("hosting", {a,b}), ("tracking", {b,c}), ("destination", {d,e})):
        key = keys["Shared " + label]
        result = queue(campaign=key)
        assert {i["id"] for i in result["items"]} == expected
        assert all(key in i["infrastructure_keys"] for i in result["items"])
        assert not queue(campaign=key, project_id=other["id"])["items"]
    case = dict(project_id=project["id"], campaign=keys["Shared hosting"])
    assert client.post(CASES, json=dict(case, finding_ids=[a,c])).status_code == 409
    assert client.post(CASES, json=dict(case, finding_ids=[a,b])).json()["added"] == 2
    with Session(database) as db:
        db.get(ProtectedBrand, project["brand_id"]).project.affiliates = ["promo.test"]
        db.commit()
    assert client.post(CASES, json=dict(case, campaign=key, finding_ids=[d,e])).status_code == 409


def test_market_search_is_read_only_and_public_is_optional(client, database):
    from app.market_search import match_name
    from app.models import Observation
    import httpx

    assert match_name("alhpabet.co.uk", "alphabet") == "Similar spelling"
    assert match_name("alpha-bet.ro", "alphabet") == "Exact label"
    assert match_name("alphabet-bonus.com", "alphabet") == "Name in host"
    assert not match_name("unrelated.alphabet", "alphabet")
    client.headers.update(HEADERS)
    project = client.post(PROJECTS, json=project_data("Alphabet")).json()
    client.post("/api/v1/submissions", json={"brand_id": project["brand_id"], "value": "alpha-bet.co.uk"}).raise_for_status()
    path = PROJECTS + "/market-search"
    payload = {"name": "Alpha Bet", "market": "UK"}
    with Session(database) as db:
        before = db.scalar(select(func.count()).select_from(Observation))
    with patch("app.market_search.httpx.get") as get:
        local = client.post(path, json=payload).raise_for_status().json()
        get.assert_not_called()
        assert local["existing"] == ["Alphabet"]
        assert local["local"] and local["results"][0]["domain"] == "alpha-bet.co.uk"
        assert client.post(path, json={"name":"**"}).status_code == 422
        assert client.post(path, json=dict(payload, market="bad")).status_code == 422
        payload["public"] = True
        scan = str(uuid4())
        get.return_value.json.return_value = {"results": [
            {"_id": scan, "page": {"domain":"other.test","title":"Alpha Bet login"},
             "task":{"domain":"elsewhere.test"}}]}
        result = client.post(path, json=payload).raise_for_status().json()
        assert result["total"] == local["total"] + 1
        assert any(row["scan"] == scan and row["reason"] == "Page title" for row in result["results"])
        get.side_effect = httpx.ReadTimeout("timeout")
        assert client.post(path, json=payload).json() == dict(local, public="unavailable")
    with Session(database) as db:
        assert db.scalar(select(func.count()).select_from(Observation)) == before


def test_market_sources_require_explicit_consent(client):
    client.headers.update(HEADERS)
    path = PROJECTS + "/market-sources"
    payload = {"name":"Example", "market":"UK"}
    with patch("app.market_sources.public_sources", new_callable=AsyncMock, return_value={"domains":[]}) as lookup:
        assert client.post(path, json=payload).status_code == 422
        assert client.post(path, json=dict(payload, public=True, market="bad")).status_code == 422
        lookup.assert_not_awaited()
        assert client.post(path, json=dict(payload, public=True)).json() == {"domains":[]}
        lookup.assert_awaited_once_with("Example", "GB")
