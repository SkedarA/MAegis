import asyncio
from itertools import groupby
import httpx
import hashlib
import json
import logging
import os
import socket
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_, select, update

from .brand_schedule import due_brands, next_check
from .job_queue import LEASE_SECONDS, claim, finish
from .inbox import deliver_inbox
from .candidate_schedule import brand_checkpoint, rotating_batch, with_brand_checkpoint
from .connectors import CZDSZoneConnector, CertificateTransparencyConnector, DNSCandidateConnector, RDAPRegistrationConnector, URLScanConnector, fetch_rdap
from .config import get_settings
from .database import SessionLocal
from .daily_ct import DailyCT
from .visual import VisualSimilarity, scope_key
from .page_history import PageHistory, WaybackHistory, poll_history
from .hosted_ct import HostedCT
from .live_ct import LiveCT, active_logs, starting_index, INTERVAL as LIVE_INTERVAL
from .markets import FEEDS, market_keywords
from .detection import GeneratedCandidate, Signal, analyze_domain, generate_candidate_variants, is_official_domain
from .enrichment import enrichment_signals, fetch_dns, fetch_tls
from .domain_names import normalize_domain
from .findings import apply_score, lock_domain, resolve_finding
from .incident_policy import CERTIFICATE_SOURCES, assess_observation, combined_title_evidence, should_create_incident
from .models import BackgroundJob, Candidate, EvidenceItem, Incident, Observation, Project, ProtectedBrand, SourceConnector, WorkerHeartbeat, new_id, utcnow
from .reports import REPORT_SOURCES, PhishingReports, PhishingArmy, NewlyDetected, CertPolska, RomaniaSnapshot, PhishTank
from .connectors import URLScanTitles
from .scoring import score_signals


WORKER_NAME = "discovery"
PERSISTENT_SOURCE_SIGNALS = {"threat_feed_verdict", "generated_candidate", "fresh_registration_window"}


def update_worker_heartbeat(
    instance_id: str,
    status: str,
    *,
    cycle_started_at: datetime | None = None,
    cycle_completed_at: datetime | None = None,
    cycle_count: int | None = None,
    last_error: str | None = None,
    details: dict | None = None,
) -> None:
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        heartbeat = db.get(WorkerHeartbeat, WORKER_NAME)
        if heartbeat is None:
            heartbeat = WorkerHeartbeat(worker_name=WORKER_NAME, instance_id=instance_id, started_at=now)
            db.add(heartbeat)
        heartbeat.instance_id = instance_id
        heartbeat.status = status
        heartbeat.last_seen_at = now
        if cycle_started_at is not None:
            heartbeat.last_cycle_started_at = cycle_started_at
        if cycle_completed_at is not None:
            heartbeat.last_cycle_completed_at = cycle_completed_at
        if cycle_count is not None:
            heartbeat.cycle_count = cycle_count
        heartbeat.last_error = last_error
        if details is not None:
            heartbeat.details = details
        db.commit()


def get_connector_state(db, brand: ProtectedBrand, connector) -> SourceConnector:
    state = db.scalar(
        select(SourceConnector).where(
            SourceConnector.tenant_id == brand.tenant_id,
            SourceConnector.connector_type == connector.name,
        )
    )
    if state is None:
        state = SourceConnector(
            tenant_id=brand.tenant_id,
            connector_type=connector.name,
            enabled=True,
            status="configured",
        )
        db.add(state)
        db.flush()
    return state


def persist_finding(db, brand: ProtectedBrand, domain: str, source: str, raw_hash: str, payload: dict, connector_version: str = "1.0") -> bool:
    ascii_domain, unicode_domain = normalize_domain(domain)
    lock_domain(db, brand, ascii_domain)
    observation = db.scalar(
        select(Observation).where(
            Observation.tenant_id == brand.tenant_id,
            Observation.brand_id == brand.id,
            Observation.domain == ascii_domain,
            Observation.source == source,
            Observation.raw_hash == raw_hash,
        )
    )
    if observation:
        return False
    db.add(
        Observation(
            tenant_id=brand.tenant_id,
            brand_id=brand.id,
            source=source,
            domain=ascii_domain,
            url=payload.get("submitted_url") or payload.get("url"),
            raw_hash=raw_hash,
            raw_payload=payload,
            connector_version=connector_version,
        )
    )
    if source == "screenshot_review" and db.scalar(select(Incident.id).where(
            Incident.tenant_id == brand.tenant_id, Incident.brand_id == brand.id, Incident.domain == ascii_domain)):
        # Evidence can change priority, never reopen a decision or replace an existing score.
        return True
    signals = analyze_domain(ascii_domain, unicode_domain, brand.name, brand.official_domains, keywords=market_keywords(brand))
    result = assess_observation(signals, payload, brand=brand, domain=ascii_domain, source=source)
    if should_create_incident(brand.canonical_name, result.contributions, result.score):
        save_scored_finding(db, brand, ascii_domain, unicode_domain, source, raw_hash, payload, result)
    elif source == "urlscan_titles" or source in CERTIFICATE_SOURCES or source in FEEDS:
        # Autoflush includes this observation. Only evaluate a new pair when
        # there is no prior case, including a terminal analyst decision.
        if db.scalar(select(Incident.id).where(Incident.tenant_id == brand.tenant_id,
                     Incident.brand_id == brand.id, Incident.domain == ascii_domain)):
            return True
        rows = db.scalars(select(Observation).where(
            Observation.tenant_id == brand.tenant_id, Observation.brand_id == brand.id,
            Observation.domain == ascii_domain,
            Observation.source.in_(CERTIFICATE_SOURCES | FEEDS | {"urlscan_titles"})))
        combined = combined_title_evidence(signals, brand, ascii_domain, rows)
        if combined:
            scored, (primary, supporting) = combined
            save_scored_finding(db, brand, ascii_domain, unicode_domain, primary.source,
                                primary.raw_hash, primary.raw_payload, scored, supporting=supporting)
    return True


def save_scored_finding(db, brand, ascii_domain, unicode_domain, source, raw_hash, payload, result, *, supporting=None):
    signals = result.contributions
    incident, candidate, created = resolve_finding(db, brand, ascii_domain, unicode_domain, source)
    if not created:
        current_signal_names = {signal.name for signal in signals}
        retained_evidence = [
            Signal(contribution.signal, contribution.value, contribution.weight, contribution.explanation)
            for contribution in incident.contributions
            if (contribution.signal.startswith("enrichment.") or contribution.signal in PERSISTENT_SOURCE_SIGNALS)
            and contribution.signal not in current_signal_names
        ]
        result = score_signals(signals + retained_evidence, evidence_sources=2 if retained_evidence else 1)
    db.add(EvidenceItem(tenant_id=brand.tenant_id, incident_id=incident.id, evidence_type="source_observation", source=source, payload=payload, raw_hash=raw_hash))
    if supporting is not None:
        db.add(EvidenceItem(tenant_id=brand.tenant_id, incident_id=incident.id, evidence_type="source_observation",
                            source=supporting.source, payload=supporting.raw_payload, raw_hash=supporting.raw_hash))
    apply_score(db, incident, candidate, result, source)


def review_saved_matches(db, brand, *, apply=False):
    """Preview or create missing alerts from saved evidence without altering prior decisions."""
    if not get_settings().desktop_monitor or brand.project.status != "active":
        raise ValueError("An active desktop monitoring project is required")
    scope = (Incident.tenant_id == brand.tenant_id, Incident.brand_id == brand.id)
    seen = set(db.scalars(select(Incident.domain).where(*scope)))
    rows = db.scalars(select(Observation).where(
        Observation.tenant_id == brand.tenant_id, Observation.brand_id == brand.id,
    ).order_by(Observation.domain, Observation.observed_at.desc(), Observation.id))
    matches = {}
    keywords = market_keywords(brand)
    for host, group in groupby(rows, key=lambda row: row.domain):
        if host in seen:
            continue
        domain, display = normalize_domain(host)
        base = analyze_domain(domain, display, brand.name, brand.official_domains, keywords)
        evidence = list(group)
        for row in evidence:
            if not isinstance(row.raw_payload, dict):
                continue
            result = assess_observation(base, row.raw_payload, at=row.observed_at,
                                        brand=brand, domain=domain, source=row.source)
            if not should_create_incident(brand.canonical_name, result.contributions, result.score):
                continue
            if domain not in matches or result.score > matches[domain][0].score:
                matches[domain] = (result, display, row, None)
        if domain not in matches:
            combined = combined_title_evidence(base, brand, domain, evidence)
            if combined:
                scored, (primary, supporting) = combined
                matches[domain] = (scored, display, primary, supporting)
    planned = {}
    for domain, (result, display, row, supporting) in matches.items():
        if apply:
            lock_domain(db, brand, domain)
            if db.scalar(select(Incident.id).where(*scope, Incident.domain == domain)):
                continue
            save_scored_finding(db, brand, domain, display, row.source, row.raw_hash, row.raw_payload, result, supporting=supporting)
        planned[domain] = result.score
    return planned



def pending_scan(project, stage):
    scan = project.initial_scan or {}
    return scan.get("id") if scan.get(stage) in ("queued", "running") else None


def scan_progress(db, project_id, scan_id, stage, status, **details):
    if not scan_id:
        return False
    project = db.get(Project, project_id, populate_existing=True, with_for_update=True)
    if not project or project.status != "active" or pending_scan(project, stage) != scan_id:
        return False
    project.initial_scan = {**project.initial_scan, stage: status, **details}
    db.commit()
    return True


def finish_scan_stage(db, project_id, scan_id, stage, outcomes, generation):
    status = scan_status(outcomes)
    if scan_id:
        scan_progress(db, project_id, scan_id, stage, status)
    elif generation and status == "complete":
        # A later scheduled check can recover an incomplete initial check.
        project = db.get(Project, project_id, populate_existing=True, with_for_update=True)
        scan = project.initial_scan or {}
        if project.status == "active" and scan.get("id") == generation and scan.get(stage) in ("partial", "disabled"):
            project.initial_scan = {**scan, stage: status}
            db.commit()


def scan_status(outcomes):
    if not outcomes:
        return "disabled"
    return "complete" if all(outcomes) else "partial"


async def scan_saved(db, brand):
    project_id = brand.project_id
    scan_id = pending_scan(brand.project, "saved")
    if not scan_progress(db, project_id, scan_id, "saved", "running"):
        return
    try:
        # Only reuse publicly collected hostnames in this workspace. Other projects'
        # private imports, notes, verdicts and project-specific evidence stay private.
        domains = list(db.scalars(select(Observation.domain).where(
            Observation.tenant_id == brand.tenant_id, Observation.source.in_(REPORT_SOURCES),
            Observation.brand_id != brand.id,
        ).distinct()))
        known = set(db.scalars(select(Observation.domain).where(
            Observation.tenant_id == brand.tenant_id, Observation.brand_id == brand.id)))
        target = brand.canonical_name
        db.commit()
        candidates = await asyncio.to_thread(lambda: [
            row.domain for row in PhishingReports().matches(domains, target) if row.domain not in known
        ])
        db.refresh(brand)
        db.refresh(brand.project)
        if pending_scan(brand.project, "saved") != scan_id or not brand.monitoring_enabled:
            db.rollback()
            return
        review_saved_matches(db, brand, apply=True)
        for domain in candidates:
            if is_official_domain(domain, brand.official_domains):
                continue
            payload = {"domain": domain}
            digest = hashlib.sha256(domain.encode()).hexdigest()
            persist_finding(db, brand, domain, "saved_domains", digest, payload)
        if not scan_progress(db, project_id, scan_id, "saved", "complete", checked=len(domains)):
            db.rollback()
    except Exception:
        db.rollback()
        scan_progress(db, project_id, scan_id, "saved", "partial")
        logging.exception("Initial saved domain check failed")


async def saved_domain_loop():
    while True:
        try:
            with SessionLocal() as db:
                for brand in live_brands(db, get_settings().tenant_id):
                    if pending_scan(brand.project, "saved"):
                        await scan_saved(db, brand)
        except Exception:
            logging.exception("Saved domain queue unavailable")
        await asyncio.sleep(4)


async def wait_for_scan(stage, seconds):
    deadline = asyncio.get_running_loop().time() + seconds
    while (remaining := deadline - asyncio.get_running_loop().time()) > 0:
        await asyncio.sleep(min(4, remaining))
        try:
            with SessionLocal() as db:
                if any(pending_scan(b.project, stage) for b in live_brands(db, get_settings().tenant_id)):
                    return
        except Exception:
            logging.exception("Initial discovery queue unavailable")


async def poll_live_sources() -> None:
    settings = get_settings()
    with SessionLocal() as db:
        started = utcnow()
        brands = due_brands(db, settings, started)
        for brand in brands:
            project = brand.project
            project_id, token = project.id, new_id()
            # Reserve the next slot before polling so a restart continues with other due projects.
            claimed = db.execute(update(Project).execution_options(synchronize_session="fetch").where(
                Project.id == project_id, Project.status == "active", Project.check_token == project.check_token,
                or_(Project.next_check_at.is_(None), Project.next_check_at <= started),
            ).values(check_state="running", check_token=token, next_check_at=next_check(project, settings, utcnow())))
            if not claimed.rowcount:
                db.rollback()
                continue
            db.commit()
            current = update(Project).where(
                Project.id == project_id, Project.status == "active", Project.check_token == token,
            )
            generation = (project.initial_scan or {}).get("id")
            scan_id = pending_scan(project, "reports")
            scan_progress(db, project_id, scan_id, "reports", "running")
            outcomes = []
            try:
                await poll_brand(db, brand, settings, outcomes, token)
            except Exception:
                db.rollback()
                db.execute(current.values(check_state="degraded"))
                db.commit()
                scan_progress(db, project_id, scan_id, "reports", "partial")
                raise
            current = current.values(next_check_at=next_check(project, settings, utcnow()))
            if outcomes and all(outcomes):
                db.execute(current.values(check_state="complete", last_success_at=datetime.now(timezone.utc)))
            else:
                db.execute(current.values(check_state="degraded" if outcomes else "no_sources"))
            db.commit()
            finish_scan_stage(db, project_id, scan_id, "reports", outcomes, generation)


def still_active(db, brand, token):
    return db.scalar(select(Project.id).where(
        Project.id == brand.project_id, Project.status == "active", Project.check_token == token,
    )) is not None


def source_status(state, desktop, error):
    if desktop:
        warnings = [f"{item.get('label', 'Project')}: {item['warning']}"
                    for item in state.checkpoint.get("brands", {}).values() if item.get("warning")]
        error = " · ".join(warnings)[:1000] or None
    state.status = "degraded" if error else "healthy"
    state.last_error = error


async def poll_source(db, brand, settings, outcomes, token, connector, target, *, initial=None):
    def current():
        if initial:
            project = db.get(Project, brand.project_id, populate_existing=True)
            if not project or (project.initial_scan or {}).get("id") != initial:
                return False
        if token is not None:
            return still_active(db, brand, token)
        # Background certificates can overlap a regular poll changing check_token.
        return db.scalar(select(ProtectedBrand.id).join(Project).where(
            ProtectedBrand.id == brand.id, ProtectedBrand.canonical_name == target,
            Project.status == "active", ProtectedBrand.monitoring_enabled.is_(True),
        )) is not None

    if not current():
        return
    state = get_connector_state(db, brand, connector)
    if not state.enabled:
        return
    checkpoint = brand_checkpoint(state.checkpoint, brand.id)
    if initial and connector.name == "certificate_transparency":
        # Request both history searches first, including recently expired names.
        since = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        if checkpoint.get("target") != target:
            checkpoint = {}
        since = min(since, checkpoint.get("failed_since") or since)
        checkpoint = {**checkpoint, "target": target, "failed_since": since}
    if connector.name == "urlscan_titles" and checkpoint.get("title_rules") != 2:
        checkpoint = {}
    if not initial and settings.desktop_monitor and getattr(connector, "interval", 0) and checkpoint.get("target") == target:
        last = checkpoint.get("last_poll")
        if last and not checkpoint.get("warning") and (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds() < connector.interval:
            outcomes.append(True)
            return
    if settings.desktop_monitor:
        db.commit()  # Release the SQLite writer before awaiting a provider.
    try:
        observations, next_checkpoint = await connector.fetch(target, checkpoint)
        if not current():
            db.rollback()
            return
        db.refresh(state)
        db.refresh(brand)
        if not state.enabled:
            db.rollback()
            return
        stored = 0
        for observation in observations:
            payload = observation.payload
            if settings.desktop_monitor:
                if is_official_domain(observation.domain, brand.official_domains):
                    continue
                payload = {key: payload[key] for key in ("scan_id", "landing_host", "page_category", "observed_at", "phishing_report", "onjn_snapshot", "path_brand", "title_brand", "title_context", "dataset_at", "ct_log", "ct_shard", "ct_tile", "id", "not_before", "not_after") if key in payload}
                payload["domain"] = observation.domain
                if ((observation.payload.get("verdicts") or {}).get("overall") or {}).get("malicious") is True:
                    payload["verdicts"] = {"overall": {"malicious": True}}
            digest = connector.observation(connector.name, observation.domain, payload).raw_hash if settings.desktop_monitor else observation.raw_hash
            if persist_finding(db, brand, observation.domain, observation.source, digest, payload, connector.version):
                stored += 1
        warning = next_checkpoint.get("warning")
        next_checkpoint["label"] = brand.name
        next_checkpoint["target"] = target
        state.checkpoint = with_brand_checkpoint(state.checkpoint, brand.id, next_checkpoint)
        state.last_success_at = datetime.now(timezone.utc)
        state.observations_seen += stored if settings.desktop_monitor else len(observations)
        source_status(state, settings.desktop_monitor, warning)
        db.commit()
        outcomes.append(not warning)
    except Exception as exc:
        outcomes.append(False)
        db.rollback()
        if not current():
            return
        state = get_connector_state(db, brand, connector)
        db.refresh(state)
        if not state.enabled:
            return
        error = str(exc)[:240] or type(exc).__name__
        if settings.desktop_monitor:
            error = (f"HTTP {exc.response.status_code}" if hasattr(exc, "response")
                     else str(exc)[:100] if isinstance(exc, ValueError) else type(exc).__name__)
            if connector.name == "certificate_transparency":
                # Preserve the oldest outstanding search even if both plans fail
                # on the next sweep. Never inherit a renamed brand's cursor.
                if checkpoint.get("target", target) != target:
                    checkpoint = {}
                dates = [checkpoint.get("failed_since"), checkpoint.get("last_poll")]
                for search in checkpoint.get("searches", {}).values():
                    dates.extend([search.get("gap_since"), search.get("last_poll")])
                checkpoint["failed_since"] = min((d for d in dates if d), default=datetime.now(timezone.utc).isoformat())
            if connector.name == "daily_ct":
                if checkpoint.get("target") != target:
                    checkpoint = {"target": target}
                if not checkpoint.get("snapshot"):
                    yesterday = datetime.now(timezone.utc).date() - timedelta(days=1)
                    checkpoint.setdefault("first_due", yesterday.isoformat())
            state.checkpoint = with_brand_checkpoint(state.checkpoint, brand.id,
                dict(checkpoint, label=brand.name, warning=error))
        source_status(state, settings.desktop_monitor, error)
        db.commit()


def live_brands(db, tenant):
    return db.scalars(select(ProtectedBrand).join(Project).where(
        Project.tenant_id == tenant, Project.status == "active",
        ProtectedBrand.tenant_id == tenant, ProtectedBrand.monitoring_enabled.is_(True)
    )).all()


def live_state(db, tenant):
    return db.scalar(select(SourceConnector).where(
        SourceConnector.tenant_id == tenant, SourceConnector.connector_type == LiveCT.name))


def record_log(state, key, values):
    logs = dict(state.checkpoint.get("streams", {}))
    logs[key] = {**logs.get(key, {}), **values}
    state.checkpoint = {**state.checkpoint, "streams": logs}
    errors = [f"{name}: {row['warning']}" for name, row in logs.items() if row.get("warning")]
    if state.checkpoint.get("catalog_error"):
        errors.append(state.checkpoint["catalog_error"])
    source_status(state, False, " · ".join(errors)[:1000] or None)


def commit_live_range(db, tenant, key, connector, start, end, size, latest):
    state = live_state(db, tenant)
    if not state.enabled or state.checkpoint["streams"][key]["next"] != start:
        return
    brands = live_brands(db, tenant)
    if not brands:
        return
    now = datetime.now(timezone.utc)
    day = now.date().isoformat()
    old = state.checkpoint.get("brands", {})
    coverage = {}
    for brand in brands:
        previous = old.get(brand.id, {})
        if previous.get("target") != brand.canonical_name or previous.get("day") != day:
            previous = {}
        for row in connector.matches(connector.hosts_seen, brand.canonical_name):
            if is_official_domain(row.domain, brand.official_domains):
                continue
            if persist_finding(db, brand, row.domain, row.source, row.raw_hash, row.payload, connector.version):
                state.observations_seen += 1
        coverage[brand.id] = dict(target=brand.canonical_name, label=brand.name, day=day,
            last_poll=now.isoformat(), certificates=previous.get("certificates", 0) + end - start,
            hosts_checked=previous.get("hosts_checked", 0) + len(connector.hosts_seen))
    checkpoint = state.checkpoint
    used = checkpoint.get("bytes", 0) if checkpoint.get("day") == day else 0
    state.checkpoint = {**checkpoint, "brands": coverage, "day": day, "bytes": used + connector.transferred}
    update_log = {"next": end, "head": size, "checked": now.isoformat(), "warning": None}
    if latest:
        update_log["latest_entry"] = latest
    record_log(state, key, update_log)
    state.last_success_at = now
    # The cursor, observations, and incident changes must survive or roll back together.
    db.commit()


async def follow_log(client, tenant, key, limit):
    connector = LiveCT(key)
    try:
        size = await connector.head(client)
        with SessionLocal() as db:
            state = live_state(db, tenant)
            if not state.enabled:
                return False
            position = state.checkpoint.get("streams", {}).get(key, {})
            start = position.get("next")
            if start is None:
                start = starting_index(state.checkpoint, key, size)
                record_log(state, key, {"next": start, "head": size})
                db.commit()
        end, latest = await connector.read_range(client, start, size, datetime.now(timezone.utc), limit)
        with SessionLocal() as db:
            commit_live_range(db, tenant, key, connector, start, end, size, latest)
        return end < size
    except Exception as exc:
        error = f"HTTP {exc.response.status_code}" if isinstance(exc, httpx.HTTPStatusError) else type(exc).__name__
        with SessionLocal() as db:
            state = live_state(db, tenant)
            if state.enabled:
                record_log(state, key, {"warning": error})
                db.commit()
        return False


async def poll_visual(db, brand, *, force=False):
    """Run an independent, bounded archive check without holding the SQLite writer."""
    tenant = brand.tenant_id
    target = brand.canonical_name
    project = brand.project
    if project.status != "active" or not brand.monitoring_enabled or not brand.official_domains:
        return
    state = get_connector_state(db, brand, VisualSimilarity)
    db.commit()
    if not state.enabled:
        return
    checkpoint = brand_checkpoint(state.checkpoint, brand.id)
    now = utcnow()
    if not force and checkpoint.get("next_check") and checkpoint.get("scope") == scope_key(brand):
        if datetime.fromisoformat(checkpoint["next_check"]) > now:
            return

    candidates = []
    archive = db.scalar(select(SourceConnector.checkpoint).where(
        SourceConnector.tenant_id == tenant, SourceConnector.connector_type == PageHistory.name))
    entries = (archive or {}).get("entries", {})
    for iid, domain in db.execute(select(Incident.id, Incident.domain).where(
            Incident.tenant_id == tenant, Incident.brand_id == brand.id)):
        entry = entries.get(iid, {})
        if entry.get("scan"):
            candidates.append((entry["time"], entry["scan"], domain))
    rows = db.execute(select(Observation.domain, Observation.source, Observation.raw_payload).where(
        Observation.tenant_id == tenant, Observation.brand_id == brand.id,
        Observation.source.in_(("urlscan_titles", "urlscan")),
    ).order_by(Observation.observed_at.desc(), Observation.id).limit(5000))
    for domain, source, payload in rows:
        if not isinstance(payload, dict):
            continue
        if source == "urlscan_titles" and payload.get("title_brand") != target:
            continue
        if source == "urlscan" and payload.get("landing_host") != domain:
            continue
        if (payload.get("landing_host") or payload.get("page_domain") or domain) != domain:
            continue
        scan = payload.get("scan_id")
        if isinstance(scan, str):
            candidates.append((str(payload.get("observed_at") or ""), scan, domain))
    connector = VisualSimilarity(brand, [(scan, host) for _, scan, host in sorted(candidates, reverse=True)])
    db.commit()
    try:
        results, updated = await connector.fetch(target, checkpoint)
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        reason = f"HTTP {exc.response.status_code}" if isinstance(exc, httpx.HTTPStatusError) else type(exc).__name__
        results = []
        updated = dict(checkpoint) if checkpoint.get("scope") == connector.scope else {"scope": connector.scope}
        updated.update(warning=f"Visual archive unavailable ({reason})")
    db.refresh(state)
    db.refresh(brand)
    db.refresh(project)
    if (not state.enabled or project.status != "active" or not brand.monitoring_enabled
            or scope_key(brand) != connector.scope or set(project.affiliates or []) != connector.affiliates
            or checkpoint != brand_checkpoint(state.checkpoint, brand.id)):
        db.rollback()
        return
    for row in results:
        if persist_finding(db, brand, row.domain, row.source, row.raw_hash, row.payload, connector.version):
            state.observations_seen += 1
    if not updated.get("warning"):
        state.last_success_at = utcnow()
    delay = 15 if updated.get("pending") else 60
    updated.update(label=brand.name, target=target, next_check=(utcnow() + timedelta(minutes=delay)).isoformat())
    state.checkpoint = with_brand_checkpoint(state.checkpoint, brand.id, updated)
    source_status(state, True, updated.get("warning"))
    db.commit()


async def page_history_loop(source=PageHistory):
    async with httpx.AsyncClient(timeout=30, follow_redirects=False) as client:
        while True:
            try:
                with SessionLocal() as db:
                    brands = live_brands(db, get_settings().tenant_id)
                    if brands:
                        state = get_connector_state(db, brands[0], source)
                        db.commit()
                        await poll_history(db, state, client)
            except Exception:
                logging.exception("%s check interrupted", source.name)
            await asyncio.sleep(10 if source is WaybackHistory else 60)


async def visual_loop():
    while True:
        try:
            with SessionLocal() as db:
                for brand in live_brands(db, get_settings().tenant_id):
                    if not pending_scan(brand.project, "reports"):
                        await poll_visual(db, brand)
        except Exception:
            logging.exception("Visual archive check interrupted")
        await asyncio.sleep(60)


async def desktop_live_ct():
    tenant = get_settings().tenant_id
    limit = asyncio.Semaphore(6)
    async with httpx.AsyncClient(timeout=15, headers={"Accept-Encoding": "gzip, identity"},
                                 follow_redirects=False) as client:
        while True:
            delay = LIVE_INTERVAL
            try:
                with SessionLocal() as db:
                    brands = live_brands(db, tenant)
                    state = get_connector_state(db, brands[0], LiveCT) if brands else None
                    enabled = state and state.enabled
                    checkpoint = state.checkpoint if enabled else {}
                    db.commit()
                if enabled:
                    now = datetime.now(timezone.utc)
                    keys = checkpoint.get("catalog", [])
                    if not keys or now.timestamp() - checkpoint.get("catalog_at", 0) > 21600:
                        try:
                            keys = await active_logs(client)
                            catalog = {"catalog": keys, "catalog_at": now.timestamp(), "catalog_error": None}
                        except Exception:
                            catalog = {"catalog_error": "CT catalog unavailable"}
                        with SessionLocal() as db:
                            state = live_state(db, tenant)
                            state.checkpoint = {**state.checkpoint, **catalog}
                            if catalog["catalog_error"] and state.enabled:
                                source_status(state, False, catalog["catalog_error"])
                            db.commit()
                    # Finish any saved backlog even if a shard retired while offline.
                    pending = [k for k, v in checkpoint.get("streams", {}).items()
                               if v.get("next", 0) < v.get("head", 0)]
                    results = await asyncio.gather(*(follow_log(client, tenant, key, limit)
                                                     for key in sorted(set(keys + pending))))
                    if any(results):
                        delay = 1
            except Exception:
                logging.exception("Live CT cycle interrupted")
            await asyncio.sleep(delay)


async def desktop_certificates(*, daily=False, initial_only=False, primary=None):
    """Keep certificate providers independent from each other and the reports schedule."""
    settings = get_settings()
    stage = "daily" if daily else "certificates"
    connector = DailyCT() if daily else (primary or CertificateTransparencyConnector(extended=True))
    if not daily:
        connector.interval = settings.discovery_poll_interval_seconds
    due = 0
    try:
        while True:
            regular = not initial_only and asyncio.get_running_loop().time() >= due
            try:
                if daily and regular:
                    connector.files = None
                with SessionLocal() as db:
                    brands = live_brands(db, settings.tenant_id)
                    brands.sort(key=lambda brand: not pending_scan(brand.project, stage))
                    for brand in brands:
                        project_id = brand.project_id
                        generation = (brand.project.initial_scan or {}).get("id")
                        scan_id = pending_scan(brand.project, stage)
                        if not daily and bool(scan_id) != initial_only:
                            continue
                        if not regular and not scan_id:
                            continue
                        if scan_id and not scan_progress(db, project_id, scan_id, stage, "running"):
                            continue
                        outcomes = []
                        await poll_source(db, brand, settings, outcomes, None, connector,
                                          brand.canonical_name, initial=scan_id)
                        db.rollback()
                        finish_scan_stage(db, project_id, scan_id, stage, outcomes, generation)
            except Exception:
                logging.exception("Certificate cycle interrupted for %s", connector.name)
            if regular:
                due = asyncio.get_running_loop().time() + (3600 if daily else min(300, settings.discovery_poll_interval_seconds))
            if initial_only:
                await wait_for_scan(stage, 300)
            elif daily:
                await wait_for_scan(stage, max(1, due - asyncio.get_running_loop().time()))
            else:
                await asyncio.sleep(min(300, settings.discovery_poll_interval_seconds))
    finally:
        if daily:
            connector.cache.cleanup()


async def poll_brand(db, brand, settings, outcomes, token):
    live_connectors = [
        (CertificateTransparencyConnector(), brand.canonical_name),
        (URLScanConnector(), brand.canonical_name),
        (CZDSZoneConnector(), brand.canonical_name),
    ]
    if settings.desktop_monitor:
        live_connectors = [(source, brand.canonical_name) for source in (
            URLScanConnector(), PhishingReports(), PhishingArmy(), NewlyDetected(),
            RomaniaSnapshot(), CertPolska(), PhishTank(), URLScanTitles(), HostedCT(),
        )]
    for connector, target in live_connectors:
        await poll_source(db, brand, settings, outcomes, token, connector, target)

    if settings.desktop_monitor:
        return
    variants = [
        item
        for item in generate_candidate_variants(
            brand.name,
            keywords=brand.keywords,
            limit=settings.max_generated_candidates,
        )
        if not is_official_domain(item.domain, brand.official_domains)
    ]
    await poll_generated_candidates(db, brand, DNSCandidateConnector(), variants, settings.discovery_dns_batch_size, outcomes, token)
    await poll_generated_candidates(
        db,
        brand,
        RDAPRegistrationConnector(settings.fresh_registration_max_age_days),
        variants,
        settings.discovery_rdap_batch_size, outcomes, token,
    )


async def poll_generated_candidates(
    db,
    brand: ProtectedBrand,
    connector,
    variants: list[GeneratedCandidate],
    batch_size: int,
    outcomes: list[bool],
    token: str,
) -> None:
    state = get_connector_state(db, brand, connector)
    if not state.enabled:
        return
    checkpoint = brand_checkpoint(state.checkpoint, brand.id)
    cursor = int(checkpoint.get("cursor", 0))
    batch, _ = rotating_batch(variants, cursor, batch_size)
    attempted = 0
    observations_seen = 0
    failure: Exception | None = None
    for variant in batch:
        if not still_active(db, brand, token):
            db.rollback()
            return
        try:
            observations, _ = await connector.fetch(variant.domain, {})
        except Exception as exc:
            failure = exc
            break
        attempted += 1
        for observation in observations:
            payload = {**observation.payload, "candidate_generation": variant.evidence()}
            persist_finding(
                db,
                brand,
                observation.domain,
                observation.source,
                observation.raw_hash,
                payload,
                connector.version,
            )
            observations_seen += 1
    if not still_active(db, brand, token):
        db.rollback()
        return
    outcomes.append(failure is None)
    _, next_cursor = rotating_batch(variants, cursor, attempted)
    next_checkpoint = {
        "cursor": next_cursor,
        "pool_size": len(variants),
        "last_poll": datetime.now(timezone.utc).isoformat(),
    }
    state.checkpoint = with_brand_checkpoint(state.checkpoint, brand.id, next_checkpoint)
    state.observations_seen += observations_seen
    state.last_success_at = datetime.now(timezone.utc) if failure is None else state.last_success_at
    state.status = "degraded" if failure else "healthy"
    state.last_error = str(failure)[:1000] if failure else None
    db.commit()


async def process_jobs() -> bool:
    tenant = get_settings().tenant_id
    with SessionLocal() as db:
        job = claim(db, tenant)
        if job is None:
            return False
        identity = (tenant, job.id, job.lease_id, job.attempts)
        try:
            async with asyncio.timeout(LEASE_SECONDS - 30):
                await enrich_incident(db, job)
            finish(db, *identity)
        except Exception as exc:
            finish(db, *identity, error=exc)
        return True


async def queue_loop():
    while True:
        try:
            processed = await process_jobs()
        except Exception as exc:
            logging.error("Queue temporarily unavailable (%s)", type(exc).__name__)
            processed = False
        await asyncio.sleep(0 if processed else 5)


async def inbox_loop():
    while True:
        try:
            with SessionLocal() as db:
                deliver_inbox(db, get_settings().tenant_id)
        except Exception as exc:
            logging.error("Inbox temporarily unavailable (%s)", type(exc).__name__)
        await asyncio.sleep(60)


def add_evidence(db, job: BackgroundJob, evidence_type: str, source: str, payload: dict) -> None:
    raw_hash = hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()
    existing = db.scalar(
        select(EvidenceItem.id).where(
            EvidenceItem.incident_id == job.payload["incident_id"],
            EvidenceItem.evidence_type == evidence_type,
            EvidenceItem.raw_hash == raw_hash,
        )
    )
    if not existing:
        db.add(
            EvidenceItem(
                tenant_id=job.tenant_id,
                incident_id=job.payload["incident_id"],
                evidence_type=evidence_type,
                source=source,
                payload=payload,
                raw_hash=raw_hash,
            )
        )


async def enrich_incident(db, job: BackgroundJob) -> None:
    domain = job.payload["domain"]
    payloads: dict[str, dict | None] = {"dns": None, "rdap": None, "tls": None}
    try:
        payloads["dns"] = await fetch_dns(domain)
        add_evidence(db, job, "dns", "dns", payloads["dns"])
    except Exception as exc:
        add_evidence(db, job, "enrichment_error", "dns", {"status": "error", "error_type": type(exc).__name__})
    try:
        payloads["rdap"] = await fetch_rdap(domain)
        add_evidence(db, job, "rdap", "rdap", payloads["rdap"])
    except Exception as exc:
        add_evidence(db, job, "enrichment_error", "rdap", {"status": "error", "error_type": type(exc).__name__})
    dns_payload = payloads["dns"] or {}
    if dns_payload.get("all_addresses_public"):
        try:
            payloads["tls"] = await fetch_tls(domain, dns_payload["resolved_addresses"])
            add_evidence(db, job, "tls_certificate", "tls", payloads["tls"])
        except Exception as exc:
            add_evidence(db, job, "enrichment_error", "tls", {"status": "error", "error_type": type(exc).__name__})

    incident = db.get(Incident, job.payload["incident_id"], with_for_update=True)
    if not incident or incident.tenant_id != job.tenant_id:
        raise ValueError("Incident is outside the job tenant")
    brand = db.get(ProtectedBrand, incident.brand_id)
    candidate = db.get(Candidate, incident.candidate_id)
    base_signals = analyze_domain(incident.domain, candidate.unicode_domain, brand.name, brand.official_domains, keywords=market_keywords(brand))
    if any(signal.signal == "certificate_variant" for signal in incident.contributions):
        # Re-evaluate the certificate rule against current scope before enrichment.
        base_signals = assess_observation(base_signals, {}, brand=brand, domain=incident.domain,
                                          source="certificate_transparency").contributions
    base_signal_names = {signal.name for signal in base_signals}
    retained_source = [
        Signal(contribution.signal, contribution.value, contribution.weight, contribution.explanation)
        for contribution in incident.contributions
        if contribution.signal in PERSISTENT_SOURCE_SIGNALS and contribution.signal not in base_signal_names
    ]
    signals = base_signals + retained_source + enrichment_signals(payloads["dns"], payloads["rdap"], payloads["tls"])
    result = score_signals(signals, evidence_sources=1 + len([payload for payload in payloads.values() if payload]))
    apply_score(db, incident, candidate, result, "enrichment")


async def discovery_loop() -> None:
    settings = get_settings()
    instance_id = os.getenv("HOSTNAME") or socket.gethostname()
    cycle_count = 0
    update_worker_heartbeat(instance_id, "starting", cycle_count=cycle_count)
    if settings.desktop_monitor:
        # A stopped worker may have reserved a future slot before finishing the first check.
        with SessionLocal() as db:
            for brand in live_brands(db, settings.tenant_id):
                if pending_scan(brand.project, "reports") and brand.project.check_state == "running":
                    brand.project.check_state = "queued"
                    brand.project.next_check_at = utcnow()
            db.commit()
    while True:
        cycle_started_at = datetime.now(timezone.utc)
        update_worker_heartbeat(
            instance_id,
            "running",
            cycle_started_at=cycle_started_at,
            cycle_count=cycle_count,
            details={"brand_batch_size": settings.discovery_brand_batch_size},
        )
        try:
            await poll_live_sources()
        except Exception as exc:
            update_worker_heartbeat(
                instance_id,
                "degraded",
                cycle_count=cycle_count,
                last_error=f"{type(exc).__name__}: {exc}"[:1000],
            )
            await asyncio.sleep(min(60, settings.discovery_poll_interval_seconds))
            continue
        cycle_count += 1
        update_worker_heartbeat(
            instance_id,
            "healthy",
            cycle_completed_at=datetime.now(timezone.utc),
            cycle_count=cycle_count,
            details={"brand_batch_size": settings.discovery_brand_batch_size},
        )
        if settings.desktop_monitor:
            await wait_for_scan("reports", 30)
        else:
            await asyncio.sleep(settings.discovery_poll_interval_seconds)


async def main() -> None:
    async with asyncio.TaskGroup() as group:
        group.create_task(discovery_loop())
        if get_settings().desktop_monitor:
            group.create_task(saved_domain_loop())
            primary = CertificateTransparencyConnector(extended=True)
            group.create_task(desktop_certificates(primary=primary))
            group.create_task(desktop_certificates(initial_only=True, primary=primary))
            group.create_task(desktop_certificates(daily=True))
            group.create_task(desktop_live_ct())
            group.create_task(visual_loop())
            group.create_task(page_history_loop())
            group.create_task(page_history_loop(WaybackHistory))
        else:
            group.create_task(queue_loop())
        group.create_task(inbox_loop())


if __name__ == "__main__":
    asyncio.run(main())
