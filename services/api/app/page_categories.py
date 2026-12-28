"""Incident queue filters based on hostname suffixes and saved landing-page evidence."""
import re
from collections import Counter
from datetime import datetime, timezone

from sqlalchemy import select

from .domain_names import PLATFORM_SUFFIXES, platform_for
from .markets import operator_action, title_context
from .models import AuditEvent, Observation, SourceConnector, ProtectedBrand, Project

PAGE_TYPES = ("Parked / for sale", "Blocked / challenge", "Unavailable", "Coming soon",
              "Account access", "App download", "Promotion", "Affiliate / editorial",
              "Operator language", "Other page", "Unknown")
HOSTS = tuple(dict.fromkeys([v["name"] for v in PLATFORM_SUFFIXES.values()] + ["Other domains"]))
EXCLUDE_PARKED = "Hide parked"
CATEGORY_EVENT = "incident.page_category"
HISTORY = "page_history"
WAYBACK = "wayback"
DORMANT = {"Parked / for sale", "Unavailable", "Coming soon"}
ACTION = {"Account access", "App download", "Promotion"}


def classify_page(title, status=None, context=None):
    text = " ".join(str(title or "")[:512].lower().split())
    code = str(status or "")
    if code in {"401", "403", "429", "451"} or re.search(
            r"\b(access denied|just a moment|verify you are human|attention required|captcha|robot check|forbidden)\b", text):
        return "Blocked / challenge"
    if re.fullmatch(r"[45]\d\d", code) or re.match(r"^(404\b|page not found\b|site not found\b|service unavailable\b)", text):
        return "Unavailable"
    if re.search(r"\b(domain (?:name )?(?:(?:is|may be) )?(?:for sale|parked)|parked domain|"
                 r"domain parking|buy this domain|this domain is available for purchase|"
                 r"this website is for sale|parked (?:free|courtesy) (?:at|of|by)|"
                 r"domeniu de vânzare|domeniu de vanzare)\b", text) or re.match(
                 r"^(?:the domain )?[a-z0-9.-]+\.[a-z]{2,}\s+(?:(?:is|may be) )?(?:for sale|parked)\b", text):
        return "Parked / for sale"
    if re.match(r"^(?:website |site )?(coming soon|under construction|in constructie|în construcție)\b", text):
        return "Coming soon"
    cues = (context if isinstance(context, dict) else title_context(text)).get("cues")
    if isinstance(cues, list):
        if "Affiliate language" in cues or "Editorial language" in cues:
            return "Affiliate / editorial"
        for label in ("Account access", "App download", "Promotion"):
            if label in cues:
                return label
    return "Other page" if text and code in ("", "200") else "Unknown"


def scan_category(page, host):
    # A redirect's landing title must never be attached to the original hostname.
    if page.get("domain") != host:
        return {}
    return {"page_category": classify_page(page.get("title"), page.get("status"))}


def category_index(db, tenant, rows, *, historical=True):
    """Use only the most recent matching public scan, then apply analyst overrides."""
    hosts = {(bid, domain) for _, bid, domain, _ in rows}
    latest = {}
    inactive = {}
    operators = set()
    targets = {bid: (target, affiliates or []) for bid, target, affiliates in db.execute(
        select(ProtectedBrand.id, ProtectedBrand.canonical_name, Project.affiliates).join(Project)
        .where(ProtectedBrand.tenant_id == tenant, Project.tenant_id == tenant))}
    if hosts:
        scans = db.execute(select(Observation.brand_id, Observation.domain, Observation.source,
                                  Observation.raw_payload, Observation.observed_at).where(
            Observation.tenant_id == tenant, Observation.brand_id.in_({bid for bid, _ in hosts}),
            Observation.source.in_(("urlscan", "urlscan_titles"))))
        for bid, domain, source, payload, received in scans:
            key = (bid, domain)
            if key not in hosts or not isinstance(payload, dict):
                continue
            landing = payload.get("landing_host") or payload.get("page_domain")
            if landing != domain and (landing or source != "urlscan_titles"):
                continue
            label = payload.get("page_category")
            if label not in PAGE_TYPES:
                label = classify_page(payload.get("page_title"), context=payload.get("title_context"))
            target, affiliates = targets.get(bid, ("", []))
            context = payload.get("title_context")
            operator = (target and source == "urlscan_titles" and payload.get("title_brand") == target
                        and isinstance(context, dict) and domain not in affiliates and operator_action(context, target))
            if operator and label in {"Unknown", "Other page"}:
                label = "Operator language"
            try:
                stamp = datetime.fromisoformat(payload.get("observed_at"))
                if operator and stamp.tzinfo and target not in re.sub("[^a-z0-9]", "", domain):
                    operators.add((bid, domain, stamp.astimezone(timezone.utc).isoformat()))
                if stamp.tzinfo and label in DORMANT:
                    inactive[key] = max(inactive.get(key, ("", "")), (stamp.astimezone(timezone.utc).isoformat(), label))
            except (TypeError, ValueError):
                stamp = received
            stamp = stamp.replace(tzinfo=stamp.tzinfo or timezone.utc).astimezone(timezone.utc)
            candidate = (stamp, label not in ("Unknown", "Other page"), label != "Unknown", label)
            if label != "Unknown" and (key not in latest or candidate > latest[key]):
                latest[key] = candidate
    overrides = {}
    for iid, payload in db.execute(select(AuditEvent.resource_id, AuditEvent.payload).where(
            AuditEvent.tenant_id == tenant, AuditEvent.action == CATEGORY_EVENT,
            AuditEvent.resource_type == "incident").order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())):
        overrides.setdefault(iid, payload.get("category"))
    archive = {}
    captures = {}
    if historical:
        checkpoint = db.scalar(select(SourceConnector.checkpoint).where(
            SourceConnector.tenant_id == tenant, SourceConnector.connector_type == HISTORY))
        archive = (checkpoint or {}).get("entries", {})
        checkpoint = db.scalar(select(SourceConnector.checkpoint).where(
            SourceConnector.tenant_id == tenant, SourceConnector.connector_type == WAYBACK))
        captures = (checkpoint or {}).get("entries", {})
    index = {}
    for iid, bid, domain, _ in rows:
        platform = platform_for(domain)
        scan = latest.get((bid, domain))
        manual = overrides.get(iid)
        item = index[iid] = dict(hosting=platform[1]["name"] if platform else "Other domains",
                                 page_type="Unknown", page_source="No page evidence", page_date=None)
        if manual:
            item.update(page_type=manual, page_source="Analyst")
            continue
        record = archive.get(iid, {})
        older = captures.get(iid, {})
        if not record.get("category"):
            record = older
        if scan and (not record.get("category") or record.get("capture") or scan[0].isoformat() >= record["time"]):
            current = scan[0].isoformat()
            item.update(page_type=scan[-1], page_source="urlscan", page_date=current[:10])
        elif record.get("category"):
            current = record["time"]
            item.update(page_type=record["category"], page_date=current[:10], page_capture=record.get("capture"),
                        page_source="Wayback Machine" if record.get("capture") else "urlscan archive",
                        page_scan=record.get("scan"))
        else:
            continue
        if (bid, domain, current) in operators and item["page_type"] in ACTION | {"Operator language"}:
            item["off_name_operator"] = True
        if item["page_type"] in ACTION | {"Other page", "Operator language"}:
            prior = [inactive.get((bid, domain), ("", ""))]
            for event in (older, record, record.get("inactive", {})):
                if event.get("category") in DORMANT:
                    prior.append((event["time"], event["category"]))
            stamp, label = max(prior)
            if stamp and stamp < current:
                item.update(previous_type=label, previous_date=stamp[:10])
    return index


def category_counts(index, rows, hosting, page_type):
    """Count each dimension within the other filter and the current queue view."""
    sites, pages = Counter(), Counter()
    matches = []
    for iid, bid, domain, selected in rows:
        item = index[iid]
        platform, page = item["hosting"], item["page_type"]
        site_ok = not hosting or hosting == platform
        page_ok = not page_type or page_type == page or (page_type == EXCLUDE_PARKED and page != PAGE_TYPES[0])
        if selected and site_ok:
            pages[page] += 1
        if selected and page_ok:
            sites[platform] += 1
        if site_ok and page_ok:
            matches.append(iid)
    return matches, {"hosting": {name: sites[name] for name in HOSTS},
                     "pages": {name: pages[name] for name in PAGE_TYPES}}
