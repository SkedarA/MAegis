"""Desktop-only backfill from public archive metadata. No navigation or scan submission."""
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import re

import httpx
from sqlalchemy import select

from .models import Incident, Observation, Project, ProtectedBrand, SourceConnector, utcnow
from . import wayback
from .page_categories import DORMANT, HISTORY, WAYBACK, category_index, classify_page
from .reports import REPORT_SOURCES

SEARCH = "https://urlscan.io/api/v1/search/"
MAX_HOSTS = 50
LIMIT = 100
HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")


def batch(hosts, limit=MAX_HOSTS):
    result = []
    size = 0
    for host in hosts:
        if not HOST.fullmatch(host) or len(host) > 253:
            continue
        size += len(host) + 14
        if size > 2700 or len(result) >= limit:
            break
        result.append(host)
    return result


def newest(old, new):
    """Keep the latest dated inactive baseline across pages and refreshes."""
    if not old.get("category"):
        return new
    first, last = sorted((old, new), key=lambda r: r["time"])
    result = {k: last[k] for k in ("category", "time", "scan", "capture") if k in last}
    if last["category"] not in DORMANT:
        prior = [r for r in (first, first.get("inactive", {}), last.get("inactive", {}))
                 if r.get("category") in DORMANT and r["time"] < last["time"]]
        if prior:
            event = max(prior, key=lambda r: r["time"])
            result["inactive"] = {k: event[k] for k in ("category", "time")}
    return result


async def search(client, hosts):
    if not hosts or batch(hosts) != hosts:
        raise ValueError("Invalid archive batch")
    query = "page.domain:(" + " OR ".join(f'"{host}"' for host in hosts) + ")"
    response = await client.get(SEARCH, params={"q": query, "size": LIMIT})
    response.raise_for_status()
    data = response.json()
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("Invalid archive response")
    matches = {}
    for item in data["results"]:
        page, task = item.get("page") or {}, item.get("task") or {}
        host = str(page.get("domain", "")).lower().rstrip(".")
        if host not in hosts:
            continue
        try:
            when = datetime.fromisoformat(task.get("time"))
            if not when.tzinfo:
                continue
            stamp = when.astimezone(timezone.utc).isoformat()
        except (ValueError, TypeError, OverflowError):
            continue
        category = classify_page(page.get("title"), page.get("status"))
        if category == "Unknown":
            continue
        row = {"category": category, "time": stamp}
        scan = str(item.get("_id") or task.get("uuid") or "")
        if re.fullmatch(r"[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}", scan):
            row["scan"] = scan
        matches[host] = newest(matches.get(host, {}), row)
    more = bool(data.get("has_more", len(data["results"]) >= LIMIT))
    wait = 0
    if response.headers.get("x-rate-limit-remaining") in {"0", "1", "2"}:
        reset = response.headers.get("x-rate-limit-reset-after", "")
        wait = int(reset) + 2 if reset.isdecimal() else 60
    days = data.get("search_date_limit_days")
    return matches, more, wait, days if isinstance(days, int) and days > 0 else None


class PageHistory:
    name = HISTORY


class WaybackHistory:
    name = WAYBACK


def candidates(db, tenant, *, fallback=False, watch=None):
    # Private imports and manual-only submissions must never be disclosed.
    public = select(Observation.id).where(
        Observation.tenant_id == tenant, Observation.brand_id == Incident.brand_id,
        Observation.domain == Incident.domain, Observation.source.in_(REPORT_SOURCES)).exists()
    rows = db.execute(select(Incident.id, Incident.brand_id, Incident.domain, Project.name)
        .select_from(Incident).join(ProtectedBrand).join(Project).where(
            Incident.tenant_id == tenant, ProtectedBrand.tenant_id == tenant, Project.tenant_id == tenant,
            Project.status == "active", ProtectedBrand.monitoring_enabled.is_(True), public)
        .order_by(Incident.domain, Incident.id)).all()
    categories = category_index(db, tenant, rows, historical=False)
    if fallback:
        checkpoint = db.scalar(select(SourceConnector.checkpoint).where(
            SourceConnector.tenant_id == tenant, SourceConnector.connector_type == HISTORY))
        recent = (checkpoint or {}).get("entries", {})
        rows = [r for r in rows if not recent.get(r.id, {}).get("category")]
    watched = set()
    if not fallback:
        effective = category_index(db, tenant, rows)
        watched = {r.id for r in rows if effective[r.id]["page_type"] in DORMANT | {"Blocked / challenge"}
                   and effective[r.id]["page_source"] != "Analyst"}
        if watch is not None:
            watch.update(watched)
    return [row for row in rows if (categories[row.id]["page_type"] == "Unknown" or row.id in watched)
            and categories[row.id]["page_source"] != "Analyst" and batch([row.domain])]


def coverage(rows, entries, now):
    groups = {}
    for iid, bid, _, name in rows:
        group = groups.setdefault(bid, dict(label=name, matches=0, pending=0, skipped=0))
        item = entries.get(iid, {})
        if item.get("category"):
            group["matches"] += 1
        elif item.get("retry", 0) <= now:
            group["pending"] += 1
        elif item.get("failed"):
            group["retrying"] = group.get("retrying", 0) + 1
        else:
            group["skipped"] += 1
    return groups


def enabled(db, tenant):
    return not db.scalar(select(SourceConnector.id).where(
        SourceConnector.tenant_id == tenant, SourceConnector.connector_type == "urlscan",
        SourceConnector.enabled.is_(False)))


async def poll_history(db, state, client):
    """One bounded batch per pass. Persist cooldowns and split truncated batches."""
    fallback = state.connector_type == WAYBACK
    tenant = state.tenant_id
    cp = state.checkpoint or {}
    now = utcnow().timestamp()
    if not state.enabled or cp.get("next_check", 0) > now or (not fallback and not enabled(db, tenant)):
        return
    entries = dict(cp.get("entries", {}))
    watch = set()
    rows = candidates(db, tenant, fallback=fallback, watch=watch)
    due = [row for row in rows if entries.get(row.id, {}).get("retry", 0) <= now
           or (row.id in watch and entries.get(row.id, {}).get("checked", 0) <= now - 86400)]
    if not due:
        state.checkpoint = dict(cp, brands=coverage(rows, entries, now), next_check=now + 300)
        db.commit()
        return
    # Fresh names go first. Smaller groups retry without a popular domain
    # occupying every slot on the first public search results page.
    due.sort(key=lambda row: (entries.get(row.id, {}).get("retry", 0),
                              (row.domain.count("."), len(row.domain)) if fallback else ()))
    limit = entries.get(due[0].id, {}).get("limit", MAX_HOSTS)
    hosts = batch(dict.fromkeys(row.domain for row in due
                   if entries.get(row.id, {}).get("limit", MAX_HOSTS) == limit), limit)
    if fallback:
        hosts = hosts[:1]
    requested = {row.id: row.domain for row in due if row.domain in hosts}
    db.commit()
    error = None
    try:
        if fallback:
            capture = await wayback.lookup(client, hosts[0])
            results = {hosts[0]: capture} if capture else {}
            more, wait, days = False, 0, None
        else:
            results, more, wait, days = await search(client, hosts)
    except (httpx.HTTPError, ValueError, TypeError, AttributeError, KeyError) as exc:
        response = exc.response if isinstance(exc, httpx.HTTPStatusError) else None
        problem = f"HTTP {response.status_code}" if response is not None else type(exc).__name__
        error = f"Archive search unavailable ({problem}). Retrying."
        retry = response.headers.get("Retry-After", "") if response is not None else ""
        wait = max(300, int(retry) if retry.isdecimal() and len(retry) < 9 else 0)
        if retry and not retry.isdecimal():
            try:
                wait = max(wait, int(parsedate_to_datetime(retry).timestamp() - now) + 1)
            except (TypeError, ValueError, OverflowError):
                pass
        if fallback:
            # One failing capture must not starve other domains.
            for iid in requested:
                entries[iid] = dict(entries.get(iid, {}), retry=now + max(3600, wait), failed=True)
            if not retry and (response is None or response.status_code not in (429, 503)):
                wait = 30
    db.refresh(state)
    if not state.enabled or state.checkpoint != cp or (not fallback and not enabled(db, tenant)):
        db.rollback()
        return
    when = utcnow()
    now = when.timestamp()
    if not error:
        rows = candidates(db, tenant, fallback=fallback)
        for iid, _, host, _ in rows:
            if requested.get(iid) != host:
                continue
            if entries.get(iid, {}).get("failed"):
                entries[iid] = {k: v for k, v in entries[iid].items() if k != "failed"}
            if host in results:
                previous = entries.get(iid, {})
                best = newest(previous, results[host])
                entries[iid] = dict(best, checked=now, retry=now + 30 * 86400)
            elif more and len(hosts) > 1:
                entries[iid] = dict(entries.get(iid, {}), retry=now, limit=len(hosts) // 2)
            else:
                # Missing evidence must never erase a known dated result.
                entries[iid] = dict(entries.get(iid, {}), checked=now, retry=now + 7 * 86400, limit=MAX_HOSTS)
        state.last_success_at = when
    state.status = "degraded" if error else "healthy"
    state.last_error = error
    state.observations_seen = sum("category" in entry for entry in entries.values())
    state.checkpoint = dict(entries=entries, next_check=now + max(10 if fallback else 60, wait),
                            window_days=cp.get("window_days") if error else days,
                            brands=coverage(rows, entries, now))
    db.commit()
