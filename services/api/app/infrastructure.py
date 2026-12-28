"""Passive, project-local correlations from public urlscan search results."""
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import ip_address
from urllib.parse import parse_qsl, urlsplit
from uuid import UUID

from sqlalchemy import select

from .campaigns import campaign_key
from .detection import canonical_brand, is_official_domain, normalize_domain
from .models import SourceConnector
from .page_categories import ACTION, classify_page

TRACKING = {"aff_id", "affiliate_id", "partner_id", "btag", "utm_id"}


def fingerprint(value):
    return sha256(value.encode()).hexdigest()


def host(url):
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError("Missing web host")
    domain = normalize_domain(parts.hostname)[0]
    if "." not in domain or domain.rsplit(".", 1)[1].isdigit():
        raise ValueError("Expected a domain name")
    return domain


def merge_reports(previous, rows, target):
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=30)).isoformat()
    reports = {k: v for k, v in previous.items() if v["time"] >= cutoff}
    for row in rows:
        try:
            task, page = row["task"], row["page"]
            stamp = datetime.fromisoformat(task["time"].replace("Z", "+00:00"))
            if not stamp.tzinfo or stamp > now or stamp.astimezone(timezone.utc).isoformat() < cutoff:
                continue
            title = " ".join(page["title"][:512].lower().split())
            if (str(page["status"]) != "200" or target not in canonical_brand(title)
                    or classify_page(title) not in ACTION | {"Other page"}):
                continue
            landing = host(page["url"])
            if landing != normalize_domain(page["domain"])[0]:
                continue
            scan = str(UUID(task.get("uuid") or row["_id"]))
            data = dict(time=stamp.astimezone(timezone.utc).isoformat(), landing=landing)
            if task.get("url"):
                origin = host(task["url"])
                if not task.get("domain") or origin == normalize_domain(task["domain"])[0]:
                    data["origin"] = origin
            for name, value in parse_qsl(urlsplit(page["url"]).query, max_num_fields=100):
                if (name.lower() in TRACKING and re.fullmatch(r"[a-zA-Z0-9_-]{6,80}", value)
                        and re.search(r"\d", value) and len(set(value)) >= 4):
                    data["tracking"] = fingerprint(name.lower() + "=" + value)
                    break
            if page.get("ip") and len(title) >= 15:
                addr = ip_address(page["ip"])
                if addr.is_global and not addr.is_multicast:
                    data["hosting"] = fingerprint(str(addr) + "|" + title)
            reports[scan] = data
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
            continue
    return dict(sorted(reports.items(), key=lambda pair: pair[1]["time"])[-1000:])


SIGNALS = {
    "hosting": ("Shared hosting", "Same public IP and identical branded page title"),
    "tracking": ("Shared tracking", "Same campaign or affiliate parameter and value on branded pages"),
    "redirect": ("Shared destination", "Redirects to the same branded landing host"),
}


def infrastructure_campaigns(db, tenant, brands, rows):
    """Match exact evidence without bridging overlapping groups."""
    hosts = defaultdict(lambda: defaultdict(list))
    for iid, bid, domain, opened in rows:
        hosts[bid][domain].append((iid, opened))
    states = db.scalars(select(SourceConnector.checkpoint).where(
        SourceConnector.tenant_id == tenant,
        SourceConnector.connector_type.in_(("urlscan", "urlscan_titles")))).all()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    for bid, members in hosts.items():
        brand = brands[bid]
        excluded = (brand.official_domains or []) + (brand.project.affiliates or [])
        buckets = defaultdict(dict)

        def record(signal, value, domain, evidence):
            matches = buckets[signal, value]
            if domain not in matches or evidence > matches[domain]:
                matches[domain] = evidence

        for state in states:
            checkpoint = state.get("brands", {}).get(bid, {})
            if checkpoint.get("target") != brand.canonical_name:
                continue
            for scan, data in checkpoint.get("infrastructure", {}).items():
                landing, origin = data["landing"], data.get("origin")
                if data["time"] < cutoff or is_official_domain(landing, excluded):
                    continue
                if landing in members:
                    for kind in ("hosting", "tracking"):
                        if data.get(kind):
                            record(kind, data[kind], landing, (data["time"], scan))
                if (origin in members and origin.removeprefix("www.") != landing.removeprefix("www.")
                        and not is_official_domain(origin, excluded)):
                    record("redirect", landing, origin, (data["time"], scan))

        groups = defaultdict(dict)
        for (kind, value), matches in buckets.items():
            if len({h.removeprefix("www.") for h in matches}) >= 2:
                signals = groups[tuple(sorted(matches))]
                # If several reports support the same set, show the most recent complete set.
                if kind not in signals or min(matches.values()) > min(signals[kind][1].values()):
                    signals[kind] = (value, matches)
        for domains, signals in groups.items():
            cases = [pair for h in domains for pair in members[h]]
            kinds = sorted(signals)
            key = campaign_key(brand.project_id, "infra/" + bid + "/" + "/".join(domains))
            label = SIGNALS[kinds[0]][0] + " - " + domains[0]
            basis = ". ".join(SIGNALS[k][1] for k in kinds)
            if "redirect" in signals:
                basis += " (" + signals["redirect"][0] + ")"
            basis += ". Public urlscan reports from the last 30 days. This does not prove common ownership."
            yield dict(key=key, label=label, kind="infrastructure", basis=basis, project=brand.project.name,
                       project_id=brand.project_id, domains=len(domains), total=len(cases),
                       open=sum(int(opened) for _, opened in cases),
                       reports={h: sorted({s[h][1] for _, s in signals.values()}) for h in domains}), [
                           iid for iid, _ in cases]
