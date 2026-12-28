"""Read-only name research against tenant data and optional public reports."""
import re
from types import SimpleNamespace
from uuid import UUID

import httpx
from sqlalchemy import select

from .detection import canonical_brand, damerau_levenshtein
from .domain_names import normalize_domain, registrable_index
from .markets import review_context, title_context
from . import osim
from .models import Incident, Observation, ProtectedBrand

REASONS = ("Exact label", "Name in host", "Similar spelling", "Page title")


def match_name(domain, target):
    labels = domain.split(".")[:registrable_index(domain) + 1]
    for label in labels:
        if canonical_brand(label) == target:
            return REASONS[0]
    if len(target) >= 4 and any(target in canonical_brand(label) for label in labels):
        return REASONS[1]
    if len(target) >= 5:
        for label in labels:
            word = canonical_brand(label)
            if (abs(len(word) - len(target)) <= 1 and (word[0:1] == target[0] or word[-1:] == target[-1])
                    and damerau_levenshtein(word, target) == 1):
                return REASONS[2]
    return None


def research(db, tenant, name, market, public):
    target = canonical_brand(name)
    project = SimpleNamespace(market=market, affiliates=[])
    domains = set(db.scalars(select(Observation.domain).where(Observation.tenant_id == tenant).distinct()))
    domains.update(db.scalars(select(Incident.domain).where(Incident.tenant_id == tenant).distinct()))
    existing = []
    for brand in db.scalars(select(ProtectedBrand).where(ProtectedBrand.tenant_id == tenant)):
        domains.update(brand.official_domains or [])
        if brand.canonical_name == target:
            existing.append(brand.name)
    results = {}

    def add(domain, title="", scan=None):
        reason = match_name(domain, target)
        if not reason and len(target) >= 4 and target in canonical_brand(title):
            reason = REASONS[3]
        if not reason:
            return
        context = review_context(project, domain, set(), [title_context(title)])
        cues = [t for t in context["tags"] if t in ("Market match", "Local wording")]
        item = results.setdefault(domain, dict(domain=domain, reason=reason, cues=[], saved=domain in domains, scan=None))
        item["cues"] = sorted(set(item["cues"] + cues))
        if scan and not item["scan"]:
            item["scan"] = scan

    for domain in domains:
        add(domain)
    status = "off"
    if public:
        tokens = " ".join(re.findall("[a-z0-9]+", name.lower()))
        query = f'(task.url:{target} OR page.title:"{target}"'
        if tokens and tokens != target:
            query += f' OR page.title:"{tokens}"'
        try:
            response = httpx.get("https://urlscan.io/api/v1/search/", timeout=18,
                                 params={"q": query + ") AND date:>now-30d", "size": 100})
            response.raise_for_status()
            rows = response.json()["results"]
            if not isinstance(rows, list):
                raise ValueError
            status = "limited" if len(rows) >= 100 else "ok"
            for row in rows[:100]:
                try:
                    scan = str(UUID(row["_id"]))
                    page = row["page"]
                    add(normalize_domain(page["domain"])[0], str(page.get("title") or "")[:512], scan)
                    if row.get("task", {}).get("domain"):
                        add(normalize_domain(row["task"]["domain"])[0], scan=scan)
                except (KeyError, ValueError, TypeError, AttributeError):
                    continue
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            status = "unavailable"
    ranked = sorted(results.values(), key=lambda r: (not r["cues"], REASONS.index(r["reason"]), not r["scan"], r["domain"]))
    return dict(osim=osim.search(name) if market in {"RO", "GLOBAL"} else None,
                counts={key: sum(r["reason"] == key for r in ranked) for key in REASONS},
                total=len(ranked), local=sum(bool(r["cues"]) for r in ranked), checked=len(domains),
                existing=sorted(existing), public=status, results=ranked[:100])
