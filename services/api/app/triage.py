"""Explainable queue priority, separate from the detector score and analyst status."""
from collections import defaultdict
from datetime import timedelta

from sqlalchemy import select

from .models import Incident, IncidentStatus, ScoreContribution, Severity, utcnow, ProtectedBrand, SourceConnector
from .page_categories import ACTION, DORMANT
from .screenshot_review import APP, REUSE
from .visual import scope_key
from .campaigns import campaign_key
from .detection import is_official_domain

PRIORITIES = ("Review first", "Standard", "Watch", "Resolved")
CHANGED = "Page changed"
FILTERS = (*PRIORITIES, CHANGED, APP, REUSE)


def screenshot_index(db, tenant, index):
    cp = db.scalar(select(SourceConnector.checkpoint).where(
        SourceConnector.tenant_id == tenant, SourceConnector.connector_type == "visual_similarity"))
    for bid, state in (cp or {}).get("brands", {}).items():
        if not state.get("alerts"):
            continue
        brand = db.get(ProtectedBrand, bid)
        if not brand or brand.tenant_id != tenant or state.get("scope") != scope_key(brand):
            continue
        def allowed(host):
            return host not in (brand.project.affiliates or []) and not is_official_domain(host, brand.official_domains)
        for iid, host in db.execute(select(Incident.id, Incident.domain).where(
                Incident.tenant_id == tenant, Incident.brand_id == bid)):
            if iid not in index or host not in state["alerts"] or not allowed(host):
                continue
            alert = state["alerts"][host]
            peers = {h: kind for h, kind in alert["peers"].items() if allowed(h)}
            if peers or alert["app"]:
                index[iid].update(shared_with=peers, app_download=alert["app"], screenshot_scan=alert["scan"])


def priority(item, status, severity, signals, cutoff):
    if status in {IncidentStatus.CLOSED, IncidentStatus.FALSE_POSITIVE}:
        return "Resolved", "Analyst decision retained."
    if status in {IncidentStatus.CONFIRMED, IncidentStatus.LIKELY_ABUSE}:
        return "Review first", "Analyst marked this case likely abuse or confirmed."
    if severity == Severity.CRITICAL:
        return "Review first", "Critical severity."
    if "threat_feed_verdict" in signals:
        return "Review first", "A public threat feed flagged this hostname."
    if item.get("app_download"):
        return "Review first", "A branded screenshot offers an app download. Check the publisher before taking action."
    if item.get("shared_with"):
        return "Review first", "Other hostnames in this project share the branded page design. Verify ownership."
    if "visual_similarity" in signals:
        return "Review first", "A screenshot matched the project reference."
    page = item["page_type"]
    recent = (item.get("page_date") or "") >= cutoff
    if recent and item.get("off_name_operator"):
        return "Review first", "The page title presents a branded gaming service on a hostname without the brand."
    if recent and item.get("previous_type") and page == "Operator language":
        return "Review first", "A previously inactive page now presents a branded gaming service."
    if recent and item.get("previous_type") and page in ACTION:
        return "Review first", "An inactive page now shows account, app or promotion language."
    if recent and page in {"Account access", "App download"}:
        return "Review first", "Recent account or download page. Verify the destination."
    if recent and page == "Promotion" and "brand_title_context" in signals:
        return "Review first", "A recent offer accompanies brand evidence in the landing title."
    if page in DORMANT or page == "Affiliate / editorial":
        return "Watch", "Inactive or editorial evidence. Review if the page changes."
    if item.get("previous_type"):
        return "Standard", "Page content changed. Verify what the site offers."
    return "Standard", "Review the available evidence in risk order."


def prioritize(db, tenant, index, rows):
    signals = defaultdict(set)
    for iid, signal in db.execute(select(ScoreContribution.incident_id, ScoreContribution.signal)
            .join(Incident).where(Incident.tenant_id == tenant, ScoreContribution.signal.in_(
                ("visual_similarity", "brand_title_context", "threat_feed_verdict")))):
        if iid in index:
            signals[iid].add(signal)
    cutoff = (utcnow() - timedelta(days=30)).date().isoformat()
    screenshot_index(db, tenant, index)
    groups = {name: [] for name in FILTERS}
    for iid, status, severity in rows:
        item = index[iid]
        label, reason = priority(item, status, severity, signals[iid], cutoff)
        item.update(priority=label, priority_reason=reason)
        groups[label].append(iid)
        if item.get("app_download"):
            groups[APP].append(iid)
        if item.get("shared_with"):
            groups[REUSE].append(iid)
        if item.get("previous_type"):
            groups[CHANGED].append(iid)
    return groups


def visual_campaigns(db, tenant, brands, rows):
    """Group reciprocal matches within each brand. Never bridge through excluded hosts."""
    evidence = {iid: {} for iid, *_ in rows}
    screenshot_index(db, tenant, evidence)
    by_brand = defaultdict(lambda: defaultdict(list))
    for iid, bid, host, opened in rows:
        if evidence[iid].get("shared_with"):
            by_brand[bid][host].append((iid, opened))
    for bid, hosts in by_brand.items():
        brand = brands[bid]
        links = {h: evidence[members[0][0]]["shared_with"] for h, members in hosts.items()}
        visited = set()
        for start in sorted(hosts):
            if start in visited:
                continue
            members, stack = set(), [start]
            exact = True
            while stack:
                h = stack.pop()
                if h in members:
                    continue
                members.add(h)
                for peer, kind in links[h].items():
                    if peer not in links or links[peer].get(h) != kind:
                        continue
                    exact &= kind == "identical"
                    stack.append(peer)
            visited.update(members)
            if len(members) < 2:
                continue
            ordered = sorted(members)
            cases = [pair for h in ordered for pair in hosts[h]]
            ids = [iid for iid, _ in cases]
            downloads = sum(bool(evidence[hosts[h][0][0]].get("app_download")) for h in members)
            label = ("Identical screenshots" if exact else "Similar screenshots") + " · " + start
            basis = ("All hosts share an identical branded screenshot." if exact else
                     "Hosts are linked by matching screenshots. Some matches may be indirect.")
            if downloads:
                basis += f" Suspected app downloads on {downloads} of {len(members)} hosts."
            basis += " Shared designs do not prove common ownership."
            key = campaign_key(brand.project_id, "visual/" + bid + "/" + "/".join(ordered))
            yield dict(key=key, label=label, kind="visual", basis=basis, project=brand.project.name,
                       project_id=brand.project_id, domains=len(members), total=len(ids),
                       open=sum(int(opened) for _, opened in cases), downloads=downloads), ids
