"""Private project portfolio and scoped finding queues."""
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator
from sqlalchemy import and_, case, func, or_, select, update
from sqlalchemy.orm import Session, selectinload, joinedload

from .triage import FILTERS, PRIORITIES, prioritize, visual_campaigns
from .infrastructure import infrastructure_campaigns
from .campaigns import campaign_key, pattern_for
from .page_categories import EXCLUDE_PARKED, HOSTS, PAGE_TYPES, category_counts, category_index

from .brand_enrollment import ensure_connectors
from .config import get_settings
from .database import get_db
from .detection import canonical_brand
from .models import (
    Observation, AuditEvent, Incident, IncidentStatus, Investigation, InvestigationFinding, Project, ProjectTemplate, ProtectedBrand, Severity, new_id, utcnow,
)
from .markets import MARKETS, market_code
from .project_scope import official_domain, new_project, preview_domains, set_status, tenant_lock, validate_scope
from .schemas import IncidentView
from .security import Principal, require_principal

router = APIRouter(prefix="/api/v1")
Database = Annotated[Session, Depends(get_db)]
Owner = Annotated[Principal, Depends(require_principal)]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=160)]
Term = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
Domain = Annotated[str, StringConstraints(max_length=1024)]
State = Literal["draft", "active", "paused", "archived"]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Scope(Input):
    official_domains: list[Domain] = Field(max_length=500)
    project_id: str | None = None


class ProjectInput(Input):
    market: str = "GLOBAL"
    affiliates: list[Domain] = Field(default_factory=list, max_length=250)

    @field_validator("market")
    @classmethod
    def validate_market(cls, value):
        return market_code(value)

    @field_validator("affiliates")
    @classmethod
    def validate_affiliates(cls, values):
        return list(dict.fromkeys(official_domain(value) for value in values))

    name: Name
    protected_name: Name
    keywords: list[Term] = Field(default_factory=list, max_length=100)
    official_domains: list[Domain] = Field(max_length=500)
    status: State
    confirmed: bool = False
    shared_confirmed: bool = False
    interval_minutes: int | None = Field(default=None, ge=15, le=10080)
    priority_alerts: bool = False


class CreateProject(ProjectInput):
    request_id: UUID | None = None


class Action(Input):
    action: Literal["pause", "archive", "restore", "pin", "unpin", "retry", "retry_discovery"]


class SaveTemplate(Input):
    name: Name
    project_id: str
    is_default: bool = False


def record(db, owner, project, action, **payload):
    db.add(AuditEvent(tenant_id=owner.tenant_id, actor=owner.subject, action=action,
                      resource_type="project", resource_id=project.id, payload=payload))


def owned_brand(db, owner, project_id):
    row = db.scalar(select(ProtectedBrand).join(Project).where(
        ProtectedBrand.tenant_id == owner.tenant_id, Project.tenant_id == owner.tenant_id,
        Project.id == project_id,
    ))
    if not row:
        raise HTTPException(404, "Project not found")
    return row


def project_view(project, brand, counts=None, investigations=0):
    return {
        "id": project.id, "name": project.name, "status": project.status, "pinned": project.pinned,
        "market": project.market, "affiliates": project.affiliates,
        "brand_id": brand.id, "protected_name": brand.name, "official_domains": brand.official_domains,
        "keywords": brand.keywords, "check_state": project.check_state, "initial_scan": project.initial_scan,
        "last_success_at": project.last_success_at, "updated_at": project.updated_at,
        "open_investigations": investigations, "priority_alerts": project.priority_alerts,
        "interval_minutes": project.interval_minutes, "next_check_at": project.next_check_at,
        "open_count": counts.open_count if counts else 0, "new_count": counts.new_count if counts else 0,
    }


OPEN = Incident.status.not_in([IncidentStatus.CLOSED, IncidentStatus.FALSE_POSITIVE])


def count_if(predicate):
    return func.count(case((predicate, 1)))


@router.get("/projects")
def portfolio(db: Database, owner: Owner):
    tenant = owner.tenant_id
    open_cases = dict(db.execute(select(Investigation.project_id, func.count()).where(
        Investigation.tenant_id == tenant, Investigation.status == "open",
    ).group_by(Investigation.project_id)).all())
    counts = {row.brand_id: row for row in db.execute(select(
        Incident.brand_id, count_if(OPEN).label("open_count"),
        count_if(Incident.status == IncidentStatus.NEW).label("new_count"),
    ).where(Incident.tenant_id == tenant).group_by(Incident.brand_id))}
    observed = dict(db.execute(select(Observation.brand_id, func.count(func.distinct(Observation.domain))).where(
        Observation.tenant_id == tenant).group_by(Observation.brand_id)).all()) if get_settings().desktop_monitor else {}
    rows = db.execute(select(Project, ProtectedBrand).join(ProtectedBrand).where(
        Project.tenant_id == tenant, ProtectedBrand.tenant_id == tenant,
    ).order_by(Project.pinned.desc(), Project.updated_at.desc(), Project.id))
    templates = db.scalars(select(ProjectTemplate).where(
        ProjectTemplate.tenant_id == tenant
    ).order_by(ProjectTemplate.is_default.desc(), ProjectTemplate.name))
    return {
        "markets": MARKETS,
        "desktop": get_settings().desktop,
        "monitor": get_settings().desktop_monitor,
        "projects": [dict(project_view(project, brand, counts.get(brand.id), open_cases.get(project.id, 0)),
                          observed_count=observed.get(brand.id, 0)) for project, brand in rows],
        "templates": [{"id": t.id, "name": t.name, "protected_name": t.protected_name,
                       "market": t.market, "keywords": t.keywords, "is_default": t.is_default} for t in templates],
    }


class MarketSearch(Input):
    name: Name
    market: str = "GLOBAL"
    public: bool = False


def checked_market(payload: MarketSearch):
    try:
        market = market_code(payload.market)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if not 3 <= len(canonical_brand(payload.name)) <= 63:
        raise HTTPException(422, "Use a name with 3 to 63 Latin letters or digits.")
    if payload.public and get_settings().desktop and not get_settings().desktop_monitor:
        raise HTTPException(409, "Public search requires monitoring mode.")
    return market


@router.post("/projects/market-search")
def search_market(payload: MarketSearch, db: Database, owner: Owner):
    from .market_search import research
    return research(db, owner.tenant_id, payload.name, checked_market(payload), payload.public)


@router.post("/projects/market-sources")
async def search_sources(payload: MarketSearch, owner: Owner):
    from .market_sources import public_sources
    if not payload.public:
        raise HTTPException(422, "Enable external checks first")
    return await public_sources(payload.name, checked_market(payload))


@router.post("/projects/preview")
def preview(payload: Scope, db: Database, owner: Owner):
    if payload.project_id:
        owned_brand(db, owner, payload.project_id)
    return preview_domains(db, owner.tenant_id, payload.official_domains, payload.project_id)


def save_project(payload, db, owner, brand=None):
    tenant = owner.tenant_id
    creating = brand is None
    if not canonical_brand(payload.protected_name):
        raise HTTPException(422, "The protected name needs a searchable letter or number")
    if get_settings().desktop and not get_settings().desktop_monitor and payload.status == "active":
        raise HTTPException(409, "Desktop projects use local review only")
    if creating and payload.status not in ("active", "draft") and not (get_settings().desktop and payload.status == "paused"):
        raise HTTPException(422, "Start a new project as active or draft")
    if not creating and (brand.project.status == "archived" or payload.status == "archived"):
        raise HTTPException(409, "Use the archive or restore action first")
    if payload.status != "draft" and not payload.official_domains:
        raise HTTPException(422, "Add at least one official domain")
    if payload.status == "active" and not payload.confirmed and not get_settings().desktop_monitor:
        raise HTTPException(422, "Confirm authorization and scope before monitoring")
    preview = preview_domains(db, tenant, payload.official_domains, None if creating else brand.project_id)
    domains = validate_scope(preview, payload.shared_confirmed)
    keywords = list(dict.fromkeys(word.lower() for word in payload.keywords))
    if creating:
        project = new_project(tenant, payload.name, payload.status)
        if payload.request_id:
            project.id = str(payload.request_id)
        brand = ProtectedBrand(tenant_id=tenant, project=project, trademarks=[payload.protected_name])
        ensure_connectors(db, tenant)
        db.add(brand)
    project = brand.project
    old = set(brand.official_domains or [])
    changed = (old != set(domains) or brand.name != payload.protected_name or brand.keywords != keywords)
    if creating or "market" in payload.model_fields_set:
        changed = changed or project.market != payload.market
        project.market = payload.market
    if creating or "affiliates" in payload.model_fields_set:
        project.affiliates = payload.affiliates
    if any(affiliate == domain or affiliate.endswith("." + domain)
           for affiliate in project.affiliates for domain in domains):
        raise HTTPException(422, "An affiliate host is already covered by an official domain")
    if "priority_alerts" in payload.model_fields_set:
        project.priority_alerts = payload.priority_alerts
    if "interval_minutes" in payload.model_fields_set and project.interval_minutes != payload.interval_minutes:
        project.interval_minutes = payload.interval_minutes
        if project.status == "active":
            project.next_check_at = utcnow()
            project.check_state = "queued"
            project.check_token = new_id()
    project.name = payload.name
    brand.name = payload.protected_name
    brand.canonical_name = canonical_brand(brand.name)
    brand.official_domains = domains
    brand.keywords = keywords
    set_status(brand, payload.status, scope_changed=changed)
    db.flush()
    record(db, owner, project, "project.created" if creating else "project.edited",
           added=sorted(set(domains) - old), removed=sorted(old - set(domains)),
           interval_minutes=project.interval_minutes, priority_alerts=project.priority_alerts,
           market=project.market, affiliates=project.affiliates,
           status=project.status, confirmed=payload.confirmed, shared_confirmed=payload.shared_confirmed)
    db.commit()
    return {"id": project.id, "brand_id": brand.id, "check_state": project.check_state}


@router.post("/projects", status_code=201)
def create_project(payload: CreateProject, db: Database, owner: Owner):
    tenant_lock(db, owner.tenant_id)
    if payload.request_id:
        existing = db.get(Project, str(payload.request_id))
        if existing:
            brand = owned_brand(db, owner, existing.id)
            scope = preview_domains(db, owner.tenant_id, payload.official_domains, existing.id)
            if (existing.name != payload.name or existing.status != payload.status
                    or existing.market != payload.market or existing.affiliates != payload.affiliates
                    or existing.interval_minutes != payload.interval_minutes
                    or existing.priority_alerts != payload.priority_alerts
                    or brand.name != payload.protected_name
                    or brand.keywords != list(dict.fromkeys(word.lower() for word in payload.keywords))
                    or brand.official_domains != validate_scope(scope, payload.shared_confirmed)):
                raise HTTPException(409, "This project was already saved. Refresh before editing it.")
            return {"id": existing.id, "brand_id": brand.id, "check_state": existing.check_state}
    return save_project(payload, db, owner)


@router.put("/projects/{project_id}")
def edit_project(project_id: str, payload: ProjectInput, db: Database, owner: Owner):
    tenant_lock(db, owner.tenant_id)
    return save_project(payload, db, owner, owned_brand(db, owner, project_id))


@router.patch("/projects/{project_id}")
def project_action(project_id: str, payload: Action, db: Database, owner: Owner):
    tenant_lock(db, owner.tenant_id)
    brand = owned_brand(db, owner, project_id)
    project = brand.project
    action = payload.action
    if action in ("pin", "unpin"):
        project.pinned = action == "pin"
    elif action == "retry_discovery":
        if not get_settings().desktop_monitor or project.status != "active" or not project.initial_scan:
            raise HTTPException(409, "Initial discovery requires an active monitored project")
        scan = dict(project.initial_scan)
        stages = [key for key in ("saved", "reports", "certificates", "daily") if scan.get(key) == "partial"]
        if not stages:
            raise HTTPException(409, "No incomplete checks to retry. Refresh the project list.")
        if "reports" in stages:
            if project.check_state == "running":
                raise HTTPException(409, "A report check is already running")
            project.check_state = "queued"
            project.next_check_at = utcnow()
            project.check_token = new_id()
        project.initial_scan = {**scan, **dict.fromkeys(stages, "queued")}
    elif action == "retry":
        if project.status != "active":
            raise HTTPException(409, "Activate this project first")
        if project.check_state not in ("running", "queued"):
            project.check_state = "queued"
            project.next_check_at = utcnow()
            project.check_token = new_id()
    elif action == "archive":
        set_status(brand, "archived")
        project.pinned = False
    elif action == "restore" and project.status == "archived":
        set_status(brand, "paused" if brand.official_domains else "draft")
    elif action == "pause" and project.status == "active":
        set_status(brand, "paused")
    else:
        raise HTTPException(409, "Project state changed. Refresh and try again.")
    record(db, owner, project, "project." + action, status=project.status)
    db.commit()
    return {"id": project.id, "status": project.status, "check_state": project.check_state}


@router.post("/project-templates")
def save_template(payload: SaveTemplate, db: Database, owner: Owner):
    tenant_lock(db, owner.tenant_id)
    brand = owned_brand(db, owner, payload.project_id)
    tenant = owner.tenant_id
    if payload.is_default:
        db.execute(update(ProjectTemplate).where(ProjectTemplate.tenant_id == tenant).values(is_default=False))
    template = db.scalar(select(ProjectTemplate).where(
        ProjectTemplate.tenant_id == tenant, ProjectTemplate.name == payload.name))
    if template is None:
        template = ProjectTemplate(tenant_id=tenant, name=payload.name)
        db.add(template)
    template.protected_name = brand.name
    template.market = brand.project.market
    template.keywords = brand.keywords
    template.is_default = payload.is_default
    db.flush()
    record(db, owner, brand.project, "template.saved", template_id=template.id)
    db.commit()
    return {"id": template.id}


@router.get("/queue")
def queue(db: Database, owner: Owner, project_id: str | None = None,
          include_campaigns: bool = False, campaign: str | None = Query(None, max_length=64),
          query: str = Query("", max_length=200),
          view: Literal["All", "New", "Investigating", "Unassigned", "Critical", "Closed"] = "All",
          page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=100),
          categories: bool = False, hosting: str = "", page_type: str = "", priority: str = ""):
    tenant = owner.tenant_id
    scope = [Incident.tenant_id == tenant, ProtectedBrand.tenant_id == tenant, Project.tenant_id == tenant]
    if project_id:
        owned_brand(db, owner, project_id)
        scope.append(Project.id == project_id)
    # Compute membership over the whole project before applying text, status or page filters.
    catalog = {}
    membership = {}
    visual_membership = {}
    infra_membership = {}
    infra_ids = {}
    if include_campaigns or campaign:
        brands = {b.id: b for b in db.scalars(select(ProtectedBrand).options(joinedload(ProtectedBrand.project))
                  .where(ProtectedBrand.tenant_id == tenant))}
        buckets = {}
        campaign_rows = db.execute(select(Incident.id, Incident.brand_id, Incident.domain, OPEN)
                .select_from(Incident).join(ProtectedBrand).join(Project).where(*scope)).all()
        for group, ids in infrastructure_campaigns(db, tenant, brands, campaign_rows):
            catalog[group["key"]] = group
            infra_ids[group["key"]] = ids
            for iid in ids:
                infra_membership.setdefault(iid, []).append(group["key"])
        for group, ids in visual_campaigns(db, tenant, brands, campaign_rows):
            catalog[group["key"]] = group
            visual_membership.update(dict.fromkeys(ids, group["key"]))
        for iid, bid, domain, opened in campaign_rows:
            brand = brands[bid]
            match = pattern_for(brand, domain)
            if not match:
                continue
            key = campaign_key(brand.project_id, match.label)
            group = buckets.setdefault(key, dict(key=key, label=match.label, basis=match.basis, project=brand.project.name,
                                                 project_id=brand.project_id, ids=[], domains=set(), open=0))
            group["ids"].append(iid)
            group["domains"].add(domain)
            group["open"] += int(opened)
        for key, group in buckets.items():
            if len(group["domains"]) < 2:
                continue
            ids = group.pop("ids")
            group["domains"] = len(group["domains"])
            group["total"] = len(ids)
            membership.update(dict.fromkeys(ids, key))
            catalog[key] = group
        if campaign:
            scope.append(Incident.id.in_([iid for mapping in (membership, visual_membership)
                                          for iid, key in mapping.items() if key == campaign] + infra_ids.get(campaign, [])))
    if query.strip():
        pattern = query.strip().lower()
        scope.append(or_(*(func.lower(column).contains(pattern, autoescape=True)
                           for column in (Incident.domain, ProtectedBrand.name, Project.name))))
    filters = {
        "New": Incident.status == IncidentStatus.NEW,
        "Investigating": Incident.status == IncidentStatus.INVESTIGATING,
        "Critical": and_(OPEN, Incident.severity == Severity.CRITICAL),
        "Unassigned": and_(OPEN, Incident.assigned_to.is_(None)),
        "Closed": Incident.status == IncidentStatus.CLOSED,
    }
    selected = filters.get(view, True)

    def scoped(*columns):
        return select(*columns).select_from(Incident).join(ProtectedBrand).join(Project).where(*scope)

    facets = None
    order = [Incident.risk_score.desc(), Incident.created_at.desc(), Incident.id]
    if categories or hosting or page_type or priority:
        if priority and priority not in FILTERS:
            raise HTTPException(422, "Unknown review priority")
        if (hosting and hosting not in HOSTS) or (page_type and page_type not in (*PAGE_TYPES, EXCLUDE_PARKED)):
            raise HTTPException(422, "Unknown incident category")
        candidates = db.execute(scoped(Incident.id, Incident.brand_id, Incident.domain, selected)).all()
        index = category_index(db, tenant, candidates)
        groups = prioritize(db, tenant, index, db.execute(scoped(Incident.id, Incident.status, Incident.severity)))
        order.insert(0, case(*[(Incident.id.in_(groups[label]), rank)
                               for rank, label in enumerate(PRIORITIES)], else_=len(PRIORITIES)))
        visible, _ = category_counts(index, candidates, hosting, page_type)
        selected_ids = {row.id for row in candidates if row[3]}.intersection(visible)
        if priority:
            allowed = set(groups[priority])
            candidates = [row for row in candidates if row.id in allowed]
        matching, facets = category_counts(index, candidates, hosting, page_type)
        facets["priorities"] = {k: len(selected_ids.intersection(v)) for k, v in groups.items()}
        if hosting or page_type or priority:
            scope.append(Incident.id.in_(matching))

    totals = db.execute(scoped(
        func.count().label("all"), count_if(selected).label("total"),
        func.count(func.distinct(Incident.brand_id)).label("brands"),
        *(count_if(condition).label(key.lower()) for key, condition in filters.items()),
    )).mappings().one()
    active_case = select(Investigation.id).join(InvestigationFinding).where(
        InvestigationFinding.incident_id == Incident.id, InvestigationFinding.active.is_(True),
        Investigation.tenant_id == tenant, Investigation.project_id == Project.id
    ).correlate(Incident, Project).scalar_subquery()
    rows = db.execute(scoped(Incident, ProtectedBrand.name, Project.id, active_case).where(selected)
                      .options(selectinload(Incident.contributions))
                      .order_by(*order)
                      .offset((page - 1) * size).limit(size))
    result = {"totals": dict(totals), "page": page, "size": size,
              "items": [dict(IncidentView.model_validate(item).model_dump(), brand_name=name, project_id=pid,
                             investigation_id=case_id) for item, name, pid, case_id in rows]}
    if facets is not None:
        result["categories"] = facets
        for row in result["items"]:
            row["category"] = index.get(row["id"])
    if include_campaigns or campaign:
        result["campaigns"] = sorted(catalog.values(), key=lambda g: (-g["open"], -g["total"], g["key"]))
        for row in result["items"]:
            row["campaign_key"] = membership.get(row["id"])
            row["infrastructure_keys"] = infra_membership.get(row["id"], [])
            row["visual_campaign_key"] = visual_membership.get(row["id"])
    if campaign:
        eligible = scoped(Incident.id, Incident.domain).where(selected, OPEN, active_case.is_(None),
            Project.status.in_(("active", "paused"))).order_by(*order)
        result["eligible"] = [dict(row) for row in db.execute(eligible.limit(100)).mappings()]
    return result
