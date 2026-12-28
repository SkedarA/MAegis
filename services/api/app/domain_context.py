from datetime import datetime
from typing import Any

from .enrichment import registration_date
from .domain_names import normalize_domain, platform_for, registrable_domain


def _vcard_values(entity: dict[str, Any], field: str) -> list[str]:
    vcard = entity.get("vcardArray")
    rows = vcard[1] if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list) else []
    values: list[str] = []
    for row in rows:
        if isinstance(row, list) and len(row) >= 4 and row[0] == field and isinstance(row[3], str):
            values.append(row[3].removeprefix("mailto:"))
    return values


def registrar_from_rdap(rdap: dict[str, Any] | None) -> dict[str, str | None]:
    raw = (rdap or {}).get("raw") if isinstance(rdap, dict) else None
    entities = raw.get("entities", []) if isinstance(raw, dict) else []
    registrar = next((item for item in entities if isinstance(item, dict) and "registrar" in item.get("roles", [])), None)
    if not registrar:
        return {"name": None, "contact": None}
    names = _vcard_values(registrar, "fn")
    emails = _vcard_values(registrar, "email")
    urls = _vcard_values(registrar, "url")
    return {
        "name": names[0] if names else registrar.get("handle"),
        "contact": emails[0] if emails else urls[0] if urls else None,
    }


def build_domain_context(domain: str, evidence: list[dict[str, Any]]) -> dict[str, Any]:
    domain = normalize_domain(domain)[0]
    platform = platform_for(domain)
    rdap = next((item.get("payload") for item in evidence if item.get("evidence_type") == "rdap"), None)
    registered: datetime | None = None if platform else registration_date(rdap or {})
    registrar = {"name": None, "contact": None} if platform else registrar_from_rdap(rdap)
    if platform:
        suffix, provider = platform
        return {
            "domain_type": "platform_tenant",
            "registrable_domain": suffix,
            "platform_suffix": suffix,
            "hosting_provider": provider,
            "registrar": registrar,
            "registration_date": None,
            "registration_relevant": False,
        }
    return {
        "domain_type": "registered_domain",
        "registrable_domain": registrable_domain(domain),
        "platform_suffix": None,
        "hosting_provider": {"name": None, "contact": None},
        "registrar": registrar,
        "registration_date": registered.isoformat() if registered else None,
        "registration_relevant": True,
    }
