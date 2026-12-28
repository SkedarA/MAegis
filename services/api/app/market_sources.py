"""Explicit, read-only public name checks. Never contact proposed domains."""
import asyncio
import re
import time
from datetime import datetime, timezone

import httpx

from .config import get_settings
from .detection import canonical_brand

EU = set("AT BE BG HR CY CZ DE DK EE ES FI FR GR HU IE IT LT LU LV MT NL PL PT RO SE SI SK".split())
MULTI = dict(RO="ro com.ro", GB="co.uk uk", AU="com.au au", NZ="co.nz nz", BR="com.br",
             ZA="co.za", IN="in co.in", JP="jp co.jp", MX="com.mx mx", TR="com.tr tr",
             IL="co.il", CN="cn com.cn", KR="co.kr kr", ID="id co.id", SG="sg com.sg",
             GR="gr", XK="", BV="", EH="", UM="", SJ="", GLOBAL="")
BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
_registry = (0, {})


def candidates(name, market):
    local = MULTI.get(market, market.lower()).split()
    target = canonical_brand(name)
    labels = [target]
    hyphen = "-".join(filter(None, map(canonical_brand, re.split(r"[\s-]+", name))))
    if hyphen != target and len(hyphen) <= 63 and not hyphen.startswith("xn--"):
        labels.append(hyphen)
    return list(dict.fromkeys(f"{label}.{suffix}" for label in labels
                              for suffix in [*local, "com", "net"]))


async def registry_map(client):
    global _registry
    if _registry[0] > time.monotonic():
        return _registry[1]
    result = await client.get(BOOTSTRAP)
    services = result.raise_for_status().json()["services"]
    mapping = {}
    for zones, urls in services:
        for url in urls:
            if url.startswith("https://"):
                for zone in zones:
                    mapping.setdefault(zone, url.rstrip("/") + "/")
    if mapping:
        _registry = time.monotonic() + 86400, mapping
    return mapping


async def domain_check(client, domain, registry):
    registry_miss = False
    if registry:
        try:
            response = await client.get(registry + "domain/" + domain)
            registry_miss = (response.status_code == 404 and not response.content
                             and response.headers.get("content-type", "").split(";")[0] == "application/rdap+json")
            data = response.json() if response.content else {}
            if response.status_code == 200 and data.get("ldhName", "").lower() == domain:
                return "Registered", "Registry RDAP"
            if response.status_code == 404 and data.get("errorCode") == 404:
                return "Possibly available", "RDAP found no registration"
        except (ValueError, AttributeError, httpx.HTTPError):
            pass
    response = await client.get("https://dns.google/resolve", params={"name": domain, "type": "NS"})
    data = response.raise_for_status().json()
    if data["Status"] == 0 and any(row.get("type") in (2, 5) and
            row.get("name", "").lower().rstrip(".") == domain for row in data.get("Answer", [])):
        return "DNS active", "Google DNS"
    if data["Status"] == 3:
        if registry_miss:
            return "Possibly available", "RDAP 404 and DNS name absent"
        return "Unverified", "No DNS name found"
    return "Unverified", "No conclusive record"


async def businesses(client, name, market):
    params = {"filter[entity.legalName]": name, "page[size]": 15}
    if market != "GLOBAL":
        params["filter[entity.legalAddress.country]"] = market
    response = await client.get("https://api.gleif.org/api/v1/lei-records", params=params)
    results = []
    for row in response.raise_for_status().json()["data"]:
        entity = row["attributes"]["entity"]
        country = entity["legalAddress"]["country"]
        label = entity["legalName"]["name"]
        if (market == "GLOBAL" or market == country) and canonical_brand(name) in canonical_brand(label):
            if re.fullmatch("[A-Z0-9]{20}", row["id"]):
                results.append(dict(name=label, detail=country + " / " + entity["status"],
                                    url="https://search.gleif.org/#/record/" + row["id"]))
    return results


async def apps(client, name, market):
    country = "US" if market == "GLOBAL" else market
    response = await client.get("https://itunes.apple.com/search",
                                params=dict(term=name, entity="software", country=country, limit=20))
    results = []
    for row in response.raise_for_status().json()["results"]:
        label, seller = row["trackName"], row["sellerName"]
        if any(canonical_brand(name) in canonical_brand(v) for v in (label, seller)):
            results.append(dict(name=label, detail=seller,
                                url=f"https://apps.apple.com/{country.lower()}/app/id{int(row['trackId'])}"))
    return results


async def trademarks(client, name, market):
    cfg = get_settings()
    if market not in EU | {"GLOBAL"}:
        return "manual"
    if not cfg.euipo_client_id or not cfg.euipo_client_secret:
        return "credentials"
    token = await client.post("https://euipo.europa.eu/cas-server-webapp/oidc/accessToken",
                              data=dict(grant_type="client_credentials", scope="uid",
                                        client_id=cfg.euipo_client_id, client_secret=cfg.euipo_client_secret))
    headers = {"Authorization": "Bearer " + token.raise_for_status().json()["access_token"],
               "X-IBM-Client-Id": cfg.euipo_client_id}
    terms = [canonical_brand(name), " ".join(re.findall(r"[a-z0-9]+", name.lower()))]
    query = "(" + " or ".join(f'wordMarkSpecification.verbalElement=="*{term}*"'
                              for term in dict.fromkeys(terms) if term) + ")"
    if market != "GLOBAL":
        office = "BX" if market in {"BE", "NL", "LU"} else market
        query += f" and (registrationOffice==EM or registrationOffice=={office})"
    response = await client.get("https://api.euipo.europa.eu/tmview-search/trademarks",
                                headers=headers, params={"query": query, "size": 20})
    records = []
    for item in response.raise_for_status().json()["trademarks"]:
        records.append(dict(name=item["wordMarkSpecification"]["verbalElement"],
                            office=item["registrationOffice"], status=item["status"],
                            number=item["applicationNumber"], classes=item.get("niceClasses") or []))
    return records


async def attempt(operation, default):
    try:
        return await asyncio.wait_for(operation, timeout=9)
    except (httpx.HTTPError, TimeoutError, ValueError, KeyError, TypeError, AttributeError):
        return default


async def domains(client, name, market):
    registry = await attempt(registry_map(client), {})
    async def lookup(domain):
        base = registry.get(domain.split(".")[-1])
        status, evidence = await attempt(domain_check(client, domain, base), ("Unverified", "Lookup unavailable"))
        return dict(domain=domain, status=status, evidence=evidence)
    return await asyncio.gather(*(lookup(d) for d in candidates(name, market)))


async def public_sources(name, market):
    async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
        checks, entities, listings, marks = await asyncio.gather(
            domains(client, name, market), attempt(businesses(client, name, market), None),
            attempt(apps(client, name, market), None), attempt(trademarks(client, name, market), "unavailable"))
    return dict(domains=checks, businesses=entities, apps=listings, marks=marks,
                checked=datetime.now(timezone.utc).isoformat())
