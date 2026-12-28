import hashlib
import gzip
import asyncio
import socket
import re
from pathlib import Path
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import unquote, urlsplit

import httpx

from .markets import operator_context, title_context
from .infrastructure import merge_reports
from .page_categories import scan_category
from .config import get_settings
from .detection import canonical_brand, normalize_domain


@dataclass(frozen=True)
class ConnectorObservation:
    source: str
    domain: str
    url: str | None
    observed_at: datetime
    raw_hash: str
    payload: dict[str, Any]


class Connector(ABC):
    name: str
    version = "1.0"

    @abstractmethod
    async def fetch(self, target: str, checkpoint: dict[str, Any]) -> tuple[list[ConnectorObservation], dict[str, Any]]:
        """Return relevant observations and the next durable checkpoint."""

    @staticmethod
    def observation(source: str, domain: str, payload: dict[str, Any], url: str | None = None) -> ConnectorObservation:
        raw = repr(sorted(payload.items())).encode()
        return ConnectorObservation(source, domain, url, datetime.now(timezone.utc), hashlib.sha256(raw).hexdigest(), payload)


class CertificateTransparencyConnector(Connector):
    name = "certificate_transparency"

    version = "2.3"

    def __init__(self, *, extended=False):
        self.extended = extended
        self._lock = asyncio.Lock()
        self._resume_at = 0.0

    def _cooldown(self, exc):
        if not getattr(self, "interval", 0):
            return
        delay = 30
        if isinstance(exc, httpx.HTTPStatusError):
            if exc.response.status_code in (401, 403, 429):
                delay = 300
            retry = exc.response.headers.get("Retry-After", "")
            if retry.isdecimal() and len(retry) <= 8:
                delay = max(delay, int(retry))
        self._resume_at = asyncio.get_running_loop().time() + delay

    @staticmethod
    async def _search(client, pattern, history_first, cutoff, *, alternate=True):
        # The two crt.sh query plans can time out independently. Request the
        # full history on recovery, then apply our own expiration cutoff.
        plans = (history_first, not history_first) if alternate else (history_first,)
        saw_empty = False
        for history in plans:
            params = {"q": pattern, "output": "json"}
            if not history:
                params["exclude"] = "expired"
            try:
                response = await client.get(get_settings().ct_search_url, params=params)
                response.raise_for_status()
                rows = response.json()
                if not isinstance(rows, list) or any(
                    not isinstance(row, dict) or not isinstance(row.get("name_value"), str)
                    for row in rows
                ):
                    raise ValueError("Invalid certificate search response")
                # Validate before accepting the search so an invalid date can
                # use the alternate plan without discarding the other search.
                eligible = []
                for row in rows:
                    if row.get("not_after"):
                        try:
                            expiry = datetime.fromisoformat(row["not_after"])
                        except (TypeError, ValueError):
                            raise ValueError("Invalid certificate expiration") from None
                        if expiry.replace(tzinfo=expiry.tzinfo or timezone.utc) < cutoff:
                            continue
                    eligible.append(row)
                # A nonempty archive can consist entirely of pre-gap records.
                rows = eligible
                # A 200 with [] can be a false negative. Cross-check with the
                # other expiration filter before treating it as an empty search.
                if rows or history == plans[-1]:
                    return rows, history
                saw_empty = True
            except (httpx.RequestError, httpx.HTTPStatusError, ValueError) as exc:
                if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code not in (404, 408, 500, 502, 503, 504):
                    raise
                if history == plans[-1]:
                    # An empty first plan followed by a transient error still
                    # needs the prefix fallback. Respect rate limits above.
                    if saw_empty:
                        return [], history_first
                    raise
            await asyncio.sleep(3)

    async def fetch(self, target: str, checkpoint: dict[str, Any]) -> tuple[list[ConnectorObservation], dict[str, Any]]:
        # Initial and scheduled desktop sweeps share one provider budget.
        async with self._lock:
            wait = self._resume_at - asyncio.get_running_loop().time()
            if wait > 0:
                await asyncio.sleep(wait)
            try:
                return await self._fetch(target, checkpoint)
            except (httpx.RequestError, httpx.HTTPStatusError) as exc:
                self._cooldown(exc)
                raise

    async def _fetch(self, target, checkpoint):
        if not target:
            raise ValueError("Missing certificate search target")
        if checkpoint.get("target", target) != target:
            checkpoint = {}
        patterns = {"keyword": f"%{target}%"}
        if self.extended:
            patterns["brand label"] = f"{target}.%"
        now = datetime.now(timezone.utc)
        seen = dict.fromkeys(checkpoint.get("seen", []))
        observations = []
        certificates = set()
        failures = []
        previous = checkpoint.get("searches", {})
        searches = {}
        successes = 0
        async with httpx.AsyncClient(timeout=80, follow_redirects=False) as client:
            for name, pattern in patterns.items():
                prior = previous.get(name, {})
                gaps = [prior.get("gap_since"), checkpoint.get("failed_since")]
                if not previous and checkpoint.get("warning"):
                    gaps.append(checkpoint.get("last_poll"))
                # A restart or long delay can span a certificate's entire lifetime.
                # On frequent partial retries, avoid re-querying a healthy search.
                interval = getattr(self, "interval", 0)
                last = prior.get("last_poll") or checkpoint.get("last_poll")
                if interval and last:
                    age = (now - datetime.fromisoformat(last)).total_seconds()
                    if age > interval * 2:
                        gaps.append(last)
                    elif 0 <= age < interval and prior and not any(gaps):
                        searches[name] = prior
                        continue
                cutoff = min((datetime.fromisoformat(t) for t in gaps if t), default=now)
                recovering = cutoff.isoformat() if any(gaps) else None
                incomplete = None
                try:
                    try:
                        rows, history = await self._search(client, pattern, bool(recovering), cutoff)
                    except (httpx.RequestError, httpx.HTTPStatusError) as exc:
                        status = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else None
                        if name != "keyword" or status not in (None, 404, 408, 500, 502, 503, 504):
                            raise
                        incomplete = f"HTTP {status}" if status else type(exc).__name__
                        rows, history = [], False
                    if not rows and name == "keyword":
                        # Prefix matches cannot establish coverage of prefixed impersonators.
                        incomplete = incomplete or "returned empty or outdated results"
                        await asyncio.sleep(5)
                        rows, _ = await self._search(client, f"{target}%", True, cutoff, alternate=False)
                    elif not rows:
                        incomplete = "returned empty or outdated results"
                except (httpx.RequestError, httpx.HTTPStatusError, ValueError) as exc:
                    status = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else None
                    if not successes and (status in (401, 403, 429) or name == next(reversed(patterns))):
                        raise
                    if status in (401, 403, 429):
                        self._cooldown(exc)
                    reason = f"HTTP {status}" if status else type(exc).__name__
                    failures.append(f"{name} {reason}")
                    searches[name] = {**prior, "gap_since": recovering or prior.get("last_poll") or now.isoformat()}
                    continue
                successes += 1
                searches[name] = {"last_poll": now.isoformat(), "history": history and not incomplete}
                if incomplete:
                    searches[name]["gap_since"] = recovering or last or now.isoformat()
                    detail = "prefix fallback only" if rows else "coverage unverified"
                    failures.append(f"{name} {incomplete}, {detail}")
                elif recovering and not history:
                    searches[name]["gap_since"] = recovering
                    failures.append(f"{name} active only, history pending")
                for row in rows:
                    certificates.add(row.get("id", (name, len(certificates))))
                    for value in row["name_value"].splitlines():
                        candidate = value.strip().removeprefix("*.")
                        if not candidate or any(c in candidate for c in "/:@?#"):
                            continue
                        try:
                            domain, unicode_domain = normalize_domain(candidate)
                        except ValueError:
                            continue
                        if target not in canonical_brand(unicode_domain) and target not in canonical_brand(domain):
                            continue
                        if domain not in seen:
                            observations.append(self.observation(self.name, domain, row))
                            seen[domain] = None
        state = {"seen": list(seen)[-10000:], "certificates": len(certificates),
                 "target": target, "last_poll": now.isoformat(), "searches": searches}
        if failures:
            state["warning"] = "; ".join(failures)
        return observations, state


class DNSCandidateConnector(Connector):
    name = "dns_candidates"
    version = "1.1"

    async def fetch(self, target: str, checkpoint: dict[str, Any]) -> tuple[list[ConnectorObservation], dict[str, Any]]:
        try:
            rows = await asyncio.to_thread(socket.getaddrinfo, target, 443, 0, socket.SOCK_STREAM, socket.IPPROTO_TCP)
            addresses = sorted({item[4][0] for item in rows})
        except socket.gaierror:
            return [], checkpoint
        payload = {"addresses": addresses, "queried_domain": target}
        return [self.observation(self.name, target, payload)], {"last_domain": target, "last_poll": datetime.now(timezone.utc).isoformat()}


class RDAPRegistrationConnector(Connector):
    """Emits freshly registered generated candidates, including names with no DNS yet."""

    name = "rdap_candidates"
    version = "2.0"

    def __init__(self, max_age_days: int = 90, *, clock: Callable[[], datetime] | None = None):
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.max_age_days = max(0, max_age_days)

    async def fetch(self, target: str, checkpoint: dict[str, Any]) -> tuple[list[ConnectorObservation], dict[str, Any]]:
        rdap = await fetch_rdap(target)
        now = self.clock()
        next_checkpoint = {"last_domain": target, "last_poll": now.isoformat()}
        if rdap.get("status") == "not_found":
            return [], next_checkpoint
        registered_at = rdap_registration_date(rdap)
        if registered_at is None:
            return [], {**next_checkpoint, "result": "registration_date_missing"}
        age_seconds = (now - registered_at).total_seconds()
        age_days = max(0, int(age_seconds // 86400))
        if age_seconds < -86400 or age_days > self.max_age_days:
            return [], {**next_checkpoint, "result": "outside_freshness_window", "registration_age_days": age_days}
        payload = {
            "queried_domain": target,
            "rdap": rdap,
            "fresh_registration": {
                "registered_at": registered_at.isoformat(),
                "age_days": age_days,
                "window_days": self.max_age_days,
            },
        }
        return [self.observation(self.name, target, payload)], next_checkpoint


class URLhausConnector(Connector):
    name = "urlhaus"

    async def fetch(self, target: str, checkpoint: dict[str, Any]) -> tuple[list[ConnectorObservation], dict[str, Any]]:
        settings = get_settings()
        if not settings.urlhaus_auth_key:
            return [], {**checkpoint, "status": "credential_required"}
        headers = {"Auth-Key": settings.urlhaus_auth_key}
        async with httpx.AsyncClient(timeout=20) as client:
            response = await client.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": target}, headers=headers)
            response.raise_for_status()
        payload = response.json()
        if payload.get("query_status") != "ok":
            return [], {"last_domain": target, "last_poll": datetime.now(timezone.utc).isoformat()}
        return [self.observation(self.name, target, payload)], {"last_domain": target, "last_poll": datetime.now(timezone.utc).isoformat()}


def brand_path(value, target):
    """Match only the URL's own host and path. Ignore queries, fragments and embedded URLs."""
    if len(target) < 4 or not isinstance(value, str):
        return None
    try:
        parts = urlsplit(value)
        if parts.scheme not in ("https", "http") or not parts.hostname:
            return None
        domain, display = normalize_domain(parts.hostname)
    except ValueError:
        return None
    path = unquote(parts.path[:4096])
    if "://" in path or "//" in path or target in canonical_brand(display):
        return None
    if re.search(r"(?<![a-z0-9])" + re.escape(target) + r"(?![a-z0-9])", path, re.I):
        return domain
    return None


class URLScanConnector(Connector):
    """Reads public urlscan search metadata without visiting candidate websites."""

    name = "urlscan"
    titles = False

    async def fetch(self, target: str, checkpoint: dict[str, Any]) -> tuple[list[ConnectorObservation], dict[str, Any]]:
        if self.titles and checkpoint.get("title_rules") != 2:
            checkpoint = {}
        query = (f'page.title:"{target}"' if self.titles else f"task.url:{target}") + " AND date:>now-30d"
        rows = []
        cursor = checkpoint.get("older") if checkpoint.get("query") == query else None
        warning = None
        async with httpx.AsyncClient(timeout=20, follow_redirects=False) as client:
            # Always check the latest page, then continue bounded historical backfill.
            for page_number in range(3):
                params = {"q": query, "size": 100}
                if page_number and cursor:
                    params["search_after"] = cursor
                try:
                    response = await client.get("https://urlscan.io/api/v1/search/", params=params)
                    response.raise_for_status()
                    batch = response.json()["results"]
                    if not isinstance(batch, list):
                        raise ValueError("Invalid report page")
                except (httpx.HTTPError, ValueError, KeyError) as exc:
                    if not rows:
                        raise
                    warning = f"Older reports unavailable ({type(exc).__name__}). Retrying next cycle."
                    break
                rows.extend(batch)
                if len(batch) < 100:
                    cursor = None
                    break
                if page_number and batch[-1].get("sort") is None:
                    warning = "No pagination cursor for older reports"
                    break
                if not page_number and cursor:
                    continue
                sort = batch[-1].get("sort")
                if not isinstance(sort, list) or not sort:
                    warning = "No pagination cursor for older reports"
                    break
                cursor = ",".join(map(str, sort))
        seen = set(checkpoint.get("seen", []))
        observations: list[ConnectorObservation] = []
        for row in rows:
            task = row.get("task") or {}
            page = row.get("page") or {}
            scan_id = str(task.get("uuid") or row.get("_id") or "")
            domains: set[str] = set()
            if self.titles:
                if not re.search(r"(?<![a-z0-9])" + re.escape(target) + r"(?![a-z0-9])", str(page.get("title", "")), re.I):
                    continue
                # A redirect's landing page title cannot be attributed to the referring host.
                values = (page.get("domain") or page.get("url"),)
            else:
                values = (task.get("url"), page.get("url"), page.get("domain"))
                for url in values[:2]:
                    host = brand_path(url, target)
                    key = f"path:{scan_id}:{host}"
                    if host and key not in seen:
                        observations.append(self.observation(self.name, host, {
                            "scan_id": scan_id, "observed_at": task.get("time"), "path_brand": target,
                            "landing_host": host if page.get("domain") == host else None,
                            **scan_category(page, host),
                        }))
                        seen.add(key)
            for value in values:
                if not value:
                    continue
                candidate = str(value).strip()
                try:
                    hostname = urlsplit(candidate if "://" in candidate else f"//{candidate}", scheme="https").hostname
                except ValueError:
                    continue
                if hostname and (self.titles or target in canonical_brand(hostname)):
                    domains.add(hostname)
            for candidate in sorted(domains):
                key = f"{scan_id}:{candidate}"
                if key in seen:
                    continue
                try:
                    domain, _ = normalize_domain(candidate)
                except ValueError:
                    continue
                if self.titles:
                    title = str(page.get("title", ""))
                    context = title_context(title)
                    roles = operator_context(title, target)
                    if roles:
                        context["roles"] = roles
                    observations.append(self.observation(self.name, domain, {
                        "scan_id": scan_id, "observed_at": task.get("time"), "title_brand": target,
                        "title_context": context,
                        **scan_category(page, domain),
                    }))
                    seen.add(key)
                    continue
                evidence = {
                    "scan_id": scan_id,
                    "scan_url": f"https://urlscan.io/result/{scan_id}/" if scan_id else None,
                    "submitted_url": task.get("url"),
                    "effective_url": page.get("url"),
                    "page_domain": page.get("domain"),
                    "landing_host": domain if page.get("domain") == domain else None,
                    "page_title": page.get("title"),
                    **scan_category(page, domain),
                    "page_ip": page.get("ip"),
                    "observed_at": task.get("time"),
                    "verdicts": row.get("verdicts") or {},
                }
                observations.append(self.observation(self.name, domain, evidence, url=task.get("url")))
                seen.add(key)
        previous = checkpoint.get("infrastructure", {}) if checkpoint.get("query") == query else {}
        return observations, {"infrastructure": merge_reports(previous, rows, target),
                              "seen": sorted(seen)[-3000:], "last_poll": datetime.now(timezone.utc).isoformat(), "query": query, "title_rules": 2 if self.titles else None, "older": cursor, "warning": warning}


class URLScanTitles(URLScanConnector):
    name = "urlscan_titles"
    titles = True
    interval = 6 * 3600


class CZDSZoneConnector(Connector):
    """Streams approved CZDS zone files and retains only target-matching names."""

    name = "czds"

    async def fetch(self, target: str, checkpoint: dict[str, Any]) -> tuple[list[ConnectorObservation], dict[str, Any]]:
        directory = Path(get_settings().czds_directory)
        observations: list[ConnectorObservation] = []
        processed = set(checkpoint.get("files", []))
        files = sorted(directory.glob("*.zone.gz")) if directory.exists() else []
        compact_target = target.lower().replace("-", "")
        for path in files:
            signature = f"{path.name}:{path.stat().st_mtime_ns}:{path.stat().st_size}"
            if signature in processed:
                continue
            with gzip.open(path, "rt", encoding="utf-8", errors="ignore") as stream:
                for line in stream:
                    domain = line.partition(" ")[0].rstrip(".").lower()
                    label = domain.split(".", 1)[0].replace("-", "")
                    if compact_target not in label:
                        continue
                    payload = {"zone_file": path.name, "record": line[:1000].strip()}
                    observations.append(self.observation(self.name, domain, payload))
                    if len(observations) >= 5000:
                        break
            processed.add(signature)
        return observations, {"files": sorted(processed)[-1000:], "last_poll": datetime.now(timezone.utc).isoformat()}


async def fetch_rdap(domain: str) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=20, follow_redirects=True) as client:
        response = await client.get(f"{get_settings().rdap_base_url}{domain}")
        if response.status_code == 404:
            return {"status": "not_found"}
        response.raise_for_status()
        data = response.json()
    return {
        "handle": data.get("handle"),
        "status": data.get("status", []),
        "events": data.get("events", []),
        "nameservers": [item.get("ldhName") for item in data.get("nameservers", [])],
        "entities": [{"handle": item.get("handle"), "roles": item.get("roles", [])} for item in data.get("entities", [])],
        "raw": data,
    }


def rdap_registration_date(rdap: dict[str, Any]) -> datetime | None:
    for event in rdap.get("events", []):
        if event.get("eventAction") not in {"registration", "registered"}:
            continue
        value = event.get("eventDate")
        if not isinstance(value, str):
            continue
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None
