"""Public brand monitoring feeds. No network requests to reported hosts."""
import asyncio
import bz2
import csv
import json
from urllib.parse import urlsplit
import io
import zipfile
import re
import time
from datetime import datetime, timezone

import httpx

from .connectors import Connector
from .detection import numbered_identity, ASCII_HOMOGLYPHS, analyze_domain, normalize_domain
from .incident_policy import BRAND_SIGNALS

FEED = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt"
ARMY = "https://phishing.army/download/phishing-army-domains.txt"
DAILY = "https://dnsniffer.com"
REPORT_SOURCES = {"safebet_onjn_snapshot", "cert_polska", "phishtank", "urlscan_titles", "urlscan", "phishing_database", "phishing_army", "newly_detected", "certificate_transparency", "daily_ct", "live_ct", "hosted_ct"}


async def download(url, limit, *, headers=None):
    body = bytearray()
    async with httpx.AsyncClient(timeout=45, follow_redirects=False) as client:
        for attempt in range(2):
            async with client.stream("GET", url, headers=headers) as response:
                if response.is_redirect and not attempt and url == PhishTank.url:
                    destination = response.url.join(response.headers["location"])
                    if (destination.scheme != "https" or destination.host != "cdn.phishtank.com"
                            or destination.port not in (None, 443) or destination.userinfo
                            or destination.path != "/datadumps/verified_online.csv.bz2"):
                        raise ValueError("Unexpected PhishTank redirect")
                    url = str(destination)
                    continue
                response.raise_for_status()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > limit:
                        raise ValueError("Oversized public feed")
                return bytes(body)
    raise ValueError("Unexpected download response")


def unpack_daily(body):
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        files = archive.infolist()
        if len(files) != 1 or files[0].file_size > 96_000_000:
            raise ValueError("Unexpected daily archive")
        with archive.open(files[0]) as stream:
            if stream.readline(100).strip().lower() != b"domain":
                raise ValueError("Unexpected daily header")
            return tuple(line.strip().lower().decode("utf-8") for line in stream if 3 <= len(line) <= 255)


def prefilter(target, *, visual_digits=False):
    # Filter locally before IDNA and scoring. Include substitutions, insertions,
    # deletions and adjacent transpositions, including those across word breaks.
    if len(target) < 5 or len(target) >= 10:
        return re.compile("|".join(re.escape(target[i:i+2]) for i in range(0, len(target)-1, 2)))
    parts = [re.escape(c) for c in target]
    patterns = ["".join(parts[:i] + [".{0,2}"] + parts[i+1:]) for i in range(len(parts))]
    patterns += ["".join(parts[:i] + parts[i:i+2][::-1] + parts[i+2:]) for i in range(len(parts)-1)]
    if visual_digits:
        # A run of arbitrary digits would match millions of unrelated CT names.
        patterns.append("".join("[" + c + "".join(d for d in ASCII_HOMOGLYPHS.get(c, ()) if d.isdigit())
                                + "]" for c in parts))
    else:
        patterns.append("".join("[0-9" + c + "]" for c in parts))
    return re.compile("|".join(patterns))



class PhishingReports(Connector):
    name = "phishing_database"
    url = FEED
    _expires = 0.0
    _hosts = ()

    @classmethod
    async def hosts(cls):
        if time.monotonic() >= cls._expires:
            body = await download(cls.url, 32_000_000)
            hosts = tuple(x.strip().lower() for x in body.decode().splitlines()
                          if re.fullmatch(r"[\w.-]{1,253}", x.strip()) and "." in x)
            if len(hosts) < 100:
                raise ValueError("Incomplete phishing feed")
            cls._hosts = hosts
            cls._expires = time.monotonic() + 840
        return cls._hosts

    def matches(self, hosts, target):
        pattern = prefilter(target)
        seen = set()
        for host in hosts:
            compact = host.replace("-", "").replace(".", "")
            if "xn--" not in host and host.isascii() and not pattern.search(compact) and not (target.endswith(host.rsplit(".", 1)[-1]) and numbered_identity(host, target)):
                continue
            try:
                domain, display = normalize_domain(host)
            except ValueError:
                continue
            if domain in seen:
                continue
            signals = analyze_domain(domain, display, target, [])
            if any(s.name in BRAND_SIGNALS or s.name == "possible_brand_fragment" for s in signals):
                seen.add(domain)
                yield self.observation(self.name, domain, self.evidence(domain))

    def evidence(self, domain):
        return {"domain": domain, "phishing_report": self.url}

    async def fetch(self, target, checkpoint):
        hosts = await self.hosts()
        rows = await asyncio.to_thread(lambda: list(self.matches(hosts, target)))
        return rows, {"last_poll": datetime.now(timezone.utc).isoformat(), "hosts_checked": len(hosts)}


class PhishingArmy(PhishingReports):
    name = "phishing_army"
    url = ARMY
    _expires = 0.0


class NewlyDetected(PhishingReports):
    """Daily CT and zone aggregate. Appearance here is not a malicious verdict."""
    name = "newly_detected"
    _expires = 0.0
    published = None

    @classmethod
    async def hosts(cls):
        if time.monotonic() >= cls._expires:
            async with httpx.AsyncClient(timeout=20) as client:
                response = await client.get(DAILY + "/api/v1/datasets?category=newly_detected")
                response.raise_for_status()
            item = next((x for x in response.json()["data"] if x.get("periodicity") == "daily"), None)
            if not item or not re.fullmatch(r"/exports/[\w.-]+\.zip", item["download_url"]):
                raise ValueError("Daily export missing")
            stamp = item["last_updated"]
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(stamp)).total_seconds()
            if age > 48 * 3600 or age < -3600:
                raise ValueError("Daily domain export is stale or incorrectly dated")
            if stamp != cls.published:
                body = await download(DAILY + item["download_url"], 32_000_000)
                hosts = await asyncio.to_thread(unpack_daily, body)
                if len(hosts) < max(100, int(item["row_count"]) * .98):
                    raise ValueError("Incomplete daily export")
                cls._hosts, cls.published = hosts, stamp
            cls._expires = time.monotonic() + 1800
        return cls._hosts

    def evidence(self, domain):
        return {"domain": domain, "dataset_at": self.published}

    async def fetch(self, target, checkpoint):
        await self.hosts()
        if checkpoint.get("dataset_at") == self.published and checkpoint.get("target") == target:
            return [], {**checkpoint, "warning": None}
        rows, state = await super().fetch(target, checkpoint)
        return rows, dict(state, dataset_at=self.published, target=target)


class CertPolska(PhishingReports):
    name = "cert_polska"
    url = "https://hole.cert.pl/domains/v2/domains.txt"
    _expires = 0.0


class RomaniaSnapshot(PhishingReports):
    """Secondary publication of the Romanian gambling list, for context only."""
    name = "safebet_onjn_snapshot"
    url = "https://safebet.ai/ro/data/blacklist.json"
    interval = 12 * 3600
    _expires = 0.0
    checked = None

    @classmethod
    async def hosts(cls):
        if time.monotonic() >= cls._expires:
            data = json.loads(await download(cls.url, 6_000_000))
            if data["publisher"] != "SafeBet.ai" or urlsplit(data["source"]).hostname != "onjn.gov.ro":
                raise ValueError("Unexpected Romanian dataset source")
            checked = datetime.strptime(data["checked"], "%Y-%m-%d").date()
            if checked > datetime.now(timezone.utc).date():
                raise ValueError("Invalid snapshot date")
            hosts = set()
            for row in data["rows"]:
                try:
                    host, _ = normalize_domain(row["address"])
                except ValueError:
                    continue
                if "." in host:
                    hosts.add(host)
            if len(hosts) < max(100, len(data["rows"]) * .85):
                raise ValueError("Incomplete Romanian dataset")
            cls.checked = checked.isoformat()
            cls._hosts = tuple(sorted(hosts))
            cls._expires = time.monotonic() + cls.interval - 60
        return cls._hosts

    def evidence(self, domain):
        return {"domain": domain, "onjn_snapshot": self.checked}

    async def fetch(self, target, checkpoint):
        rows, state = await super().fetch(target, checkpoint)
        return rows, dict(state, snapshot=self.checked)


def phishtank_hosts(body):
    decoder = bz2.BZ2Decompressor()
    raw = decoder.decompress(body, max_length=64_000_000)
    if not decoder.eof or decoder.unused_data:
        raise ValueError("Invalid or oversized PhishTank archive")
    hosts = set()
    for row in csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))):
        if row.get("verified") != "yes" or row.get("online") != "yes":
            continue
        try:
            url = urlsplit(row["url"])
            if url.scheme in ("http", "https") and url.hostname and "." in url.hostname:
                hosts.add(url.hostname)
        except ValueError:
            continue
    return tuple(hosts)


class PhishTank(PhishingReports):
    name = "phishtank"
    url = "https://data.phishtank.com/data/online-valid.csv.bz2"
    interval = 12 * 3600
    _expires = 0.0
    _retry = 0.0

    @classmethod
    async def hosts(cls):
        if time.monotonic() >= cls._expires:
            if time.monotonic() < cls._retry:
                raise ValueError("PhishTank download on cooldown")
            cls._retry = time.monotonic() + cls.interval - 60
            body = await download(cls.url, 12_000_000, headers={"User-Agent": "MAegis/1.0 (private brand monitoring)"})
            hosts = await asyncio.to_thread(phishtank_hosts, body)
            if len(hosts) < 100:
                raise ValueError("Incomplete PhishTank data")
            cls._hosts = hosts
            cls._expires = cls._retry
        return cls._hosts
