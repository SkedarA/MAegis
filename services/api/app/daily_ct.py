"""Independent daily CertStream snapshots from THC, converted by xfox25 (CC BY 4.0)."""
import asyncio
import hashlib
import re
import shutil
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

from .connectors import Connector
from .detection import analyze_domain, normalize_domain
from .incident_policy import BRAND_SIGNALS
from .reports import prefilter

DATASET = "xfox25/ct-daily-domains"
LIMIT = 768 * 1024 * 1024


def available_days(files, today):
    days = set()
    for item in files:
        match = re.fullmatch(r"data/(\d{4})/(\d\d)/(\d\d)\.parquet", item["rfilename"])
        if match:
            days.add(date(*map(int, match.groups())))
    available = sorted(day for day in days if day < today)
    if not available or (today - available[-1]).days > 2:
        raise ValueError("Daily CT archive is stale or unavailable")
    return available


async def download_snapshot(client, day, path):
    url = f"https://huggingface.co/datasets/{DATASET}/resolve/main/data/{day:%Y/%m/%d}.parquet"
    async with client.stream("GET", url) as response:
        if response.status_code != 302:
            response.raise_for_status()
            raise ValueError("Unexpected CT archive response")
        destination = response.next_request.url
        digest = response.headers.get("x-linked-etag", "").strip('"')
        size = int(response.headers.get("x-linked-size", "0"))
        if (destination.scheme != "https" or not destination.host.endswith(".cdn.hf.co")
                or destination.port not in (443, None) or destination.userinfo
                or not re.fullmatch("[0-9a-f]{64}", digest) or not 0 < size <= LIMIT):
            raise ValueError("Invalid daily CT archive metadata")
    # An operator can stage a completed download across a container restart.
    # Only consume a file matching the publisher's size and digest.
    staged = Path("/data") / f"ct-{digest}.parquet"
    if staged.is_file() and not staged.is_symlink() and staged.stat().st_size == size:
        with staged.open("rb") as stream:
            actual = await asyncio.to_thread(hashlib.file_digest, stream, "sha256")
        if actual.hexdigest() == digest:
            await asyncio.to_thread(shutil.move, staged, path)
            return
    checksum = hashlib.sha256()
    async with client.stream("GET", destination) as response:
        response.raise_for_status()
        with path.open("wb") as output:
            async for chunk in response.aiter_bytes(256 * 1024):
                if output.tell() + len(chunk) > size:
                    raise ValueError("Oversized daily CT archive")
                checksum.update(chunk)
                output.write(chunk)
    if path.stat().st_size != size or checksum.hexdigest() != digest:
        raise ValueError("Incomplete daily CT archive")


def scan_snapshot(path, target):
    import duckdb

    if not re.fullmatch("[a-z0-9]+", target):
        raise ValueError("Invalid CT search label")
    pattern = prefilter(target, visual_digits=True).pattern if 5 <= len(target) < 10 else target
    # Preserve numbered brand stems followed by a brand-completing suffix.
    if len(target) >= 6:
        pattern += "|" + "|".join(target[:i] + "[0-9]{1,6}" + target[i:] + "$" for i in range(3, len(target) - 1))
    found = set()
    with duckdb.connect(config={"threads": 2, "memory_limit": "256MB",
                                "autoinstall_known_extensions": False, "autoload_known_extensions": False}) as db:
        count = db.execute("SELECT count(*) FROM read_parquet(?)", [str(path)]).fetchone()[0]
        if not count:
            raise ValueError("Empty daily CT archive")
        result = db.execute("""
            SELECT lower(name) FROM read_parquet(?)
            WHERE length(name) BETWEEN 3 AND 255
              AND regexp_matches(replace(replace(lower(name), '-', ''), '.', ''), ?)
        """, [str(path), pattern])
        while batch := result.fetchmany(2048):
            for (name,) in batch:
                host = name.removeprefix("*.")
                if "." not in host or any(c in host for c in "/:@?#"):
                    continue
                try:
                    domain, display = normalize_domain(host)
                except ValueError:
                    continue
                if domain not in found and any(signal.name in BRAND_SIGNALS or signal.name == "possible_brand_fragment"
                                               for signal in analyze_domain(domain, display, target, [])):
                    found.add(domain)
    return count, sorted(found)


def gap_warning(missing):
    return f"Missing CT archive for {min(missing)} ({len(missing)} pending)" if missing else None


class DailyCT(Connector):
    name = "daily_ct"

    def __init__(self):
        self.cache = TemporaryDirectory(prefix="maegis-ct-")
        self.files = None
        self.cached_day = None

    async def fetch(self, target, checkpoint):
        now = datetime.now(timezone.utc)
        if checkpoint.get("target") != target:
            checkpoint = {}
        previous = checkpoint.get("snapshot")
        missing = {date.fromisoformat(d) for d in checkpoint.get("missing_days", [])}
        async with httpx.AsyncClient(timeout=90, follow_redirects=False) as client:
            if self.files is None:
                response = await client.get(f"https://huggingface.co/api/datasets/{DATASET}")
                response.raise_for_status()
                self.files = response.json()["siblings"]
            available = available_days(self.files, now.date())
            latest = available[-1]
            last = date.fromisoformat(previous) if previous else None
            if last and last > latest:
                raise ValueError("Daily CT archive moved backwards")
            # A missing file must not block all later snapshots. Keep a high
            # water mark and revisit holes as soon as the publisher fills them.
            start = last + timedelta(days=1) if last else date.fromisoformat(
                checkpoint.get("first_due", latest.isoformat()))
            repaired = missing.intersection(available)
            if repaired:
                day = min(repaired)
                missing.remove(day)
            else:
                day = next((d for d in available if d >= start), None)
                if day is None:
                    if not last:
                        raise ValueError(f"Waiting for daily CT archive for {start}")
                    return [], {**checkpoint, "warning": gap_warning(missing), "last_poll": now.isoformat()}
                while start < day:
                    missing.add(start)
                    start += timedelta(days=1)
            path = Path(self.cache.name) / "daily.parquet"
            if self.cached_day != day:
                self.cached_day = None
                await download_snapshot(client, day, path)
                self.cached_day = day
        count, domains = await asyncio.to_thread(scan_snapshot, path, target)
        rows = [self.observation(self.name, domain, {"domain": domain, "dataset_at": day.isoformat()})
                for domain in domains]
        cursor = max(day, last) if last else day
        state = {"last_poll": now.isoformat(), "target": target, "hosts_checked": count,
                 "snapshot": cursor.isoformat(), "missing_days": sorted(d.isoformat() for d in missing)}
        if missing:
            state["warning"] = gap_warning(missing)
        elif cursor < latest:
            state["warning"] = f"Catching up through {latest}"
        return rows, state
