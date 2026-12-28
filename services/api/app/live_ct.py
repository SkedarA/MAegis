"""Follow public Let's Encrypt CT names tiles. These are leads, not certificate proofs."""
import asyncio
import re
import json
import zlib
from datetime import datetime, timezone

import httpx

from .domain_names import normalize_domain
from .reports import PhishingReports

LOGS = ("sycamore", "willow")
INTERVAL = 20
MAX_TILES = 48
WIDTH = 256


def tile_path(index):
    parts = [f"{index % 1000:03}"]
    while index >= 1000:
        index //= 1000
        parts.insert(0, f"x{index % 1000:03}")
    return "tile/names/" + "/".join(parts)


async def read_limited(client, url, limit):
    async with client.stream("GET", url) as response:
        response.raise_for_status()
        raw = bytearray()
        async for part in response.aiter_raw():
            if len(raw) + len(part) > limit:
                raise ValueError("CT names tile exceeded the transfer limit")
            raw.extend(part)
        if response.headers.get("content-encoding") == "gzip":
            decoder = zlib.decompressobj(31)
            body = decoder.decompress(raw, 1024 * 1024)
            if not decoder.eof or decoder.unused_data:
                raise ValueError("Invalid compressed CT names tile")
            return body, len(raw)
        return bytes(raw), len(raw)


def parse_names(body, now, width=WIDTH, skip=0):
    lines = body.splitlines()
    if len(lines) != width or not 0 <= skip < width:
        raise ValueError("Incomplete CT names tile")
    hosts = {}
    newest = 0
    for line in lines[skip:]:
        row = json.loads(line)
        timestamp = row["Timestamp"]
        names = row.get("DNS") or []
        if not isinstance(timestamp, int) or not isinstance(names, list):
            raise ValueError("Invalid CT names tile")
        if not 0 < timestamp <= (now.timestamp() + 60) * 1000:
            raise ValueError("Invalid CT entry time")
        newest = max(newest, timestamp)
        common = (row.get("Subject") or {}).get("CommonName")
        if common:
            names.append(common)
        for name in names:
            if not isinstance(name, str):
                raise ValueError("Invalid CT name")
            host = name.lower().removeprefix("*.")
            if 3 <= len(host) <= 253 and "." in host and not any(c in host for c in "/:@?# *"):
                try:
                    domain, _ = normalize_domain(host)
                except ValueError:
                    continue
                hosts[domain] = timestamp
    return hosts, datetime.fromtimestamp(newest / 1000, timezone.utc).isoformat()


async def active_logs(client):
    body, _ = await read_limited(client, "https://www.gstatic.com/ct/log_list/v3/log_list.json", 1024 * 1024)
    keys = set()
    for operator in json.loads(body)["operators"]:
        for item in operator.get("tiled_logs", []):
            if "usable" not in item["state"]:
                continue
            match = re.fullmatch(r"https://mon\.(sycamore|willow)\.ct\.letsencrypt\.org/(20[0-9]{2}h[12])/",
                                 item["monitoring_url"])
            if match:
                keys.add("/".join(match.groups()))
    if not all(any(key.startswith(log + "/") for key in keys) for log in LOGS):
        raise ValueError("Incomplete Let's Encrypt log catalog")
    return sorted(keys)


def starting_index(checkpoint, key, size):
    # Existing samplers only covered their last full tile. Resume after it.
    positions = [item["tile"] for brand in checkpoint.get("brands", {}).values()
                 for log, item in brand.get("logs", {}).items()
                 if log + "/" + item.get("shard", "") == key and "tile" in item]
    if positions:
        return (min(positions) + 1) * WIDTH
    return max(0, size // WIDTH - 1) * WIDTH


class LiveCT(PhishingReports):
    name = "live_ct"

    def __init__(self, key):
        if not re.fullmatch(r"(sycamore|willow)/20[0-9]{2}h[12]", key):
            raise ValueError("Unknown CT log")
        self.log, self.shard = key.split("/")
        self.base = f"https://mon.{self.log}.ct.letsencrypt.org/{self.shard}/"
        self.hosts_seen = {}
        self.transferred = 0

    async def head(self, client):
        body, self.transferred = await read_limited(client, self.base + "checkpoint", 32 * 1024)
        lines = body.decode().splitlines()
        if len(lines) < 3 or lines[0] != f"log.{self.log}.ct.letsencrypt.org/{self.shard}":
            raise ValueError("Unexpected CT log checkpoint")
        size = int(lines[1])
        if not 0 <= size < 2**56:
            raise ValueError("Invalid CT log size")
        return size

    async def read_range(self, client, start, size, now, limit):
        if start > size:
            raise ValueError("CT checkpoint behind saved position")
        if start == size:
            return start, None
        first = start // WIDTH
        end = min(size, (first + MAX_TILES) * WIDTH)

        async def tile(index):
            width = min(WIDTH, end - index * WIDTH)
            url = self.base + tile_path(index)
            suffix = f".p/{width}" if width < WIDTH else ""
            async with limit:
                try:
                    body, amount = await read_limited(client, url + suffix, 2 * 1024 * 1024)
                except httpx.HTTPStatusError as exc:
                    if not suffix or exc.response.status_code != 404:
                        raise
                    # A published partial tile may already have become a full tile.
                    body, amount = await read_limited(client, url, 2 * 1024 * 1024)
                    lines = body.splitlines()
                    if len(lines) != WIDTH:
                        raise ValueError("Incomplete replacement tile")
                    body = b"\n".join(lines[:width])
            hosts, latest = parse_names(body, now, width, max(0, start - index * WIDTH))
            return index, hosts, latest, amount

        results = await asyncio.gather(*(tile(i) for i in range(first, (end - 1) // WIDTH + 1)),
                                       return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException):
                raise result
            index, hosts, latest, amount = result
            self.transferred += amount
            self.hosts_seen.update({host: (stamp, index) for host, stamp in hosts.items()})
        return end, latest

    def evidence(self, domain):
        stamp, tile = self.hosts_seen[domain]
        return {"domain": domain, "ct_log": self.log, "ct_shard": self.shard, "ct_tile": tile,
                "observed_at": datetime.fromtimestamp(stamp / 1000, timezone.utc).isoformat()}
