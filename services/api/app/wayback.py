"""Read indexed homepage captures only. Never follow redirects or run page code."""
import asyncio
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
import json
import re

from .page_categories import classify_page

ARCHIVE = "https://web.archive.org"
FIELDS = ["timestamp", "original", "statuscode", "mimetype"]


class Title(HTMLParser):
    active = False
    done = False
    text = ""

    def handle_starttag(self, tag, attrs):
        if tag in {"body", "svg"} and not self.done:
            self.text = ""
            self.done = True
            self.active = False
        if tag == "title" and not self.done:
            self.active = True

    def handle_data(self, data):
        if self.active:
            self.text += data

    def handle_endtag(self, tag):
        if tag == "title" and self.active:
            self.active = False
            self.done = True


async def lookup(client, host):
    if not re.fullmatch(r"[a-z0-9.-]{1,253}", host):
        raise ValueError("Invalid archive hostname")
    params = {"url": host + "/", "matchType": "exact", "output": "json",
              "fl": ",".join(FIELDS), "limit": "-12"}
    async with client.stream("GET", ARCHIVE + "/cdx/search/cdx", params=params,
                             follow_redirects=False) as response:
        response.raise_for_status()
        data = bytearray()
        async for part in response.aiter_bytes(16384):
            data.extend(part)
            if len(data) > 65536:
                raise ValueError("Oversized Wayback index")
    rows = json.loads(data)
    if not isinstance(rows, list) or (rows and rows[0] != FIELDS):
        raise ValueError("Invalid Wayback index")
    valid = []
    for row in rows[1:]:
        if not isinstance(row, list) or len(row) != 4 or not all(isinstance(s, str) for s in row):
            continue
        stamp, original, status, mime = row
        if not re.fullmatch(r"[0-9]{14}", stamp) or not re.fullmatch(
                rf"https?://{re.escape(host)}/?", original, re.I):
            continue
        try:
            date = datetime.strptime(stamp, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if date <= datetime.now(timezone.utc) and mime == "text/html" and re.fullmatch("200|[45][0-9]{2}", status):
            valid.append((date, stamp, original, status))
    if not valid:
        return None
    date, stamp, original, status = max(valid)
    title = ""
    if status == "200":
        await asyncio.sleep(1)
        async with client.stream("GET", f"{ARCHIVE}/web/{stamp}id_/{original}",
                                 follow_redirects=False) as response:
            if response.status_code in (403, 404, 410, 451) or response.is_redirect:
                return None
            response.raise_for_status()
            if response.headers.get("content-type", "").split(";")[0].lower() != "text/html":
                return None
            stamp_header = response.headers.get("memento-datetime")
            if not stamp_header or parsedate_to_datetime(stamp_header) != date:
                return None
            raw = bytearray()
            async for part in response.aiter_bytes(8192):
                raw.extend(part)
                if b"</title>" in raw.lower() or len(raw) >= 131072:
                    break
            parser = Title()
            parser.feed(raw.decode("utf-8", "replace"))
            if parser.done and not parser.active:
                title = parser.text.strip()[:512]
    category = classify_page(title, status)
    if category != "Unknown":
        return {"category": category, "time": date.isoformat(),
                "capture": f"{stamp}/{original}"}
