"""Local index of publication events from the Romanian trademark office."""
import html
import json
import logging
import re
import subprocess
import tempfile
import time
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import urljoin

import httpx

from .detection import canonical_brand

ROOT = Path("/osim")
BASE = "https://www.osim.ro"
CATALOG = BASE + "/marci-buletinul-oficial-de-proprietate-industriala"
MONTHLY = re.compile(r"mrc_(0?[1-9]|1[012])_(20\d\d)(?:_[a-z])?\.pdf", re.I)
DAILY = re.compile(r"bopi(\d{2})(\d{2})(20\d\d)\.pdf", re.I)
START = re.compile(r"(?m)(?:^|(?<=\f))\(210\)\s*M\s*(20\d\d)\s+(\d{5})[ \t]*(?:\(111\)\s*(\d{4,8}))?")
MARK = re.compile(r"\(540\)\s*([^()\f]{1,250}?)\s*(?=\(\d{3}\))")


def links(text):
    for raw in re.findall(r'href="([^"]+)"', text):
        url = urljoin(BASE, html.unescape(raw)).replace("https://osim.ro/", BASE + "/", 1)
        if url.startswith(BASE + "/"):
            yield url


def catalog(client):
    urls = list(links(client.get(CATALOG).raise_for_status().text))
    months, days = {}, {}
    for url in urls:
        match = MONTHLY.fullmatch(url.split("/")[-1])
        if match and int(match[2]) >= date.today().year - 10:
            months[f"{match[2]}-{match[1].zfill(2)}"] = url
    if not months:
        raise ValueError("No OSIM monthly bulletins")
    application_list = next((u for u in urls if "cereri-de-inregistrare-marca-publicate" in u), None)
    if application_list:
        try:
            for url in links(client.get(application_list).raise_for_status().text):
                match = DAILY.fullmatch(url.split("/")[-1])
                if match:
                    days[f"{match[3]}-{match[2]}-{match[1]}"] = url
        except httpx.HTTPError:
            logging.warning("OSIM daily list unavailable")
    return dict(sorted(months.items(), reverse=True)[:120] + sorted(days.items(), reverse=True)[:30])


def records(text, daily):
    starts = list(START.finditer(text))
    page = 1
    previous = 0
    for i, start in enumerate(starts):
        page += text.count("\f", previous, start.start())
        previous = start.start()
        if bool(start[3]) == daily:
            continue
        block = text[start.end():starts[i+1].start() if i+1 < len(starts) else len(text)]
        block = block.partition("\u2500\u2500")[0]
        mark = MARK.search(block)
        if not mark or "(511)" not in block[mark.end():]:
            continue
        name = " ".join(mark[1].split())
        key = canonical_brand(name)
        if not key or "BULETINUL OFICIAL" in name:
            continue
        # Class headings on the first page only. Never read classes from an index or another record.
        goods = block.partition("(511)")[2].split("\f", 1)[0]
        classes = sorted({int(x) for x in re.findall(r"(?m)^([1-9]|[1-3]\d|4[0-5])\. ", goods)})
        yield dict(key=key, name=name, filing=f"M {start[1]} {start[2]}", registration=start[3],
                   classes=classes, page=page)


def save(path, data):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    temporary.replace(path)


def index(client, issue, url, root=ROOT):
    with tempfile.TemporaryDirectory() as tmp:
        pdf = Path(tmp) / "issue.pdf"
        with client.stream("GET", url) as response, pdf.open("wb") as stream:
            response.raise_for_status()
            for chunk in response.iter_bytes(65536):
                if stream.tell() + len(chunk) > 80_000_000:
                    raise ValueError("Oversized bulletin")
                stream.write(chunk)
        with pdf.open("rb") as f:
            if f.read(4) != b"%PDF":
                raise ValueError("Missing PDF")
        subprocess.run(["pdftotext", "-raw", "-enc", "UTF-8", "issue.pdf", "issue.txt"],
                       cwd=tmp, timeout=100, check=True, stderr=subprocess.DEVNULL)
        text = (Path(tmp) / "issue.txt").read_text(encoding="utf-8")
        rows = list(records(text, len(issue) == 10))
        if not rows:
            raise ValueError("No readable marks")
        save(root / (issue + ".json"), dict(url=url, rows=rows))
        print("OSIM", issue, len(rows), flush=True)


def sync(client, root=ROOT, delay=90):
    sources = catalog(client)
    # Retain previously indexed daily filings after they roll off the source list.
    for path in root.glob("????-??-??.json"):
        if path.stem not in sources:
            document = json.loads(path.read_text(encoding="utf-8"))
            if document["url"].startswith(BASE + "/"):
                sources[path.stem] = document["url"]
    save(root / "catalog.json", dict(sources=sources, checked=datetime.now(timezone.utc).isoformat()))
    monthly = [k for k in sources if len(k) == 7]
    daily = [k for k in sources if len(k) == 10]
    for issue in [*monthly[:1], *daily[:2], *monthly[1:], *daily[2:]]:
        path = root / (issue + ".json")
        if path.exists() and json.loads(path.read_text(encoding="utf-8"))["url"] == sources[issue]:
            continue
        try:
            index(client, issue, sources[issue], root)
        except (httpx.HTTPError, ValueError, subprocess.SubprocessError, OSError) as exc:
            logging.warning("Skipped OSIM %s (%s)", issue, type(exc).__name__)
        time.sleep(delay)


def search(name, root=ROOT):
    target = canonical_brand(name)
    hits = []
    issues = []
    count = 0
    try:
        manifest = json.loads((root / "catalog.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    for issue, url in manifest["sources"].items():
        try:
            data = json.loads((root / (issue + ".json")).read_text(encoding="utf-8"))
            if data["url"] != url or not url.startswith(BASE + "/"):
                continue
            issues.append(issue)
            count += len(data["rows"])
            for row in data["rows"]:
                if target in row["key"]:
                    hits.append(dict(**row, issue=issue, exact=row["key"] == target,
                                     url=url + "#page=" + str(row["page"])))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    hits.sort(key=lambda hit: hit["issue"], reverse=True)
    hits.sort(key=lambda hit: not hit["exact"])
    return dict(records=count, total=len(hits), hits=hits[:30], checked=manifest["checked"],
                issues=sorted(issues, reverse=True), expected=len(manifest["sources"]))


if __name__ == "__main__":
    while True:
        try:
            with httpx.Client(timeout=40) as client:
                sync(client)
        except Exception as exc:
            logging.warning("OSIM update failed (%s)", type(exc).__name__)
            time.sleep(3600)
        else:
            time.sleep(12 * 3600)
