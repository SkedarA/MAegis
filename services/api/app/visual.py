"""Passive comparison of public urlscan captures. Never fetch a candidate URL."""
import asyncio
import base64
import hashlib
import io
import re
import subprocess
from email.utils import parsedate_to_datetime
from .screenshot_review import describe, findings
from statistics import median
from datetime import datetime, timezone

import httpx

from .connectors import Connector
from .detection import is_official_domain

SCAN = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
LIMIT = 5 * 1024 * 1024
SIZE = (64, 48)
THRESHOLD = 84
BATCH = 6


def fingerprint(raw):
    from PIL import Image, ImageStat

    if len(raw) > LIMIT:
        raise ValueError("Screenshot exceeds 5 MiB")
    try:
        with Image.open(io.BytesIO(raw), formats=("PNG", "JPEG")) as img:
            width, height = img.size
            if width < 320 or height < 240 or width * height > 12_000_000 or getattr(img, "is_animated", False):
                raise ValueError("Use a single viewport screenshot between 320 x 240 and 12 megapixels")
            rgb = img.convert("RGB").resize(SIZE, Image.Resampling.BOX)
    except (OSError, Image.DecompressionBombError, SyntaxError) as exc:
        raise ValueError("Invalid PNG or JPEG screenshot") from exc
    # Reject sparse blocks, loading screens and mostly empty challenge pages.
    gray = rgb.convert("L")
    detailed = sum(ImageStat.Stat(gray.crop((x, y, x + 8, y + 8))).stddev[0] >= 12
                   for y in range(0, 48, 8) for x in range(0, 64, 8))
    if detailed < 8 or gray.entropy() < 3:
        raise ValueError("Insufficient page detail for visual comparison")
    return {"pixels": base64.b64encode(rgb.tobytes()).decode(), "ratio": round(width / height, 3),
            "sha256": hashlib.sha256(raw).hexdigest()}


def similarity(a, b):
    """Combine spatial color agreement and cosine similarity of signed layout edges."""
    from PIL import Image

    if abs(a["ratio"] / b["ratio"] - 1) > 0.30:
        return None
    left, right = [Image.frombytes("RGB", SIZE, base64.b64decode(fp["pixels"])) for fp in (a, b)]
    # Cookie overlays can uniformly dim a capture. Normalize the global
    # brightness ratio, keeping relative colors and local contrast intact.
    luma = [median(im.convert("L").tobytes()) for im in (left, right)]
    gain = min(2.2, max(1/2.2, (luma[0]+1) / (luma[1]+1)))
    color = sum(abs(x / min(gain, 1) - y * max(gain, 1))
                for x, y in zip(left.tobytes(), right.tobytes())) / (64 * 48 * 3)

    def gradients(img):
        gray = img.convert("L").resize((32, 24), Image.Resampling.BOX).tobytes()
        return [gray[i + delta] - gray[i] for i in range(32 * 23) if i % 32 < 31 for delta in (1, 32)]
    x, y = gradients(left), gradients(right)
    # Average informative regions independently so a pop-up in one corner
    # cannot dominate all the edges of an otherwise matching page.
    regions = []
    for row in range(0, 23, 6):
        for col in range(0, 31, 8):
            indexes = [2*(r*31+c)+direction for r in range(row, min(row+6, 23))
                       for c in range(col, min(col+8, 31)) for direction in (0, 1)]
            a2 = sum(x[i]**2 for i in indexes)
            b2 = sum(y[i]**2 for i in indexes)
            if max(a2, b2) < 1200:
                continue
            dot = sum(x[i]*y[i] for i in indexes)
            regions.append(max(0, dot / max(1, (a2*b2)**0.5)))
    layout = sum(regions) / len(regions) if regions else 0
    return round(100 * (0.65 * layout + 0.35 * max(0, 1 - color / 100)), 1)


async def screenshot_bytes(client, scan_id):
    if not SCAN.fullmatch(scan_id):
        raise ValueError("Invalid public scan ID")
    async with client.stream("GET", f"https://urlscan.io/screenshots/{scan_id}.png") as r:
        r.raise_for_status()
        raw = bytearray()
        async for part in r.aiter_bytes(65536):
            if len(raw) + len(part) > LIMIT:
                raise ValueError("Oversized capture")
            raw.extend(part)
    return bytes(raw)


async def screenshot(client, scan_id):
    return await asyncio.to_thread(fingerprint, await screenshot_bytes(client, scan_id))


def eligible(page):
    return str(page.get("status")) == "200" and not re.search(
        r"access (denied|deny|restricted)|just a moment|captcha|attention required|forbidden|robot check|verify you are human",
        str(page.get("title", "")), re.I)


def scope_key(brand):
    return hashlib.sha256(repr((brand.canonical_name, sorted(brand.official_domains))).encode()).hexdigest()


class VisualSimilarity(Connector):
    name = "visual_similarity"

    def __init__(self, brand, candidates):
        self.scope = scope_key(brand)
        self.official = list(brand.official_domains)
        self.affiliates = set(brand.project.affiliates or [])
        self.candidates = candidates

    async def reference(self, client, state, now):
        saved = state.get("reference")
        if saved and (saved.get("manual") or now - saved["time"] < 86400):
            return saved
        # A miss is shared by all batches for this scope. Candidate screenshots
        # are already indexed and do not require another reference search.
        retry = state.get("reference_retry", 0)
        if not retry and state.get("screen_rules") and not saved and state.get("last_poll"):
            retry = datetime.fromisoformat(state["last_poll"]).timestamp() + 3600
            state["reference_retry"] = retry
        if retry > now:
            return None
        state.pop("reference_retry", None)
        # Rotate official domains on misses. Accept exact landing hosts only.
        index = state.get("next_asset", 0) % len(self.official)
        host = self.official[index]
        state["next_asset"] = index + 1
        query = f'page.domain:"{host}" OR page.domain:"www.{host}"'
        r = await client.get("https://urlscan.io/api/v1/search/", params={"q": query, "size": 20})
        r.raise_for_status()
        for item in r.json()["results"][:5]:
            page = item.get("page") or {}
            scan = str(item.get("_id") or "")
            if page.get("domain") not in (host, "www." + host) or not eligible(page) or not SCAN.fullmatch(scan):
                continue
            try:
                signature = await screenshot(client, scan)
            except ValueError:
                continue
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code in (404, 410):
                    continue
                raise
            return dict(signature, scan=scan, host=page["domain"], time=now)
        state["reference_retry"] = now + 3600
        return None

    async def fetch(self, target, checkpoint):
        state = dict(checkpoint) if checkpoint.get("scope") == self.scope else {"scope": self.scope}
        now = datetime.now(timezone.utc)
        state.update(warning=None, hosts_checked=0, matches=0, skipped=0, pending=0)
        results = []
        async with httpx.AsyncClient(timeout=18, follow_redirects=False) as client:
            try:
                ref = await self.reference(client, state, now.timestamp())
            except httpx.HTTPStatusError as exc:
                delay = 3600
                if exc.response.status_code == 429:
                    header = exc.response.headers.get("Retry-After", "")
                    try:
                        seconds = int(header) if header.isdecimal() else parsedate_to_datetime(header).timestamp() - now.timestamp()
                        delay = max(delay, seconds)
                    except (ValueError, TypeError, OverflowError):
                        pass
                state["reference_retry"] = now.timestamp() + delay
                ref = None
            except (httpx.RequestError, ValueError, KeyError):
                ref = None
            state["last_poll"] = now.isoformat()
            if ref:
                state.pop("reference_retry", None)
                if ref["sha256"] != state.get("reference", {}).get("sha256"):
                    state.pop("done", None)
                state["reference"] = ref
                state["reference_label"] = "Uploaded screenshot" if ref.get("manual") else ref["host"]
            else:
                state.pop("reference", None)
                state.pop("reference_label", None)
            done = dict.fromkeys(state.get("done", []) if state.get("screen_rules") == 1 else [])
            latest = {}
            for scan, domain in self.candidates:
                if (SCAN.fullmatch(scan) and domain not in self.affiliates
                        and not is_official_domain(domain, self.official)):
                    latest.setdefault(domain, scan)
            records = {h: r for h, r in state.get("screens", {}).items() if latest.get(h) == r["scan"]}
            pending = [(scan, h) for h, scan in latest.items()
                       if scan not in done and scan != (ref or {}).get("scan")]
            for scan, domain in pending[:BATCH]:
                await asyncio.sleep(1)
                try:
                    raw = await screenshot_bytes(client, scan)
                    other = await asyncio.to_thread(fingerprint, raw)
                except (ValueError, httpx.HTTPError) as error:
                    code = error.response.status_code if isinstance(error, httpx.HTTPStatusError) else None
                    if not isinstance(error, ValueError) and code not in (404, 410):
                        state["warning"] = f"Screenshot retrieval interrupted ({code or 'network'}). Retrying."
                        break
                    done[scan] = None
                    state["skipped"] += 1
                    continue
                try:
                    screen = await asyncio.to_thread(describe, raw, other, target)
                    if screen:
                        records[domain] = dict(screen, scan=scan)
                    done[scan] = None
                except FileNotFoundError:
                    done[scan] = None
                    state["warning"] = "Install Tesseract for screenshot text recognition."
                except (OSError, subprocess.SubprocessError):
                    state["warning"] = "Screenshot text recognition unavailable. Retrying."
                state["hosts_checked"] += 1
                score = similarity(ref, other) if ref else None
                if score is not None and score >= THRESHOLD:
                    results.append(self.observation(self.name, domain, {
                        "scan_id": scan, "visual_score": score, "visual_scope": self.scope,
                        "reference_scan": ref.get("scan"), "reference_hash": ref["sha256"],
                        "capture_hash": other["sha256"], "domain": domain,
                    }))
            alerts = await asyncio.to_thread(findings, records, target)
            for domain, alert in alerts.items():
                if state.get("alerts", {}).get(domain) != alert:
                    results.append(self.observation("screenshot_review", domain, {
                        "scan_id": alert["scan"], "visual_scope": self.scope, "domain": domain,
                        "app_download": alert["app"], "shared_with": alert["peers"],
                    }))
            state.update(done=[s for s in latest.values() if s in done],
                         matches=sum(r.source == self.name for r in results), screen_rules=1,
                         screens=records, alerts=alerts, app_count=sum(a["app"] for a in alerts.values()),
                         shared_count=sum(bool(a["peers"]) for a in alerts.values()),
                         pending=sum(scan not in done for scan, _ in pending))
        return results, state
