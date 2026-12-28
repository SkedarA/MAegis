"""Derived evidence from public screenshots. No OCR text or full images are retained."""
from collections import defaultdict
import base64
import io
import re
import subprocess

from .detection import canonical_brand

APP = "Suspected app download"
REUSE = "Shared screenshot"


def read_text(image):
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    run = subprocess.run(["tesseract", "stdin", "stdout", "--psm", "11"],
                         input=buf.getvalue(), capture_output=True, timeout=12, check=True)
    return run.stdout.decode("utf-8", "replace")


def cues(text, target):
    lines = text.lower().splitlines()
    text = " ".join(text.lower().split())
    tokens = re.findall(r"[a-z0-9]+", text)
    words = set(tokens)
    branded = len(target) >= 4 and (target in words or any(
        a+b == target for a, b in zip(tokens, tokens[1:])))
    blocked = any(t in text for t in ("just a moment", "verify you are human", "access denied",
                                     "domain for sale", "buy this domain", "captcha", "site not found"))
    download = any(re.search(r"\b(download|install|baixar|descarca|instalar|herunterladen|descargar|scarica|telecharger)\b", line)
                   and len(line.split()) <= 5 and not re.search(r"\b(no|not|never|without|fara|nu|sin|sem)\b", line)
                   for line in lines)
    app = bool(words & {"apk", "android", "app", "aplicativo", "aplicatie", "ios"})
    template = len(words & {"gallery", "reviews", "contacts", "release", "rating", "update"}) >= 3
    return branded, blocked, download, app, template


def describe(raw, fp, target):
    from PIL import Image
    with Image.open(io.BytesIO(raw), formats=("PNG", "JPEG")) as img:
        img.thumbnail((1800, 1500))
        gray = img.convert("L")
    text = read_text(gray)
    flags = cues(text, target)
    if not flags[1] and (not flags[0] or not flags[2]):
        # A low-contrast or gradient background can hide small button labels.
        flags = cues(text + "\n" + read_text(gray.point(lambda v: 255 if v > 155 else 0)), target)
    branded, blocked, download, app, template = flags
    if not branded or blocked:
        return None
    small = Image.frombytes("RGB", (64, 48), base64.b64decode(fp["pixels"]))
    gray = small.convert("L").resize((17, 16)).tobytes()
    edges = sum((gray[i] > gray[i+1]) << n for n, i in
                enumerate(y*17+x for y in range(16) for x in range(16)))
    return dict(digest=fp["sha256"], ratio=round(fp["ratio"], 2), edges=hex(edges),
                colors=small.resize((8, 6)).tobytes().hex(), download=download and (app or template),
                template=template, apk=bool(re.search(r"\bapk\b", text, re.I)))


def match(a, b):
    if a["digest"] == b["digest"]:
        return "identical"
    if abs(a["ratio"] - b["ratio"]) > .04:
        return None
    if (int(a["edges"], 16) ^ int(b["edges"], 16)).bit_count() > 10:
        return None
    delta = [abs(x-y) for x, y in zip(bytes.fromhex(a["colors"]), bytes.fromhex(b["colors"]))]
    if sum(delta) <= 5 * len(delta) and max(delta) <= 40:
        return "similar"
    return None


def findings(records, target):
    # At most ten differing bits leave at least one of eleven bands intact.
    # Only compare candidates sharing a band, and compare each pair once.
    bands = defaultdict(list)
    links = defaultdict(dict)
    for host, row in records.items():
        edges = int(row["edges"], 16)
        possible = set()
        for start in range(0, 256, 24):
            key = (start, (edges >> start) & 0xffffff)
            possible.update(bands[key])
            bands[key].append(host)
        for other in sorted(possible):
            candidate = records[other]
            if row["scan"] == candidate["scan"]:
                continue
            kind = match(row, candidate)
            if kind:
                links[host][other] = links[other][host] = kind
    result = {}
    for host, row in records.items():
        peers = links[host]
        app = row["download"] and (row["template"] or row["apk"] or bool(peers)
                                   or target not in canonical_brand(host))
        if peers or app:
            result[host] = dict(scan=row["scan"], app=app, peers=peers)
    return result
