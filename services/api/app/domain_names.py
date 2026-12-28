"""Offline domain rules shared by the scope editor, findings and case context."""
from urllib.parse import urlsplit

import idna


def normalize_domain(value: str) -> tuple[str, str]:
    raw = value.strip()
    candidate = urlsplit(raw if "://" in raw else f"//{raw}", scheme="https").hostname
    if not candidate:
        raise ValueError("A valid domain or URL is required")
    try:
        ascii_name = idna.encode(candidate.removesuffix("."), uts46=True).decode("ascii")
        if ascii_name.endswith("."):
            raise ValueError("Empty domain label")
        return ascii_name, idna.decode(ascii_name)
    except idna.IDNAError as exc:
        raise ValueError("Domain is not valid IDNA") from exc


PLATFORM_SUFFIXES: dict[str, dict[str, str]] = {
    "pages.dev": {"name": "Cloudflare Pages", "contact": "https://abuse.cloudflare.com/"},
    "workers.dev": {"name": "Cloudflare Workers", "contact": "https://abuse.cloudflare.com/"},
    "vercel.app": {"name": "Vercel", "contact": "https://vercel.com/abuse"},
    "netlify.app": {"name": "Netlify", "contact": "https://www.netlify.com/abuse/"},
    "github.io": {"name": "GitHub Pages", "contact": "https://support.github.com/contact/report-abuse"},
    "web.app": {"name": "Firebase Hosting", "contact": "https://support.google.com/code/contact/cloud_platform_report"},
    "firebaseapp.com": {"name": "Firebase Hosting", "contact": "https://support.google.com/code/contact/cloud_platform_report"},
    "onrender.com": {"name": "Render", "contact": "https://render.com/legal/aup"},
    "railway.app": {"name": "Railway", "contact": "https://railway.com/legal/fair-use"},
    "wasmer.app": {"name": "Wasmer Edge", "contact": "https://wasmer.io/contact"},
}
COMPOUND_SUFFIXES = frozenset({"co.uk", "com.au", "com.br", "com.ph", "com.ro", "co.za"})


def platform_for(domain: str) -> tuple[str, dict[str, str]] | None:
    normalized = domain.lower().rstrip(".")
    for suffix, provider in PLATFORM_SUFFIXES.items():
        if normalized != suffix and normalized.endswith(f".{suffix}"):
            return suffix, provider
    return None


def registrable_domain(domain: str) -> str:
    normalized = normalize_domain(domain)[0]
    return ".".join(normalized.split(".")[registrable_index(normalized):])


def registrable_index(domain: str) -> int:
    labels = domain.lower().rstrip(".").split(".")
    return max(0, len(labels) - (3 if ".".join(labels[-2:]) in COMPOUND_SUFFIXES else 2))
