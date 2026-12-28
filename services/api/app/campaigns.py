"""Project-local naming patterns. Shared spelling is a review clue, never attribution."""
import re
from hashlib import sha256
from dataclasses import dataclass

from .detection import BETTING_TERMS, is_official_domain, numbered_identity
from .domain_names import platform_for, registrable_index
from .markets import MARKETS, PLACES


@dataclass(frozen=True)
class Pattern:
    label: str
    reason: str = ""
    basis: str = ""


# Currency codes and adjectives in PLACES are too ambiguous for a joined label.
COUNTRIES = {code.lower(): code for code in MARKETS if code != "GLOBAL"}
COUNTRIES.update({terms.split()[0]: code for code, terms in PLACES.items()})
COUNTRIES.update(uk="GB", germany="DE", spain="ES", italy="IT", brazil="BR",
                 turkey="TR", england="GB", serbia="RS", srb="RS", bulgaria="BG")


def _parts(brand, domain):
    name = brand.canonical_name
    if (len(name) < 4 or "." not in domain or is_official_domain(domain, brand.official_domains)
            or is_official_domain(domain, brand.project.affiliates or [])):
        return None
    labels = domain.split(".")
    platform = platform_for(domain)
    index = len(labels) - 1 - len(platform[0].split(".")) if platform else registrable_index(domain)
    # Do not group www aliases, arbitrary subdomains or marketing articles.
    if index != 0:
        return None
    return labels[0], ".".join(labels[1:]), platform


def certificate_pattern_for(brand, domain):
    """Only these original patterns may contribute to a certificate alert."""
    parts = _parts(brand, domain)
    if not parts:
        return None
    return _certificate_pattern(brand, domain, *parts)


def _certificate_pattern(brand, domain, stem, suffix, platform):
    name = brand.canonical_name
    if numbered_identity(domain, name) and any(numbered_identity(d, name) for d in brand.official_domains):
        return Pattern(re.sub(r"-?[0-9]+$", "-{n}", stem) + "." + suffix)
    country = COUNTRIES.get(suffix.split(".")[-1]) if not platform else None
    if not stem.startswith(name):
        if len(name) >= 6 and country and country == brand.project.market and len(stem) == len(name):
            changed = [i for i, char in enumerate(name) if char != stem[i]]
            if (len(changed) == 2 and changed[1] == changed[0] + 1
                    and stem[changed[0]:changed[1]+1][::-1] == name[changed[0]:changed[1]+1]):
                return Pattern(f"{name} · {country} transpositions",
                               "Two adjacent letters of the brand are reversed on the project country domain.")
        return None
    tail = stem[len(name):]
    number = re.fullmatch(r"-?([0-9]{1,6})(?:-?(login|app|apk|bonus|casino))?", tail)
    if number and not 1900 <= int(number[1]) <= 2099 and (not name[-1].isdigit() or tail.startswith("-")):
        template = tail[:number.start(1)] + "#" * len(number[1]) + tail[number.end(1):]
        return Pattern(f"{name}{template}.{suffix}")
    if len(name) < 6:
        return None
    betting = bool(set(brand.keywords or []) & BETTING_TERMS)
    if betting and ((not tail and suffix in {"casino", "bet", "bingo", "poker", "games"})
                    or (platform and tail in {"-bingo", "-poker", "-casino", "-slots"})):
        return Pattern(f"{name} · betting terms",
                       "The full protected betting name uses a gambling-specific ending or hosted address.")
    # A repeated final letter in a bare label is narrower than arbitrary one-edit matches.
    if tail == name[-1] and tail.isalpha() and name[-2] != tail and country:
        return Pattern(f"{stem} · repeated final letter",
                       "The protected name ends with one extra copy of its last letter on a country domain.")
    region = re.fullmatch(r"-{0,2}([a-z]{2,20})(?:-?[0-9]{1,3})?", tail)
    if not region:
        return None
    token = region[1]
    code = COUNTRIES.get(token)
    if not code:
        return None
    # Short codes such as IN, IT and US can be ordinary word endings.
    aligned = code == country or code == brand.project.market
    if not aligned and not (platform and tail.startswith("-")):
        return None
    if len(token) == 2 and not tail.startswith("-") and code != country:
        return None
    return Pattern(f"{name} · {code} variants",
                   f"The complete brand is paired with a {code} market marker on a matching country domain, "
                   "in the project market or on a shared hosting platform.")


# Only complete terms qualify. Do not equate arbitrary brand substrings,
# campaign years, or the shared hosting provider itself with a campaign.
ACTIONS = {
    "app": "app", "apk": "app", "download": "app", "downloadapp": "app", "linkapp": "app",
    "login": "login", "signin": "login", "giris": "login", "logowanie": "login",
    "official": "official", "oficial": "official", "register": "registration", "signup": "registration",
}
BETTING = {
    "casino": "casino", "casinos": "casino", "cazino": "casino", "onlinecasino": "casino",
    "slots": "slots", "slot": "slots", "bonus": "bonus", "bet": "bet", "poker": "poker",
    "bingo": "bingo", "jackpot": "jackpot", "sportsbook": "sportsbook", "games": "games",
}


def pattern_for(brand, domain):
    """A single deterministic review bucket, independent of status and score."""
    parts = _parts(brand, domain)
    if not parts:
        return None
    existing = _certificate_pattern(brand, domain, *parts)
    if existing:
        return existing
    stem, suffix, platform = parts
    name = brand.canonical_name
    # Short dictionary words are ambiguous. A short mixed letter/number
    # identity needs an exact label or explicitly separated terms.
    short = len(name) < 6
    if short and not (re.search("[a-z]", name) and re.search("[0-9]", name)):
        return None
    if stem.startswith("xn--"):
        return None
    if stem == name:
        return Pattern(f"{name} · exact label", basis="Same full brand label across domain endings. Check each owner.")
    if short and not (stem.startswith(name + "-") or stem.endswith("-" + name)):
        return None

    terms = ACTIONS
    betting = bool(set(brand.keywords or []) & BETTING_TERMS)
    if betting:
        terms = ACTIONS | BETTING
    # Normalize a single explicit market marker at either end of the label.
    # A hosted mirror may spell out the original .com inside its tenant.
    words = stem.split("-")
    if platform and words[-1] in {"com", "net", "org"}:
        words.pop()
    region = None
    if len(words) >= 2:
        for index in (0, -1):
            if words[index] in COUNTRIES:
                region = COUNTRIES[words.pop(index)]
                break
    compact = "".join(words)
    if compact.startswith(name):
        term = compact[len(name):]
    elif compact.endswith(name):
        term = compact[:-len(name)]
    else:
        return None
    # An ending s may be shared by the brand and "slots". Never match
    # "lots" as an independent word or infer other partial brand names.
    if betting and name.endswith("s") and stem in {name + "lot", name + "lots"}:
        term = "s" + term
    action = terms.get(term)
    if not action:
        return None
    marker = f" · {region}" if region else ""
    return Pattern(f"{name} · {action}{marker}",
                   basis="Full brand and matching activity terms across addresses. Explicit markets stay separate.")


def campaign_key(project_id, label):
    return sha256(f"{project_id}/{label}".encode()).hexdigest()
