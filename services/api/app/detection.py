import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache

from .domain_names import normalize_domain, platform_for, registrable_index

DETECTOR_VERSION = "rules-3.1"
# Require a complete brand match before treating these terms as intent.
ACCESS_TERMS = {"app", "apk", "download", "install", "android", "official", "oficial",
                "register", "signup", "password", "deposit", "withdrawal", "descarca"}
BETTING_TERMS = {"casino", "cazino", "betting", "sportsbook", "pariuri", "slots"}
EDITORIAL_TERMS = {"news", "review", "reviews", "guide", "blog", "recenzie", "recenzii", "ghid", "stiri"}
SUSPICIOUS_TOKENS = {
    "account", "auth", "billing", "delivery", "help", "id", "invoice", "login",
    "pay", "payment", "portal", "secure", "security", "signin", "support", "track",
    "tracking", "update", "verification", "verify", "wallet",
}
CONFUSABLES = str.maketrans({"а": "a", "е": "e", "і": "i", "ї": "i", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "ӏ": "l", "ı": "i"})
KEYBOARD_NEIGHBORS = {
    "a": "qwsz", "b": "vghn", "c": "xdfv", "d": "ersfcx", "e": "wsdfr",
    "f": "rtdgcv", "g": "tyfhvb", "h": "yugjbn", "i": "ujko", "j": "uikhmn",
    "k": "ijolm", "l": "kop", "m": "njk", "n": "bhjm", "o": "iklp",
    "p": "ol", "q": "wa", "r": "edft", "s": "wedxza", "t": "rfgy",
    "u": "yhji", "v": "cfgb", "w": "qase", "x": "zsdc", "y": "tghu", "z": "asx",
}
ASCII_HOMOGLYPHS = {
    "a": ("4",), "b": ("8",), "e": ("3",), "g": ("9",), "i": ("1", "l"),
    "l": ("1", "i"), "m": ("rn",), "o": ("0",), "s": ("5",), "t": ("7",),
    "w": ("vv",),
}
VOWELS = "aeiou"
AFFIXES = ("get", "my", "online", "official")
DEFAULT_CANDIDATE_TLDS = (
    "com", "ro", "net", "org", "eu", "co", "io", "info", "online", "site",
    "shop", "top", "app", "cloud",
)


@dataclass(frozen=True)
class Signal:
    name: str
    value: float
    weight: float
    explanation: str


@dataclass(frozen=True)
class GeneratedCandidate:
    domain: str
    mutation: str
    label: str

    def evidence(self) -> dict[str, str]:
        return {"mutation": self.mutation, "generated_label": self.label}


def registrable_label(domain: str) -> str:
    return domain.split(".")[registrable_index(domain)]


def canonical_brand(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKD", value).lower())


def _ascii_host(domain: str) -> str:
    return domain.lower().rstrip(".") if domain.isascii() else normalize_domain(domain)[0]


def is_official_domain(domain: str, official_domains: list[str]) -> bool:
    normalized = _ascii_host(domain)
    for item in official_domains:
        host = _ascii_host(item)
        if normalized == host or normalized.endswith("." + host):
            return True
    return False


def _embedded_asset(domain: str, official_domains: list[str]) -> tuple[str, range] | None:
    """Locate a full official hostname followed by an unrelated suffix."""
    if domain.count(".") < 2:
        return None
    padded = "." + _ascii_host(domain)
    # Prefer the most specific asset when both a parent and a subdomain are listed.
    assets = (_ascii_host(item) for item in official_domains)
    host = max((item for item in assets if f".{item}." in padded), key=len, default=None)
    if not host:
        return None
    start = padded.count(".", 0, padded.index(f".{host}."))
    return host, range(start, start + host.count(".") + 1)


def damerau_levenshtein(left: str, right: str) -> int:
    if left == right:
        return 0
    matrix = [[0] * (len(right) + 1) for _ in range(len(left) + 1)]
    for i in range(len(left) + 1):
        matrix[i][0] = i
    for j in range(len(right) + 1):
        matrix[0][j] = j
    for i in range(1, len(left) + 1):
        for j in range(1, len(right) + 1):
            cost = 0 if left[i - 1] == right[j - 1] else 1
            matrix[i][j] = min(matrix[i - 1][j] + 1, matrix[i][j - 1] + 1, matrix[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and left[i - 1] == right[j - 2] and left[i - 2] == right[j - 1]:
                matrix[i][j] = min(matrix[i][j], matrix[i - 2][j - 2] + cost)
    return matrix[-1][-1]


def script_groups(text: str) -> set[str]:
    groups: set[str] = set()
    for character in text:
        if not character.isalpha():
            continue
        name = unicodedata.name(character, "")
        if "LATIN" in name:
            groups.add("latin")
        elif "CYRILLIC" in name:
            groups.add("cyrillic")
        elif "GREEK" in name:
            groups.add("greek")
        else:
            groups.add("other")
    return groups


def _word(text: str) -> str:
    # Preserve non-Latin letters. Dropping them could turn an unrelated IDN into a match.
    return "".join(c for c in unicodedata.normalize("NFKD", text.lower()) if c.isalnum())


def _match_label(label: str, brand: str, terms: set[str]) -> tuple[bool, set[str]]:
    """Match complete words, including a brand joined directly to one known term."""
    parts = set(label.split("-"))
    compact = label.replace("-", "")
    if compact == brand:
        return True, set()
    # Match complete adjacent pieces of a hyphenated brand, excluding words
    # inside the identity itself from the independent intent evidence.
    pieces = label.split("-")
    if len(brand) >= 5 and len(pieces) > 2:
        for start in range(len(pieces) - 1):
            combined = pieces[start]
            for end in range(start + 1, len(pieces)):
                combined += pieces[end]
                if combined == brand:
                    outside = pieces[:start] + pieces[end + 1:]
                    return True, (set(outside) | {"".join(outside)}) & terms
                if len(combined) >= len(brand):
                    break
    matched = brand in parts
    hits = (parts | {compact}) & terms
    for word in parts | {compact}:
        for remainder in (word.removeprefix(brand), word.removesuffix(brand)):
            if remainder != word and remainder in terms:
                matched = True
                hits.add(remainder)
    return matched, hits


CAMPAIGN_TERMS = {
    "bonus", "promo", "cashback", "jackpot", "freespins", "freebets", "freebet",
}
LOCAL_ACCESS_TERMS = {
    "rotiri", "depunere", "retragere", "autentificare", "inregistrare", "parola",
    "connexion", "telecharger", "anmelden", "einzahlung", "auszahlung", "freispiele",
    "acceso", "registro", "retiro", "deposito", "entrar", "cadastro", "saque",
    "accedi", "registrazione", "prelievo", "logowanie", "rejestracja", "inloggen",
    "giris", "kayit", "sifre", "herunterladen", "descarcare", "instalar",
}


def _campaign_terms(label, brand, terms):
    """Require a full brand plus complete action words and at most one numeric run."""
    if len(brand) < 5 or brand not in label.replace("-", ""):
        return set()
    allowed = (CAMPAIGN_TERMS | ACCESS_TERMS | terms) - {brand, "help", "id"}
    if terms & BETTING_TERMS:
        allowed.update(LOCAL_ACCESS_TERMS)
    for text in (*label.split("-"), label.replace("-", "")):
        if text.count(brand) != 1:
            continue
        before, after = text.split(brand)
        parts = re.split(r"([0-9]+)", before) + re.split(r"([0-9]+)", after)
        numbers = [part for part in parts if part.isdigit()]
        if len(numbers) > 1 or any(len(n) > 6 for n in numbers):
            continue
        hits = []
        for part in parts:
            if not part or part.isdigit():
                continue
            # Segment the entire remainder, never a partial word such as app in apparel.
            paths = {0: []}
            for end in range(3, len(part) + 1):
                for start in range(end - 2):
                    if start in paths and part[start:end] in allowed:
                        paths[end] = paths[start] + [part[start:end]]
                        break
            if len(part) not in paths:
                break
            hits.extend(paths[len(part)])
        else:
            if 1 <= len(hits) <= 3:
                return set(hits)
    return set()


@lru_cache(maxsize=2048)
def _asset_label(asset: str) -> str:
    """Return the tenant-controlled label of a configured asset, never a provider name."""
    host = _ascii_host(asset)
    platform = platform_for(host)
    index = -len(platform[0].split(".")) - 1 if platform else registrable_index(host)
    label = host.split(".")[index]
    return _word(normalize_domain(label)[1] if label.startswith("xn--") else label)


def _digit_match(word: str, brand: str) -> bool:
    return len(word) == len(brand) and word != brand and all(
        c == b or (c.isdigit() and c in ASCII_HOMOGLYPHS.get(b, ())) for c, b in zip(word, brand)
    )


def _additional_match(labels: list[str], brand: str, terms: set[str],
                      official_domains: list[str]) -> tuple[Signal | None, set[str]]:
    """Return one best alternative identity match and its associated terms."""
    aliases = {}
    for asset in official_domains:
        label = _asset_label(asset)
        if (len(label) >= 6 and not label.isnumeric() and label != brand
                and label not in terms and label not in AFFIXES):
            aliases[label] = asset
    # Only remove a complete known term at a word boundary. Count it only if the
    # remainder independently matches an identity, e.g. a typo joined to 'login'.
    plain = {word for label in labels for word in (*label.split("-"), label.replace("-", ""))}
    words = {word: set() for word in plain - terms}
    for word in plain:
        for term in terms:
            if len(term) < 3 or len(word) <= len(term):
                continue
            for root in (word.removeprefix(term), word.removesuffix(term)):
                if root != word and root not in plain and root not in terms:
                    words.setdefault(root, set()).add(term)

    for word in sorted(aliases.keys() & words.keys()):
        return Signal("official_asset_label", 1, 23,
                      f"'{word}' matches the distinct label of the configured domain '{aliases[word]}'"), words[word]

    if len(brand) >= 6:
        # Match across adjacent labels without consuming the registry or platform suffix.
        compact = [label.replace("-", "") for label in labels]
        for start in range(len(compact) - 1):
            combined = compact[start]
            for part in compact[start + 1:]:
                combined += part
                matched, hits = _match_label(combined, brand, terms)
                if matched:
                    return Signal("split_brand", 1, 26, "Adjacent hostname labels spell the protected name"), hits
                if len(combined) >= len(brand):
                    break
        for word in sorted(words):
            if _digit_match(word, brand):
                return Signal("ascii_confusable", 1, 29,
                              f"Digits in '{word}' visually replace letters in the protected name"), words[word]

    # Short names need exact evidence. Two edits require at least 80% similarity.
    if len(brand) >= 5:
        limit = 2 if len(brand) >= 10 else 1
        nearest = min(((damerau_levenshtein(word, brand), word) for word in words
                       if abs(len(word) - len(brand)) <= limit and word.isascii()), default=None)
        if nearest and 0 < nearest[0] <= limit:
            distance, word = nearest
            similarity = 1 - distance / max(len(word), len(brand))
            unit = "edit" if distance == 1 else "edits"
            return Signal("edit_distance", similarity, 28,
                          f"'{word}' differs from the protected name by {distance} {unit} ({similarity:.0%} similar)"), words[word]
    # Keep uncertain substrings visible for review without letting them authorize an alert.
    if len(brand) >= 6 and any(brand in word for word in plain):
        return Signal("possible_brand_fragment", 1, 0,
                      "The protected name appears inside a longer word with no clear boundary"), set()
    return None, set()


def numbered_identity(domain: str, brand: str) -> bool:
    """A number separates the name stem from a suffix that completes the brand."""
    labels = domain.lower().rstrip(".").split(".")
    index = registrable_index(domain)
    if index + 1 >= len(labels) or len(brand) < 6:
        return False
    match = re.fullmatch(r"([a-z][a-z0-9]{2,}?)-?[0-9]{1,6}", labels[index])
    return bool(match and match[1] + "".join(labels[index + 1:]) == brand)


def analyze_domain(
    domain: str, unicode_domain: str, brand_name: str, official_domains: list[str],
    keywords: list[str] | tuple[str, ...] = (),
) -> list[Signal]:
    if is_official_domain(domain, official_domains):
        return [Signal("official_allowlist", 1, -100, "Domain is the official asset or one of its subdomains")]

    brand = _word(brand_name)
    if not brand:
        return []
    project_terms = {_word(keyword) for keyword in keywords}
    project_terms = {term for term in project_terms if len(term) >= 3 and not term.isnumeric()}
    terms = (SUSPICIOUS_TOKENS | project_terms) - {brand}
    registry_index = registrable_index(domain)
    platform = platform_for(domain)
    # A provider name or suffix such as .id is not evidence supplied by its tenant.
    end = -len(platform[0].split(".")) if platform else registry_index + 1
    labels = unicode_domain.split(".")[:end]
    words = ["-".join(_word(part) for part in label.split("-")) for label in labels]
    signals: list[Signal] = []
    betting = bool(project_terms & BETTING_TERMS)
    tenant = words[-1] if words else ""
    editorial = any(EDITORIAL_TERMS.intersection(word.split("-")) for word in words)
    # Restrict numbered mirrors to the tenant or registrable label. Ignore years
    # and avoid interpreting another brand's digits as part of this identity.
    mirror = None
    if (betting and len(brand) >= 5 and not brand[-1].isdigit() and not editorial
            and (len(words) == 1 or words[:-1] in (["www"], ["m"], ["app"], ["login"]))):
        mirror = re.fullmatch(re.escape(brand) + r"-?([0-9]{1,6})(?:-?(login|app|apk|bonus|casino))?", tenant)
        if mirror and 1900 <= int(mirror[1]) <= 2099:
            mirror = None
    numbered = numbered_identity(domain, brand)
    hosted_number = platform and re.fullmatch(re.escape(brand) + r"-[0-9]{1,6}", words[-1] if words else "")
    if numbered or hosted_number:
        if any(numbered_identity(asset, brand) for asset in official_domains):
            signals.append(Signal("numbered_brand_variant", 1, 8 if hosted_number else 46,
                                  "A numbered variant of the protected name follows the official numbering pattern outside the allowlist"))
        elif numbered:
            signals.append(Signal("possible_brand_fragment", 1, 0,
                                  "Removing a numeric suffix joins the hostname and registry suffix into the protected name"))
    if mirror and not signals:
        signals.append(Signal("numbered_brand_variant", 1, 46,
                              "The full betting brand is followed by a number outside the official allowlist"))
    embedded = _embedded_asset(domain, official_domains)
    if embedded:
        signals.append(Signal("embedded_official_domain", 1, 35,
                              f"The official hostname '{embedded[0]}' appears before an unrelated suffix"))

    matches: list[int] = []
    visual_matches: list[int] = []
    hits: set[str] = set()
    for index, word in enumerate(words):
        if embedded and index in embedded[1]:
            # Words inside the official asset itself aren't independent evidence.
            continue
        matched, found = _match_label(word, brand, terms)
        if len(brand) >= 4 and not editorial:
            access_match, access = _match_label(word, brand, ACCESS_TERMS - {brand})
            if access_match and access:
                matched = True
                found.update(access)
            campaign = _campaign_terms(word, brand, terms)
            if campaign:
                matched = True
                found.update(campaign)
        hits.update(found)
        if matched:
            matches.append(index)
            continue
        mapped = word.translate(CONFUSABLES)
        if word != mapped:
            visual, found = _match_label(mapped, brand, terms)
            if visual:
                visual_matches.append(index)
                hits.update(found)

    if matches and len(brand) >= 4 and not editorial:
        # Also recognize a separate app or account label, e.g. app.brand.test.
        hits.update(set(words) & (ACCESS_TERMS - {brand}))
    if registry_index in matches and words[registry_index].replace("-", "") == brand:
        signals.append(Signal("exact_brand_nonofficial", 1, 38, "An exact protected-brand label is outside the official allowlist"))
    extra = next((labels[i] for i in matches if words[i].replace("-", "") != brand), None)
    if extra:
        signals.append(Signal("brand_token", 1, 22, f"Hostname label '{extra}' contains the protected name with additional text"))
    if any(i < registry_index for i in matches):
        # A compound label already contributes brand_token. Avoid counting the full match twice.
        signals.append(Signal("deceptive_subdomain", 1, 12 if extra else 30, "The protected name appears in a non-official subdomain"))
    if platform and matches:
        signals.append(Signal("shared_hosting_impersonation", 1, 18, f"The name appears on a tenant of {platform[0]}"))

    if platform and len(brand) >= 5 and len(words) - 1 in matches and not editorial:
        # A hosted tenant can spell out a brand's site using hyphens.
        pieces = set(tenant.split("-"))
        suffixes = {"com", "net", "org"} | {asset.rsplit(".", 1)[-1] for asset in official_domains}
        if tenant.replace("-", "") == brand or (brand in pieces and pieces & suffixes):
            signals.append(Signal("hosted_brand_address", 1, 6,
                                  "A shared hosting address uses the brand alone or combines it with a domain ending"))
    alternative = None
    if visual_matches:
        signals.append(Signal("unicode_confusable", 1, 45 if len(brand) >= 5 else 35,
                              "Unicode lookalikes visually map to the protected name"))
        if any(len(script_groups(labels[i])) > 1 for i in visual_matches):
            signals.append(Signal("mixed_script", 1, 30, "The lookalike label mixes writing systems"))
    elif not matches and not embedded:
        alternative, associated = _additional_match(words, brand, terms, official_domains)
        if alternative:
            signals.append(alternative)
            hits.update(associated)

    if hits:
        builtin = sorted(hits & (SUSPICIOUS_TOKENS | ACCESS_TERMS | CAMPAIGN_TERMS | LOCAL_ACCESS_TERMS))
        custom = sorted(hits - SUSPICIOUS_TOKENS - ACCESS_TERMS - CAMPAIGN_TERMS - LOCAL_ACCESS_TERMS)
        details = []
        if builtin:
            details.append("Matched risk terms include " + ", ".join(builtin))
        if custom:
            details.append("Matched project keywords include " + ", ".join(custom))
        signals.append(Signal("suspicious_tokens", min(len(hits) / 2, 1), 20, ". ".join(details)))
        # Short names and weak terms need independent corroboration.
        strong_match = bool(matches or visual_matches) or (
            alternative is not None and alternative.weight > 0
            and (alternative.name != "edit_distance" or len(brand) >= 7)
        )
        if len(brand) >= 4 and hits - {"id", "help"} and strong_match and not embedded:
            signals.append(Signal("brand_with_intent", 1, 16, "A protected name or close lookalike occurs with a risk term or project keyword"))
    return signals


def generate_candidate_variants(
    brand_name: str,
    tlds: tuple[str, ...] = DEFAULT_CANDIDATE_TLDS,
    keywords: tuple[str, ...] | list[str] = (),
    limit: int = 250,
) -> list[GeneratedCandidate]:
    brand = canonical_brand(brand_name)
    if len(brand) < 3 or limit <= 0:
        return []
    labels: dict[str, str] = {}

    def add(label: str, mutation: str) -> None:
        normalized = label.strip("-")
        if 3 <= len(normalized) <= 63 and normalized != brand:
            labels.setdefault(normalized, mutation)

    # High-yield combinations are ordered first so even small sweeps cover them.
    abuse_tokens = tuple(dict.fromkeys((*keywords, "login", "secure", "support", "verify", "account", "payment")))
    for token in abuse_tokens:
        compact_token = canonical_brand(token)
        if not compact_token:
            continue
        add(f"{brand}-{compact_token}", "brand_plus_keyword")
        add(f"{compact_token}-{brand}", "keyword_plus_brand")

    words = [canonical_brand(item) for item in re.findall(r"[A-Za-z0-9]+", brand_name) if canonical_brand(item)]
    if len(words) > 1:
        add("-".join(words), "word_boundary_hyphenation")
        add("".join(words), "word_boundary_removal")

    add(f"{brand}s", "pluralization")
    for affix in AFFIXES:
        add(f"{affix}-{brand}", "prefix_addition")
        add(f"{brand}-{affix}", "suffix_addition")

    for i in range(len(brand)):
        add(brand[:i] + brand[i + 1 :], "character_omission")
        add(brand[:i] + brand[i] + brand[i:], "character_duplication")
        if i + 1 < len(brand):
            add(brand[:i] + brand[i + 1] + brand[i] + brand[i + 2 :], "adjacent_transposition")
            add(brand[: i + 1] + "-" + brand[i + 1 :], "hyphen_insertion")
        for replacement in KEYBOARD_NEIGHBORS.get(brand[i], ""):
            add(brand[:i] + replacement + brand[i + 1 :], "keyboard_substitution")
            add(brand[:i] + replacement + brand[i:], "keyboard_insertion")
        for replacement in ASCII_HOMOGLYPHS.get(brand[i], ()):
            add(brand[:i] + replacement + brand[i + 1 :], "ascii_homoglyph")
        if brand[i] in VOWELS:
            for replacement in VOWELS:
                if replacement != brand[i]:
                    add(brand[:i] + replacement + brand[i + 1 :], "vowel_substitution")

    # Interleave mutation families so a bounded pool is not dominated by the
    # first few keyword or keyboard variants.
    by_mutation: dict[str, list[str]] = {}
    for label, mutation in labels.items():
        by_mutation.setdefault(mutation, []).append(label)
    ordered_labels: list[tuple[str, str]] = []
    for index in range(max((len(items) for items in by_mutation.values()), default=0)):
        for mutation, items in by_mutation.items():
            if index < len(items):
                ordered_labels.append((items[index], mutation))

    variants: list[GeneratedCandidate] = []
    normalized_tlds = tuple(dict.fromkeys(tld.lower().strip(".") for tld in tlds if tld.strip(".")))
    for tld in normalized_tlds:
        variants.append(GeneratedCandidate(f"{brand}.{tld}", "tld_swap", brand))
        if len(variants) >= limit:
            return variants
    # Rotate TLD choice across the interleaved mutation families. Even a small
    # budget therefore covers both mutation and suffix diversity.
    for tld_offset in range(len(normalized_tlds)):
        for index, (label, mutation) in enumerate(ordered_labels):
            tld = normalized_tlds[(index + tld_offset) % len(normalized_tlds)]
            variants.append(GeneratedCandidate(f"{label}.{tld}", mutation, label))
            if len(variants) >= limit:
                return variants
    return variants


def generate_candidates(
    brand_name: str,
    tlds: tuple[str, ...] = DEFAULT_CANDIDATE_TLDS,
    limit: int = 250,
) -> list[str]:
    return [item.domain for item in generate_candidate_variants(brand_name, tlds=tlds, limit=limit)]
