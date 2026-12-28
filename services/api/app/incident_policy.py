from datetime import datetime, timezone

from .detection import Signal, is_official_domain
from .enrichment import enrichment_signals
from .markets import FEEDS, operator_action
from .campaigns import certificate_pattern_for
from .visual import THRESHOLD, scope_key
from .scoring import ScoreResult, score_signals


INCIDENT_MIN_SCORE = 45
BRAND_SIGNALS = frozenset({
    "embedded_official_domain", "exact_brand_nonofficial", "brand_token",
    "deceptive_subdomain", "edit_distance", "unicode_confusable",
    "numbered_brand_variant", "official_asset_label", "split_brand", "ascii_confusable",
})
HIGH_INTENT_SIGNALS = frozenset(
    {
        "numbered_brand_variant",
        "hosted_brand_address",
        "exact_brand_nonofficial",
        "edit_distance",
        "mixed_script",
        "suspicious_tokens",
        "threat_feed_verdict",
        "unicode_confusable",
        "enrichment.just_registered",
        "enrichment.new_registration",
        "enrichment.recent_registration",
    }
)


def should_create_incident(brand_canonical: str, signals: list[Signal], score: float) -> bool:
    """Keep broad observations while preventing weak lexical matches from flooding triage."""
    if score < INCIDENT_MIN_SCORE or any(s.name == "official_allowlist" for s in signals):
        return False
    if brand_canonical and any(s.name in {"brand_title_context", "visual_similarity", "certificate_variant", "screenshot_review"} for s in signals):
        return True
    names = {signal.name for signal in signals if signal.value > 0 and signal.weight > 0}
    # Require relevance for every project, even with a malicious external verdict.
    return bool(brand_canonical and names & BRAND_SIGNALS and names & HIGH_INTENT_SIGNALS)


def source_signals(payload: dict) -> list[Signal]:
    signals: list[Signal] = []
    verdicts = payload.get("verdicts")
    overall = verdicts.get("overall") if isinstance(verdicts, dict) else None
    if isinstance(overall, dict) and overall.get("malicious") is True:
        signals.append(Signal("threat_feed_verdict", 1, 35, "Public urlscan metadata marked the observed page malicious"))
    if payload.get("path_brand"):
        signals.append(Signal("path_mention", 1, 0, "A public report mentions the protected brand in a URL path. This can include news or affiliate pages."))
    if payload.get("title_brand"):
        signals.append(Signal("title_mention", 1, 0, "The public urlscan page title mentions the brand. Check for legitimate coverage or affiliates."))
    if payload.get("onjn_snapshot"):
        signals.append(Signal("gambling_list", 1, 0, f"SafeBet.ai ONJN snapshot dated {payload['onjn_snapshot']}. This is licensing context only."))
    if payload.get("phishing_report"):
        from urllib.parse import urlsplit
        provider = {"phishing.army": "Phishing Army", "hole.cert.pl": "CERT Polska",
                    "data.phishtank.com": "PhishTank"}.get(urlsplit(payload["phishing_report"]).hostname, "Phishing.Database")
        signals.append(Signal("threat_feed_verdict", 1, 30, f"{provider} listed this hostname. Verify the brand connection before acting."))
    generation = payload.get("candidate_generation")
    if isinstance(generation, dict) and generation.get("mutation"):
        mutation = str(generation["mutation"]).replace("_", " ")
        signals.append(Signal("generated_candidate", 1, 4, f"Generated lookalike matched the {mutation} permutation family"))
    freshness = payload.get("fresh_registration")
    if isinstance(freshness, dict) and isinstance(freshness.get("age_days"), int):
        signals.append(Signal("fresh_registration_window", 1, 0, f"RDAP confirmed the generated candidate was registered {freshness['age_days']} days ago"))
    return signals


def _title_reason(brand, domain, source, payload, base):
    """Use only the current project's landing-page title, never redirect or path mentions."""
    if (source != "urlscan_titles" or not brand or not domain or len(brand.canonical_name) < 4
            or payload.get("title_brand") != brand.canonical_name
            or (payload.get("landing_host") or payload.get("page_domain") or domain) != domain
            or is_official_domain(domain, brand.official_domains)
            or domain in (brand.project.affiliates or [])):
        return None
    context = payload.get("title_context")
    if not isinstance(context, dict):
        return None
    cues, markets = context.get("cues", []), context.get("markets", [])
    if not isinstance(cues, list) or not isinstance(markets, list) or "Affiliate language" in cues:
        return None
    if "Editorial language" not in cues and any(s.name == "exact_brand_nonofficial" for s in base):
        return "The hostname uses the exact brand outside its official scope and the landing title names the same brand."
    action = operator_action(context, brand.canonical_name)
    if action and payload.get("page_category") not in {"Parked / for sale", "Blocked / challenge", "Unavailable", "Coming soon"}:
        return (f"The landing title prominently names the brand and presents a gaming service "
                f"with {action.lower()} language. Verify the operator and ownership.")
    suffix = domain.rsplit(".", 1)[-1].upper()
    country = "GB" if suffix == "UK" else suffix
    if len(country) == 2 and country in markets:
        return (f"The page title mentions the brand and a market cue matching .{suffix.lower()}. "
                "Check for copied branding. A local review or news article may be legitimate.")
    if "Editorial language" not in cues and ("Account access" in cues or "App download" in cues):
        return "The brand appears in a page title with account or app download language. Verify the destination."
    if "Promotion" in cues and "Editorial language" not in cues and len(brand.canonical_name) >= 5:
        return "The landing title pairs the protected brand with promotional language. Verify the offer and operator."
    return None


CERTIFICATE_SOURCES = {"certificate_transparency", "daily_ct", "live_ct", "hosted_ct"}


def _scan_day(payload):
    stamp = payload.get("observed_at")
    if not isinstance(stamp, str):
        return None
    try:
        when = datetime.fromisoformat(stamp)
        return when.astimezone(timezone.utc).date() if when.tzinfo else None
    except (ValueError, OverflowError):
        return None


def combined_title_evidence(base, brand, domain, rows):
    """Select one qualifying pair without accumulating points per sighting."""
    if (len(brand.canonical_name) < 4 or domain in (brand.project.affiliates or [])
            or is_official_domain(domain, brand.official_domains)):
        return None
    title = threat = certificate = None
    scans = {}
    for row in rows:
        if row.brand_id != brand.id or row.tenant_id != brand.tenant_id or row.domain != domain:
            continue
        payload = row.raw_payload
        if not isinstance(payload, dict):
            continue
        if row.source in CERTIFICATE_SOURCES:
            certificate = row
        if row.source in FEEDS and payload.get("phishing_report"):
            threat = row
        if row.source != "urlscan_titles" or payload.get("title_brand") != brand.canonical_name:
            continue
        context = payload.get("title_context")
        cues = context.get("cues") if isinstance(context, dict) else None
        if not isinstance(cues, list) or "Affiliate language" in cues or "Editorial language" in cues:
            continue
        title = row
        key = payload.get("scan_id")
        day = _scan_day(payload)
        if isinstance(key, str) and key and day:
            scans.setdefault(key, (day, row))

    if not title:
        return None
    ordered = sorted(scans.values(), key=lambda pair: pair[0])
    families = 2
    if threat:
        reason = "The landing title names the brand and a phishing feed lists this same hostname."
        evidence = (title, threat)
    elif ordered and ordered[0][0] != ordered[-1][0]:
        reason = "Distinct public scans on separate UTC dates found the brand in this hostname's landing title."
        evidence = (ordered[0][1], ordered[-1][1])
        families = 1
    elif certificate and any(s.name in {"brand_token", "exact_brand_nonofficial", "deceptive_subdomain",
                                         "numbered_brand_variant", "unicode_confusable"} for s in base):
        reason = "A certificate records this brand-bearing hostname and a separate landing title names the same brand."
        evidence = (title, certificate)
    else:
        return None
    points = max(0, INCIDENT_MIN_SCORE - score_signals(base).score)
    result = score_signals(base + [Signal("brand_title_context", 1, points, reason)], evidence_sources=families)
    return result, evidence


def assess_observation(base: list[Signal], payload: dict, *, at: datetime | None = None,
                       brand=None, domain=None, source=None) -> ScoreResult:
    """Apply one observation's evidence. Never add duplicate points for repeated sightings."""
    signals = base + source_signals(payload)
    if isinstance(payload.get("rdap"), dict):
        signals += enrichment_signals(None, payload["rdap"], None, now=at)
    result = score_signals(signals)
    if (source in CERTIFICATE_SOURCES and brand and domain
            and not should_create_incident(brand.canonical_name, signals, result.score)):
        pattern = certificate_pattern_for(brand, domain)
        if pattern and pattern.reason:
            # One bounded review threshold, regardless of how many feeds repeat the name.
            points = max(0, INCIDENT_MIN_SCORE - result.score)
            return score_signals(signals + [Signal("certificate_variant", 1, points,
                pattern.reason + " A certificate records this hostname. Check ownership before acting.")])
    if (source == "screenshot_review" and brand and domain and payload.get("visual_scope") == scope_key(brand)
            and domain not in (brand.project.affiliates or []) and not is_official_domain(domain, brand.official_domains)):
        peers = payload.get("shared_with") or {}
        if payload.get("app_download") is True or any(
                p != domain and p not in (brand.project.affiliates or [])
                and not is_official_domain(p, brand.official_domains) for p in peers):
            reason = ("A branded screenshot offers an app download. Verify the publisher."
                      if payload.get("app_download") else "A branded screenshot matches another hostname in this project.")
            return score_signals(signals + [Signal("screenshot_review", 1, max(0, 55 - result.score), reason)])
    visual = payload.get("visual_score")
    if (source == "visual_similarity" and brand and domain and payload.get("visual_scope") == scope_key(brand)
            and domain not in (brand.project.affiliates or []) and not is_official_domain(domain, brand.official_domains)
            and isinstance(visual, (int, float)) and THRESHOLD <= visual <= 100):
        reason = f"Archived screenshot similarity {visual}/100 against the project reference. Verify branding and ownership."
        return score_signals(signals + [Signal("visual_similarity", 1, max(0, 60 - result.score), reason)])
    reason = _title_reason(brand, domain, source, payload, base)
    if reason and not should_create_incident(brand.canonical_name, signals, result.score):
        # A contextual title qualifies for review without stacking incidental
        # hostname similarities into a high or critical severity.
        points = max(0, INCIDENT_MIN_SCORE - result.score)
        result = score_signals(signals + [Signal("brand_title_context", 1, points, reason)])
    return result
