from types import SimpleNamespace

import pytest

from app.campaigns import pattern_for
from app.detection import analyze_domain
from app.incident_policy import assess_observation, should_create_incident


def project(market="RO"):
    return SimpleNamespace(canonical_name="novabet", project=SimpleNamespace(market=market, affiliates=["novabet-fr.fr"]),
                           keywords=["casino"], official_domains=["novabet.ro"])


@pytest.mark.parametrize("domain", [
    "novabetro1.ro", "novabet-romania.ro", "novabetuk.co.uk", "novabet-rs.pages.dev",
    "novabet-de.de", "novabet-bingo.pages.dev", "novabet.bingo", "novabett.ro", "novbaet.ro",
])
def test_certificate_variant_requires_public_certificate(domain):
    brand = project()
    base = analyze_domain(domain, domain, "Novabet", brand.official_domains, brand.keywords)
    for source in ("certificate_transparency", "daily_ct", "live_ct", "hosted_ct", "local_import"):
        result = assess_observation(base, {}, brand=brand, domain=domain, source=source)
        assert should_create_incident("novabet", result.contributions, result.score) == (source != "local_import")
        if source != "local_import":
            assert 45 <= result.score < 70


@pytest.mark.parametrize("domain", [
    "novabet.ro", "www.novabet.ro", "novabet-fr.fr", "novabet-news.ro", "novabetreview.ro",
    "novabetin.com", "novabet-it.com", "novbaet.fr", "novabett.com", "other.pages.dev",
    "novabet-romania.example.org", "novabet-2026.pages.dev", "novabet-affiliate.pages.dev",
])
def test_patterns_ignore_weak_or_excluded_names(domain):
    assert pattern_for(project(), domain) is None


def test_numbered_patterns_require_matching_format_and_host():
    def key(domain):
        return pattern_for(project(), domain).label
    assert key("novabet-12.pages.dev") == key("novabet-98.pages.dev")
    assert len({key(d) for d in ["novabet-12.pages.dev", "novabet-12.com", "novabet12.com",
                                  "novabet-123.com", "novabet-12.net"]}) == 5
    assert pattern_for(project("GB"), "novabet-uk.com")
    assert not pattern_for(project("RO"), "novabet-uk.com")


def test_activity_patterns_preserve_market_and_exclude_unrelated_hosts():
    brand = project()
    def key(host):
        match = pattern_for(brand, host)
        return match.label if match else None

    assert key("novabetcasino.net") == key("nova-bet-casino.org") == "novabet · casino"
    assert key("au-novabetcasino-com.pages.dev") == key("novabet-casino-au.com") == "novabet · casino · AU"
    assert key("novabet-casino-ca.net") != key("novabet-casino-au.net")
    assert key("novabet-login.com") != key("novabet-app.com")
    for host in ("novabetcasino-review.com", "novabetcasinonews.com", "novabetcasino.blog.test",
                 "other-novabetcasino.test", "login.novabet.ro", "www.novabetcasino.com"):
        assert not key(host)
    brand.project.affiliates.append("novabetcasino.net")
    assert not key("novabetcasino.net")
    brand.keywords = []
    assert not key("novabetcasino.com")


def test_short_mixed_label_needs_boundaries_and_never_promotes_a_certificate():
    from app.campaigns import certificate_pattern_for
    brand = project()
    brand.canonical_name = "ab88"
    brand.official_domains = ["ab88.test"]
    for domain in ("ab88.club", "ab88.dev", "ab88-link-app.pages.dev", "download-app-ab88.pages.dev"):
        assert pattern_for(brand, domain).basis
        assert certificate_pattern_for(brand, domain) is None
        result = assess_observation([], {}, brand=brand, domain=domain, source="live_ct")
        assert result.score == 0
    assert pattern_for(brand, "ab88.club").label == pattern_for(brand, "ab88.dev").label
    assert pattern_for(brand, "ab88-link-app.pages.dev").label == pattern_for(brand, "download-app-ab88.pages.dev").label
    for host in ("ab88.test", "www.ab88.club", "ab88123.org", "nagab88.club", "ab88casino.club", "ab88.example.com"):
        assert not pattern_for(brand, host)
    brand.canonical_name = "word"
    assert not pattern_for(brand, "word.net")


def test_shared_final_letter_slots_only_for_betting_projects():
    brand = project()
    brand.canonical_name = "examples"
    assert pattern_for(brand, "exampleslots.com").label == pattern_for(brand, "examples-slots.net").label
    assert not pattern_for(brand, "examples-lots.com")
    brand.keywords = []
    assert not pattern_for(brand, "exampleslots.net")
