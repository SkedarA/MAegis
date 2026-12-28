"""Synthetic review decisions for already observed hostnames. No network access."""
import pytest

from app.detection import analyze_domain, canonical_brand, normalize_domain
from app.incident_policy import should_create_incident, source_signals
from app.scoring import score_signals

# Protected name, observed hostname, optional project terms, malicious verdict.
REVIEW = [
    ("Nordhaven", "nordhaven-login.test", (), False),
    ("Nordhaven", "nordhavenlogin.test", (), False),
    ("Nordhaven", "paymentnordhaven.test", (), False),
    ("Nordhaven", "login.nordhaven.unrelated.test", (), False),
    ("Nordhaven", "nordhaven-verify.pages.dev", (), False),
    ("Nordhaven", "nordhaven-factura.test", ("Factura",), False),
    ("Nordhaven", "nordhaven-factura-mea.test", ("factura mea",), False),
    ("Nordhaven", "nordhaven-factura.test", (), True),
    ("Nordhaven", "nordhaevn-login.test", (), False),
    ("Nordhaven", "verify.n0rdhaven.test", (), False),
    ("Nordhaven", "n\u043erdhaven-login.test", (), False),
    ("Nordhaven", "n\u043erdhaven.test", (), False),
    ("Apple", "\u0430\u0440\u0440\u04cf\u0435.test", (), False),
    ("North Cove", "north-cove-payment.test", (), False),
    ("Acme", "acme-login.test", (), False),
    ("Sameday", "sameday-verify.test", (), False),
    ("Nordhaven", "nordhaven.official.test.unrelated-login.test", (), False),
]
OBSERVE_ONLY = [
    ("Nordhaven", "nordhaven.official.test", (), True),
    ("Nordhaven", "login.nordhaven.official.test", (), True),
    ("Nordhaven", "login.unrelated.test", (), True),
    ("Nordhaven", "unrelated-factura.test", ("factura",), True),
    ("Nordhaven", "l\u043egin-update.unrelated.test", (), False),
    ("Nordhaven", "nordhaven-factura.test", (), False),
    ("Nordhaven", "nordhaven-facturas.test", ("factura",), False),
    ("Nordhaven", "nordhaven-catalog.unrelated.test", (), False),
    ("Nordhaven", "nordhaven-notes.pages.dev", (), False),
    ("Nordhaven", "nordhaven.test", (), False),
    ("Nordhaven", "nordhaven.id", (), False),
    ("Nordhaven", "nordhaven-loginclub.test", (), False),
    ("Nordhaven", "nordhaevn.test", (), False),
    ("Sameday", "sameday-delights.pages.dev", (), False),
    ("Art", "cartwheel.login.unrelated.test", (), False),
    ("Art", "cartwheel-secure.test", (), True),
    ("Art", "arc-login.test", (), True),
    ("Acme", "acmelia.login.unrelated.test", (), False),
    ("Acme", "acne-login.test", (), False),
    ("Pages", "login.pages.dev", (), True),
    ("Go", "go-login.test", (), False),
    ("Nordhaven", "nordhaven-2026.test", ("2026",), False),
]


def evaluate(brand, host, keywords, malicious):
    domain, display = normalize_domain(host)
    signals = analyze_domain(domain, display, brand, ["nordhaven.official.test"], keywords=keywords)
    if malicious:
        signals += source_signals({"verdicts": {"overall": {"malicious": True}}})
    result = score_signals(signals)
    return should_create_incident(canonical_brand(brand), signals, result.score), result


@pytest.mark.parametrize("case", REVIEW, ids=[item[1] for item in REVIEW])
def test_review(case):
    queued, result = evaluate(*case)
    assert queued, result


@pytest.mark.parametrize("case", OBSERVE_ONLY, ids=[item[1] for item in OBSERVE_ONLY])
def test_observation_only(case):
    queued, result = evaluate(*case)
    assert not queued, result


@pytest.mark.parametrize("host, expected", [
    ("login.alternate.test.unrelated.test", True),
    ("alternate.test.verify.test", True),
    ("login.notalternate.test.unrelated.test", False),
    ("alternate.test.unrelated.test", False),
    ("pay.alternate.test.unrelated.test", False),
    ("login.alternate.test", False),
])
def test_other_official_assets_require_independent_evidence(host, expected):
    signals = analyze_domain(host, host, "Nordhaven", ["nordhaven.test", "alternate.test", "pay.alternate.test"])
    assert should_create_incident("nordhaven", signals, score_signals(signals).score) is expected
    if expected:
        assert "embedded_official_domain" in {s.name for s in signals}


def test_project_keywords_are_distinct_and_not_part_of_the_name():
    _, result = evaluate("Nordhaven", "nordhaven-login.test", ("LOGIN", "login", "nordhaven"), False)
    _, baseline = evaluate("Nordhaven", "nordhaven-login.test", (), False)
    assert result == baseline
    assert not evaluate("North Pay", "north-pay.test", ("pay",), False)[0]
    assert not evaluate("North", "worth-login.test", (), False)[0]


def test_unicode_and_ascii_forms_have_the_same_explanation():
    domain, display = normalize_domain("n\u043erdhaven-login.test")
    queued, result = evaluate("Nordhaven", display, (), False)
    assert queued
    assert evaluate("Nordhaven", domain, (), False) == (queued, result)
    names = {s.name for s in result.contributions}
    assert {"unicode_confusable", "mixed_script"} <= names
    assert "edit_distance" not in names


@pytest.mark.parametrize("host,expected", [
    ("nova-58.bet", False), ("app.nova-58.bet", False),
    ("nova-17.bet", True), ("nova172.bet", True), ("www.nova-23.bet", True),
    ("nova-17.other.test", False), ("nova-17.bet.other.test", False),
    ("novabet-41.pages.dev", True), ("novabet-notes.pages.dev", False),
    ("nova-bet-casino.test", True), ("bonus-nova-bet-23.test", True),
    ("innova-bet-casino.test", False), ("nova-bet-news.test", False),
])
def test_numbered_identity_and_hyphenated_name(host, expected):
    signals = analyze_domain(host, host, "Nova-bet", ["nova-58.bet"], ["casino", "bonus", "bet"])
    assert should_create_incident("novabet", signals, score_signals(signals).score) is expected


def test_numbered_identity_requires_an_official_pattern():
    from app.reports import PhishingReports
    host = "nova-172.bet"
    assert not evaluate("Nova-bet", host, (), False)[0]
    assert [row.domain for row in PhishingReports().matches([host], "novabet")] == [host]


@pytest.mark.parametrize("host,expected", [
    ("novabet-official.test", True), ("novabetapp.test", True), ("novabet-apk.store", True),
    ("novabet88login.test", True), ("novabet-111.pages.dev", True), ("novabet-com-abc.pages.dev", True),
    ("novabet.pages.dev", True), ("novabet-2026.test", False), ("mail.novabet88.test", False),
    ("novabet-app-review.test", False), ("novabet-news-com.pages.dev", False),
    ("novabetapparel.test", False), ("novaset-app.test", False),
])
def test_app_claims_and_numbered_mirrors(host, expected):
    assert evaluate("NovaBet", host, ("casino",), False)[0] is expected


@pytest.mark.parametrize("host,expected", [
    ("novabetcasino22.test", True), ("novabetlogin88.test", True), ("novabetapp1.test", True),
    ("novabetcasinobonus.test", True), ("novabet-200rotiri.test", True), ("novabetgiris.test", True),
    ("novabet-entrar.test", True), ("novabetregistrazione.test", True), ("novabetlogowanie.test", True),
    ("novabetappdownload-vip.pages.dev", True), ("novabetcasino22news.test", False),
    ("novabet-loginclub77.test", False), ("novabet-giris-review.test", False),
    ("novabetapparel2.test", False), ("innova-bet-casino.test", False), ("novabetpromo1234567.test", False),
])
def test_complete_campaign_words(host, expected):
    assert evaluate("NovaBet", host, ("casino",), False)[0] == expected


def test_promotional_title_review_excludes_editorial_and_stale_mentions():
    from types import SimpleNamespace
    from app.incident_policy import assess_observation
    brand = SimpleNamespace(canonical_name="novabet", project=SimpleNamespace(affiliates=[]), official_domains=[])
    for target, cues, score in [
        ("novabet", ["Promotion"], 45), ("novabet", ["Promotion", "Editorial language"], 0),
        ("novabet", ["Promotion", "Affiliate language"], 0), ("previous", ["Promotion"], 0),
    ]:
        result = assess_observation([], {"title_brand": target, "title_context": {"cues": cues}},
                                    brand=brand, domain="landing.test", source="urlscan_titles")
        assert result.score == score
