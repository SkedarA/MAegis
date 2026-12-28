"""Additional decisions on observed names, independent of collection."""
import pytest

from app.detection import analyze_domain, normalize_domain
from app.incident_policy import should_create_incident
from app.scoring import score_signals


def check(host, brand="Nordhaven"):
    signals = analyze_domain(*normalize_domain(host), brand,
                             ["nordhaven.official.test", "lindenbay.test", "support.test"],
                             keywords=["factura"])
    return should_create_incident(brand.lower(), signals, score_signals(signals).score), signals


@pytest.mark.parametrize("host,reason", [
    ("nord.haven.login.test", "split_brand"),
    ("verify.nor.dha.ven.unrelated.test", "split_brand"),
    ("nord-ha.ven-factura.test", "split_brand"),
    ("nordhaevnlogin.test", "edit_distance"),
    ("paymentnordhavn.test", "edit_distance"),
    ("n0rdh4ven-verify.test", "ascii_confusable"),
    ("n0rdh4venlogin.test", "ascii_confusable"),
    ("secure-nordhavenlogin.test", "brand_token"),
    ("login.lindenbay.other.test", "official_asset_label"),
    ("lindenbay-factura.test", "official_asset_label"),
    ("lindenbayverify.test", "official_asset_label"),
])
def test_review_with_additional_identity_evidence(host, reason):
    review, signals = check(host)
    assert review and reason in {s.name for s in signals}, signals
    assert len({s.name for s in signals}) == len(signals)


@pytest.mark.parametrize("host", [
    "nord.haven.test", "nordhaven.official.test", "nord.haven.login.nordhaven.official.test",
    "nord.havenloginclub.test", "nord.havengardens-login.test", "nordhaevnloginclub.test",
    "nordhaevn.test", "login.lindenbay.test", "lindenbay-news.test", "lindenbays-login.test",
    "login.support.other.test", "login.other.lindenbay.test", "n0rdh4ven.test",
    "nordhaevn.login.lindenbay.test", "login.nord.haven", "nord.haven.pages.dev",
])
def test_weak_or_allowlisted_observations_stay_out_of_queue(host):
    assert not check(host)[0]


def test_short_names_do_not_match_across_random_labels():
    assert not check("login.a.rt.test", "Art")[0]


def test_digit_one_can_resemble_either_letter_in_the_protected_name():
    review, signals = check("h111side-verify.test", brand="Hillside")
    assert review and "ascii_confusable" in {s.name for s in signals}


def test_uncertain_substring_is_visible_without_granting_alert_evidence():
    review, signals = check("nordhavenstore-login.test")
    assert not review
    assert {s.name for s in signals} == {"possible_brand_fragment", "suspicious_tokens"}
    assert score_signals(signals).score == 10
