import asyncio

import pytest

from app.screenshot_review import cues, findings, match


@pytest.mark.parametrize("text, expected", [
    ("Lumora App\nDownload", True), ("Lumora App\nDownload our app", True),
    ("Lumora APP\nAPK", False), ("Lumora App\nNo download required", False),
    ("Lumora App\nFara descarcare, fara APK", False),
    ("Lumora App\nGallery Reviews Contacts", False),
    ("Lumora App\nBaixar", True),
])
def test_prompt(text, expected):
    branded, blocked, download, app, _ = cues(text, "lumora")
    assert branded and app and not blocked and download == expected
    assert not cues("OtherLumora App Download", "lumora")[0]
    assert cues("Lumora App Download Just a moment", "lumora")[1]


def test_pairs_and_separate_download_indicator():
    row = dict(digest="a", ratio=1.33, edges="0", colors="11"*144, scan="1",
               download=True, template=True, apk=False)
    copy = dict(row, scan="2")
    similar = dict(row, scan="3", digest="b", edges="ff", colors="12"*144, download=False)
    unrelated = dict(similar, scan="4", digest="c", colors="55"*144)
    assert match(row, copy) == "identical"
    assert match(row, similar) == "similar"
    assert not match(row, unrelated)
    assert not match(row, dict(similar, edges="ffff"))
    assert not findings({"x.test": similar, "y.test": similar}, "brand")
    result = findings({"x.test": row, "y.test": copy, "z.test": similar, "w.test": unrelated}, "brand")
    assert result["x.test"]["app"]
    assert result["x.test"]["peers"] == {"y.test": "identical", "z.test": "similar"}
    assert not result["z.test"]["app"]
    assert "w.test" not in result


def test_independent_visual_checks(monkeypatch):
    from app import visual
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from uuid import uuid4

    brand = SimpleNamespace(official_domains=["brand.test"], canonical_name="brand",
                            project=SimpleNamespace(affiliates=["partner.test"]))
    candidates = [(str(uuid4()), host) for host in ("one.test", "two.test", "brand.test", "partner.test")]
    connector = visual.VisualSimilarity(brand, candidates)
    monkeypatch.setattr(connector, "reference", AsyncMock(return_value=None))
    monkeypatch.setattr(visual.asyncio, "sleep", AsyncMock())
    read = AsyncMock(return_value=b"synthetic")
    monkeypatch.setattr(visual, "screenshot_bytes", read)
    monkeypatch.setattr(visual, "fingerprint", lambda raw: {})
    monkeypatch.setattr(visual, "describe", lambda *args: dict(digest="same", edges="0", download=True, template=True, apk=False))
    result, cp = asyncio.run(connector.fetch("brand", {}))
    assert {r.domain for r in result} == {"one.test", "two.test"}
    assert cp["shared_count"] == cp["app_count"] == 2
    assert not asyncio.run(connector.fetch("brand", cp))[0]
    assert read.await_count == 2
    assert all("colors" not in r.payload and "pixels" not in r.payload for r in result)
    connector.affiliates.add("one.test")
    _, cp = asyncio.run(connector.fetch("brand", cp))
    assert cp["shared_count"] == 0


def test_reference_miss_cooldown_is_not_extended_by_batches():
    from app import visual
    import httpx
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    brand = SimpleNamespace(official_domains=["brand.test"], canonical_name="brand",
                            project=SimpleNamespace(affiliates=[]))
    source = visual.VisualSimilarity(brand, [])
    client = AsyncMock()
    client.get.return_value = httpx.Response(200, json={"results":[]}, request=httpx.Request("GET","https://urlscan.io/"))
    state = {}
    for now in (100, 110, 3400):
        assert asyncio.run(source.reference(client, state, now)) is None
    assert client.get.await_count == 1
    assert asyncio.run(source.reference(client, state, 3701)) is None
    assert client.get.await_count == 2
