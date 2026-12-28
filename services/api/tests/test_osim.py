from app import osim


def test_registration_not_owner_or_application():
    pdf = """Cover\f(210) M 2024 00007 (111)123456
(732) OTHER COMPANY
(540)
\u0218ample-Lab
(531) Logo
(511) Services
41. Entertainment
(210) M 2024 00008
(732) OTHER COMPANY
(540)
Test Application
(511) Services
9. Mobile apps
"""
    entries = list(osim.records(pdf, False))
    assert len(entries) == 1
    assert entries[0] == dict(name="\u0218ample-Lab", key="samplelab", filing="M 2024 00007",
                              registration="123456", classes=[41], page=2)
    filings = list(osim.records(pdf, True))
    assert len(filings) == 1 and filings[0]["registration"] is None
    assert filings[0]["name"] == "Test Application"


def test_incomplete_index_and_direct_evidence(tmp_path):
    link = osim.BASE + "/images/mrc_03_2026.pdf"
    assert osim.search("MyBrand", tmp_path) is None
    osim.save(tmp_path / "catalog.json", dict(sources={"2026-03":link, "2026-02":link}, checked="2026-04-04"))
    rows = list(osim.records("(210) M 2025 00123 (111)123456\n(540)\nMy-Brand\n(511) Goods", False))
    osim.save(tmp_path / "2026-03.json", dict(url=link, rows=rows))
    (tmp_path / "2026-02.json").write_text("bad")
    result = osim.search("My Brand", tmp_path)
    assert result["total"] == 1 and result["hits"][0]["exact"]
    assert result["hits"][0]["url"] == link + "#page=1"
    assert result["issues"] == ["2026-03"] and result["expected"] == 2
    assert not osim.search("brand", tmp_path)["hits"][0]["exact"]
    assert not osim.search("unrelated", tmp_path)["hits"]


def test_only_osim_document_links():
    assert list(osim.links('href="https://external.test/sample.pdf" href="/images/bopi.pdf"')) == [
        osim.BASE + "/images/bopi.pdf"]


def test_catalog_recognizes_legacy_paths():
    import httpx
    from unittest.mock import patch
    html = ('<a href="https://osim.ro/wp-content/uploads/mrc_12_2019.pdf">old</a>'
            '<a href="/images/mrc_1_2024.pdf">single digit</a>')
    with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, text=html))) as client:
        with patch.object(osim, "date") as clock:
            clock.today.return_value.year = 2026
            assert list(osim.catalog(client)) == ["2024-01", "2019-12"]
