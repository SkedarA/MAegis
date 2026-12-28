import asyncio
import io
import zipfile
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from app.connectors import CertificateTransparencyConnector, URLScanConnector
from app.incident_policy import source_signals
from app.reports import NewlyDetected, PhishingArmy, unpack_daily


def response(payload):
    return httpx.Response(200, json=payload, request=httpx.Request("GET", "https://provider.test"))


def test_ct_timeout_recovers_and_checks_past_thousandth_row():
    rows = [{"name_value": "other.test"}] * 1000 + [{"name_value": "*.Testbrand.test\ntestbrand.test"}]
    connector = CertificateTransparencyConnector()
    with patch("app.connectors.httpx.AsyncClient.get", new_callable=AsyncMock,
               side_effect=[httpx.ReadTimeout("timeout"), response(rows), response(rows)]), \
            patch("app.connectors.asyncio.sleep", new_callable=AsyncMock):
        matches, state = asyncio.run(connector.fetch("testbrand", {}))
        assert [x.domain for x in matches] == ["testbrand.test"]
        assert state["certificates"] == 1001
        assert not asyncio.run(connector.fetch("testbrand", state))[0]


def test_ct_partial_failure_replays_gap_without_duplicates():
    connector = CertificateTransparencyConnector(extended=True)
    label = {"id": 1, "name_value": "*.Testbrand.test"}
    outage = httpx.Response(502, request=httpx.Request("GET", "https://provider.test"))
    old = {"id": 2, "name_value": "old-testbrand.test", "not_after": "2001-01-01T00:00:00"}
    missed = {"id": 3, "name_value": "missed-testbrand.test", "not_after": "2021-01-01T00:00:00"}
    initial = {"searches": {"keyword": {"last_poll": "2020-01-01T00:00:00+00:00"}}}
    with patch("app.connectors.httpx.AsyncClient.get", new_callable=AsyncMock,
               side_effect=[outage, outage, outage, response([label]), response([old, missed, label]), response([label])]) as fetch, \
            patch("app.connectors.asyncio.sleep", new_callable=AsyncMock):
        rows, partial = asyncio.run(connector.fetch("testbrand", initial))
        assert [x.domain for x in rows] == ["testbrand.test"]
        assert "keyword HTTP 502" in partial["warning"]
        assert fetch.call_args.kwargs["params"]["q"] == "testbrand.%"
        rows, complete = asyncio.run(connector.fetch("testbrand", partial))
        assert "exclude" not in fetch.call_args_list[4].kwargs["params"]
        assert [x.domain for x in rows] == ["missed-testbrand.test"]
        assert complete["certificates"] == 2 and "warning" not in complete


def test_ct_malformed_response_retries_and_rate_limit_stops():
    connector = CertificateTransparencyConnector(extended=True)
    limited = httpx.Response(429, request=httpx.Request("GET", "https://provider.test"))
    with patch("app.connectors.httpx.AsyncClient.get", new_callable=AsyncMock,
               side_effect=[response({}), response([{"name_value": "testbrand.test"}]),
                            response([{"name_value": "testbrand.test"}]), limited]) as fetch, \
            patch("app.connectors.asyncio.sleep", new_callable=AsyncMock):
        _, state = asyncio.run(connector.fetch("testbrand", {}))
        assert state["searches"]["keyword"]["history"]
        with pytest.raises(httpx.HTTPStatusError):
            asyncio.run(connector.fetch("testbrand", state))
        assert fetch.await_count == 4


def test_urlscan_keeps_newest_and_retries_failed_older_page():
    newest = response({"has_more": False, "results": [
        {"sort": [42, "a"], "task": {"uuid": "scan", "url": "https://testbrand.test/"}}] * 100})
    older = response({"results": [{"task": {"uuid": "earlier", "url": "https://testbrand-login.test/"}}]})
    with patch("app.connectors.httpx.AsyncClient.get", new_callable=AsyncMock,
               side_effect=[newest, httpx.ReadTimeout("timeout"), newest, older]) as fetch:
        connector = URLScanConnector()
        rows, state = asyncio.run(connector.fetch("testbrand", {}))
        assert len(rows) == 1 and state["warning"] and state["older"] == "42,a"
        rows, state = asyncio.run(connector.fetch("testbrand", state))
        assert fetch.call_args.kwargs["params"]["search_after"] == "42,a"
        assert rows[0].domain == "testbrand-login.test"
        assert not state["older"] and not state["warning"]


def test_daily_archive_and_feed_attribution():
    body = io.BytesIO()
    with zipfile.ZipFile(body, "w") as archive:
        archive.writestr("daily.csv", "Domain\ntestbrnad.test\nunrelated.test\n")
    matches = list(NewlyDetected().matches(unpack_daily(body.getvalue()), "testbrand"))
    assert [row.domain for row in matches] == ["testbrnad.test"]
    assert not source_signals(matches[0].payload)
    assert "Phishing Army" in source_signals(PhishingArmy().evidence("testbrand.test"))[0].explanation
    with zipfile.ZipFile(body, "w") as archive:
        archive.writestr("bad.csv", "url,private\n")
    with pytest.raises(ValueError):
        unpack_daily(body.getvalue())


def test_title_only_retains_landing_hostname_and_no_raw_content():
    from app.connectors import URLScanTitles
    from app.incident_policy import assess_observation, should_create_incident
    rows = [{"task": {"uuid": "scan", "url": "https://redirect.test/?secret"},
             "page": {"title": "Testbrand login confidential", "domain": "landing.test"}},
            {"page": {"title": "AnotherTestbrand", "domain": "unrelated.test"}}]
    with patch("app.connectors.httpx.AsyncClient.get", new_callable=AsyncMock,
               return_value=response({"results": rows})):
        results, _ = asyncio.run(URLScanTitles().fetch("testbrand", {}))
    assert [row.domain for row in results] == ["landing.test"]
    assert results[0].payload.pop("page_category") == "Account access"
    assert results[0].payload.pop("title_context")["cues"] == ["Account access"]
    assert results[0].payload == {"title_brand": "testbrand", "scan_id": "scan", "observed_at": None}
    score = assess_observation([], results[0].payload)
    assert not should_create_incident("testbrand", score.contributions, score.score)


def test_tank_retains_only_verified_online_hosts():
    import bz2
    from app.reports import phishtank_hosts, PhishTank, CertPolska
    data = b"url,verified,online\nhttps://target.test/?secret,yes,yes\nhttps://bad.test/,no,yes\nhttps://offline.test/,yes,no\n"
    assert phishtank_hosts(bz2.compress(data)) == ("target.test",)
    for source, label in [(PhishTank(), "PhishTank"), (CertPolska(), "CERT Polska")]:
        assert label in source_signals(source.evidence("target.test"))[0].explanation


def test_regulator_snapshot_is_context_only(monkeypatch):
    import json
    from app.reports import RomaniaSnapshot
    monkeypatch.setattr(RomaniaSnapshot, "_expires", 0)
    monkeypatch.setattr(RomaniaSnapshot, "_hosts", ())
    monkeypatch.setattr(RomaniaSnapshot, "checked", None)
    data = {"publisher": "SafeBet.ai", "source": "https://onjn.gov.ro/list",
            "checked": "2025-01-03", "rows": [{"address": f"testbrand-{i}.test"} for i in range(110)]}
    with patch("app.reports.download", new_callable=AsyncMock, return_value=json.dumps(data).encode()):
        rows, state = asyncio.run(RomaniaSnapshot().fetch("testbrand", {}))
    assert state["snapshot"] == "2025-01-03" and state["hosts_checked"] == 110
    assert source_signals(rows[0].payload)[0].weight == 0


def test_phishtank_redirect_stays_on_approved_cdn():
    from app.reports import download, PhishTank
    def simulate(destination):
        def respond(request):
            if request.url.host == "data.phishtank.com":
                return httpx.Response(302, headers={"Location": destination})
            assert request.url.host == "cdn.phishtank.com"
            return httpx.Response(200, content=b"feed")
        client = httpx.AsyncClient(transport=httpx.MockTransport(respond))
        with patch("app.reports.httpx.AsyncClient", return_value=client):
            return asyncio.run(download(PhishTank.url, 10))
    assert simulate("https://cdn.phishtank.com/datadumps/verified_online.csv.bz2?temporary=1") == b"feed"
    with pytest.raises(ValueError):
        simulate("https://other.test/datadumps/verified_online.csv.bz2")


def test_brand_path_uses_own_host_and_redacts_raw_url():
    from app.connectors import brand_path
    assert brand_path("https://news.test/a/te%73tbrand-bonus?private", "testbrand") == "news.test"
    for path in ("/?to=testbrand", "/#testbrand", "/anothertestbrand", "/https%3A%2F%2Ftestbrand.test"):
        assert not brand_path("https://news.test" + path, "testbrand")
    rows = [{"task": {"uuid": "scan", "url": "https://news.test/testbrand?secret"},
             "page": {"url": "https://other.test/", "domain": "other.test"}}]
    with patch("app.connectors.httpx.AsyncClient.get", new_callable=AsyncMock,
               return_value=response({"results": rows})):
        results, checkpoint = asyncio.run(URLScanConnector().fetch("testbrand", {}))
        assert not asyncio.run(URLScanConnector().fetch("testbrand", checkpoint))[0]
    assert [r.domain for r in results] == ["news.test"]
    assert results[0].payload["path_brand"] == "testbrand" and "secret" not in repr(results)


def test_ct_outage_history_stays_pending_until_expired_names_replayed():
    connector = CertificateTransparencyConnector(extended=True)
    connector.interval = 900
    missed = {"name_value": "testbrand-bonus.test", "not_after": "2021-02-01T00:00:00"}
    known = {"name_value": "testbrand.test"}
    initial = {"failed_since": "2020-01-01T00:00:00+00:00",
               "searches": {"keyword": {"gap_since": "2022-01-01T00:00:00+00:00"}}}
    outage = httpx.Response(502, request=httpx.Request("GET", "https://provider.test"))
    with patch("app.connectors.httpx.AsyncClient.get", new_callable=AsyncMock,
               side_effect=[outage, response([known]), response([known]),
                            response([known, missed])]) as fetch, patch("app.connectors.asyncio.sleep"):
        rows, partial = asyncio.run(connector.fetch("testbrand", initial))
        assert [x.domain for x in rows] == ["testbrand.test"]
        assert "history pending" in partial["warning"]
        assert partial["searches"]["keyword"]["gap_since"] == initial["failed_since"]
        rows, recovered = asyncio.run(connector.fetch("testbrand", partial))
        assert [x.domain for x in rows] == ["testbrand-bonus.test"]
        assert "warning" not in recovered and fetch.await_count == 4
        assert fetch.call_args.kwargs["params"] == {"q": "%testbrand%", "output": "json"}


def test_ct_long_downtime_and_malformed_history_do_not_lose_good_search():
    connector = CertificateTransparencyConnector(extended=True)
    connector.interval = 900
    state = {"last_poll": "2020-01-01T00:00:00+00:00"}
    bad = response([{"name_value": "testbrand.test", "not_after": "invalid"}])
    good = response([{"name_value": "testbrand.test", "not_after": "2021-01-01"}])
    with patch("app.connectors.httpx.AsyncClient.get", new_callable=AsyncMock,
               side_effect=[bad, bad, good]) as fetch, patch("app.connectors.asyncio.sleep"):
        rows, partial = asyncio.run(connector.fetch("testbrand", state))
        assert "exclude" not in fetch.call_args_list[0].kwargs["params"]
        assert [x.domain for x in rows] == ["testbrand.test"]
        assert "keyword ValueError" in partial["warning"]


def test_ct_empty_keyword_keeps_gap_and_recovers_prefix_and_label():
    connector = CertificateTransparencyConnector(extended=True)
    gap = "2020-01-01T00:00:00+00:00"
    prefix = {"name_value": "testbrand-login.test", "not_after": "2021-01-01"}
    label = {"name_value": "testbrand.test"}
    missed = {"name_value": "verify-testbrand.test", "not_after": "2021-01-01"}
    with patch("app.connectors.httpx.AsyncClient.get", new_callable=AsyncMock,
               side_effect=[response([]), response([]), response([prefix]), response([label]),
                            response([prefix, missed]), response([label])]) as fetch, patch("app.connectors.asyncio.sleep"):
        rows, partial = asyncio.run(connector.fetch("testbrand", {"failed_since": gap}))
        assert [x.domain for x in rows] == ["testbrand-login.test", "testbrand.test"]
        assert fetch.call_args_list[2].kwargs["params"] == {"q": "testbrand%", "output": "json"}
        assert "prefix fallback only" in partial["warning"]
        assert partial["searches"]["keyword"]["gap_since"] == gap
        assert not partial["searches"]["keyword"]["history"]
        assert "gap_since" not in partial["searches"]["brand label"]
        rows, complete = asyncio.run(connector.fetch("testbrand", partial))
        assert [x.domain for x in rows] == ["verify-testbrand.test"]
        assert "warning" not in complete and complete["searches"]["keyword"]["history"]


def test_ct_empty_history_active_fallback_and_empty_label_never_clear_gap():
    connector = CertificateTransparencyConnector(extended=True)
    gap = "2020-01-01T00:00:00+00:00"
    active = response([{"name_value": "testbrand.test"}])
    with patch("app.connectors.httpx.AsyncClient.get", new_callable=AsyncMock,
               side_effect=[response([]), active, response([]), response([])]), patch("app.connectors.asyncio.sleep"):
        rows, state = asyncio.run(connector.fetch("testbrand", {"failed_since": gap}))
        assert [r.domain for r in rows] == ["testbrand.test"]
        assert "history pending" in state["warning"] and "coverage unverified" in state["warning"]
        assert all(s["gap_since"] == gap for s in state["searches"].values())


def test_ct_empty_active_search_checks_history_and_preserves_known_names():
    connector = CertificateTransparencyConnector()
    known = {"name_value": "testbrand.test"}
    with patch("app.connectors.httpx.AsyncClient.get", new_callable=AsyncMock,
               side_effect=[response([]), response([known]), response([]), response([]), response([])]) as get, \
            patch("app.connectors.asyncio.sleep"):
        rows, state = asyncio.run(connector.fetch("testbrand", {}))
        assert "exclude" not in get.call_args_list[1].kwargs["params"]
        assert len(rows) == 1 and "warning" not in state
        rows, pending = asyncio.run(connector.fetch("testbrand", state))
        assert not rows and pending["seen"] == state["seen"]
        assert pending["searches"]["keyword"]["gap_since"] == state["last_poll"]
        assert "coverage unverified" in pending["warning"]


@pytest.mark.parametrize("status", [502, 429])
def test_ct_empty_then_gateway_error_tries_prefix_but_respects_rate_limit(status):
    connector = CertificateTransparencyConnector()
    error = httpx.Response(status, request=httpx.Request("GET", "https://provider.test"))
    rows = response([{"name_value": "testbrand-login.test"}])
    with patch("app.connectors.httpx.AsyncClient.get", new_callable=AsyncMock,
               side_effect=[response([]), error, rows]) as get, patch("app.connectors.asyncio.sleep"):
        if status == 429:
            with pytest.raises(httpx.HTTPStatusError):
                asyncio.run(connector.fetch("testbrand", {}))
            assert get.await_count == 2
        else:
            matches, state = asyncio.run(connector.fetch("testbrand", {}))
            assert get.call_args.kwargs["params"]["q"] == "testbrand%"
            assert len(matches) == 1 and "prefix fallback only" in state["warning"]


@pytest.mark.parametrize("code", [404, 502, 504])
def test_ct_gateway_prefix_is_partial_and_history_replays(code):
    connector = CertificateTransparencyConnector(extended=True)
    connector.interval = 900
    error = httpx.Response(code, request=httpx.Request("GET", "https://provider.test"))
    prefix = {"name_value": "testbrand-login.test"}
    missed = {"name_value": "verify-testbrand.test", "not_after": "2021-01-01"}
    gap = "2020-01-01T00:00:00+00:00"
    with patch("app.connectors.httpx.AsyncClient.get", side_effect=[
            error, error, response([prefix]), response([prefix]), response([prefix, missed])]) as get, \
            patch("app.connectors.asyncio.sleep"):
        rows, partial = asyncio.run(connector.fetch("testbrand", {"failed_since": gap}))
        assert [x.domain for x in rows] == ["testbrand-login.test"]
        assert get.call_args_list[2].kwargs["params"]["q"] == "testbrand%"
        assert f"HTTP {code}, prefix fallback only" in partial["warning"]
        assert partial["searches"]["keyword"]["gap_since"] == gap
        rows, complete = asyncio.run(connector.fetch("testbrand", partial))
        assert [x.domain for x in rows] == ["verify-testbrand.test"]
        assert "warning" not in complete and get.await_count == 5


def test_ct_shared_cooldown_respects_retry_after():
    connector = CertificateTransparencyConnector(extended=True)
    connector.interval = 900
    limited = httpx.Response(429, headers={"Retry-After": "600"},
                             request=httpx.Request("GET", "https://provider.test"))
    good = response([{"name_value": "second.test"}])
    with patch("app.connectors.httpx.AsyncClient.get", side_effect=[limited, good, good]) as get, \
            patch("app.connectors.asyncio.sleep") as sleep:
        with pytest.raises(httpx.HTTPStatusError):
            asyncio.run(connector.fetch("first", {}))
        assert get.await_count == 1
        rows, _ = asyncio.run(connector.fetch("second", {}))
        assert len(rows) == 1 and 590 < sleep.call_args.args[0] <= 600


def test_ct_pre_gap_archive_cannot_close_history_gap():
    connector = CertificateTransparencyConnector()
    gap = "2024-01-01T00:00:00+00:00"
    stale = response([{"name_value": "testbrand.test", "not_after": "2020-12-19T12:00:00"}])
    current = response([{"name_value": "new-testbrand.test", "not_after": "2030-01-01"}])
    with patch("app.connectors.httpx.AsyncClient.get", side_effect=[stale, current, current]) as get, \
            patch("app.connectors.asyncio.sleep"):
        rows, partial = asyncio.run(connector.fetch("testbrand", {"failed_since": gap}))
        assert [x.domain for x in rows] == ["new-testbrand.test"]
        assert "exclude" in get.call_args.kwargs["params"]
        assert partial["searches"]["keyword"]["gap_since"] == gap
        assert "history pending" in partial["warning"]
        rows, complete = asyncio.run(connector.fetch("testbrand", partial))
        assert not rows and "warning" not in complete


def test_urlscan_category_is_landing_only():
    rows = [{"task": {"uuid": "scan", "url": "https://testbrand-login.test/"},
             "page": {"domain": "testbrand-other.test", "title": "Domain is parked", "status": 200}}]
    with patch("app.connectors.httpx.AsyncClient.get", return_value=response({"results": rows})):
        results, _ = asyncio.run(URLScanConnector().fetch("testbrand", {}))
    labels = {row.domain: row.payload.get("page_category") for row in results}
    assert labels == {"testbrand-login.test": None, "testbrand-other.test": "Parked / for sale"}


@pytest.mark.parametrize("title, status, expected", [
    ("The domain example.test is for sale", 200, "Parked / for sale"),
    ("Example.test - This website is for sale!", 200, "Parked / for sale"),
    ("example.test is parked free, courtesy of a registrar", 200, "Parked / for sale"),
    ("Example.test | Clothing for sale", 200, "Other page"),
    ("Cars parked at the airport", 200, "Other page"),
    ("Just a moment...", 200, "Blocked / challenge"),
    ("Something went wrong", 503, "Unavailable"),
    ("Domain is for sale", 403, "Blocked / challenge"),
    ("", None, "Unknown"),
])
def test_saved_page_type(title, status, expected):
    from app.page_categories import classify_page
    assert classify_page(title, status) == expected


def test_history_exact_pages_and_dates():
    from app.page_history import search, batch
    def report(domain, title, stamp):
        return {"page": {"domain": domain, "title": title}, "task": {"time": stamp}}
    data = {"results": [
        report("www.one.test", "Login", "2026-08-03T12:00:00Z"),
        report("ONE.TEST", "Domain parked", "2026-08-02T12:00:00Z"),
        report("one.test", "Login", "2026-08-01T12:00:00Z"),
        report("two.test", "Account login", "invalid"),
    ], "has_more": False, "search_date_limit_days": 30}
    client = AsyncMock()
    client.get.return_value = response(data)
    matches, more, wait, days = asyncio.run(search(client, ["one.test", "two.test"]))
    assert matches == {"one.test": {"category": "Parked / for sale", "time": "2026-08-02T12:00:00+00:00"}}
    assert (more, wait, days) == (False, 0, 30)
    assert batch(["localhost", "one.test", "bad.test OR *", "127.0.0.1"]) == ["one.test"]


@pytest.mark.parametrize("mode, expected", [
    ("ok", "Parked / for sale"), ("wrong_date", None), ("redirect", None),
    ("missing", None), ("archived_error", "Unavailable"), ("bad_host", None),
])
def test_wayback_replay(monkeypatch, mode, expected):
    import httpx
    from app import wayback
    monkeypatch.setattr(wayback.asyncio, "sleep", AsyncMock())
    def respond(request):
        assert request.url.host == "web.archive.org"
        if request.url.path.startswith("/cdx/"):
            rows = [wayback.FIELDS,
                    ["20240102000000", "https://www.one.test/", "200", "text/html"],
                    ["20240103000000", "https://one.test/a", "200", "text/html"],
                    ["20240104000000", "https://one.test/", "301", "text/html"]]
            if mode != "bad_host":
                rows.append(["20240101000000", "https://one.test/",
                             "404" if mode == "archived_error" else "200", "text/html"])
            return httpx.Response(200, json=rows)
        assert request.url.path == "/web/20240101000000id_/https://one.test/"
        if mode == "redirect":
            return httpx.Response(302, headers={"Location": "https://one.test/"})
        if mode == "missing":
            return httpx.Response(404)
        return httpx.Response(200, headers={"Content-Type": "text/html",
            "Memento-Datetime": "Tue, 02 Jan 2024 00:00:00 GMT" if mode == "wrong_date"
                                else "Mon, 01 Jan 2024 00:00:00 GMT"},
            text="<title>Domain for sale</title><script>fake()</script>")
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond), follow_redirects=True) as client:
            return await wayback.lookup(client, "one.test")
    result = asyncio.run(run())
    assert (result and result["category"]) == expected
