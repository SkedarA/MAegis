import asyncio
import hashlib
from datetime import date
from unittest.mock import AsyncMock, patch

import duckdb
import httpx
import pytest

from app.daily_ct import DailyCT, download_snapshot, available_days


def files(*days):
    return [{"rfilename": f"data/2026/12/{day:02d}.parquet"} for day in days]


def test_daily_ct_catches_up_in_order():
    today = date(2026, 12, 17)
    assert available_days(files(16, 15, 17), today) == [date(2026, 12, 15), date(2026, 12, 16)]
    with pytest.raises(ValueError, match="stale"):
        available_days(files(13), today)


def test_daily_missing_day_repaired_after_restart_without_rewinding():
    days = [date(2026, 12, d) for d in (14, 16)]
    state = {"target": "testbrand", "first_due": "2026-12-14"}

    def cycle(checkpoint):
        source = DailyCT()
        source.files = []
        with source.cache, patch("app.daily_ct.available_days", return_value=days), \
                patch("app.daily_ct.download_snapshot", new_callable=AsyncMock), \
                patch("app.daily_ct.scan_snapshot", return_value=(1, ["testbrand.test"])):
            rows, result = asyncio.run(source.fetch("testbrand", checkpoint))
            return [r.payload["dataset_at"] for r in rows], result

    dates, state = cycle(state)
    assert dates == ["2026-12-14"] and "Catching up" in state["warning"]
    dates, state = cycle(state)
    assert dates == ["2026-12-16"] and state["missing_days"] == ["2026-12-15"]
    dates, state = cycle(state)
    assert not dates and "2026-12-15" in state["warning"]
    days.insert(1, date(2026, 12, 15))
    dates, state = cycle(state)
    assert dates == ["2026-12-15"] and state["snapshot"] == "2026-12-16"
    assert not state.get("warning") and not cycle(state)[0]


def test_daily_ct_shared_snapshot_and_replay():
    source = DailyCT()
    source.files = files(16)
    day = date(2026, 12, 16)

    async def download(client, day, path):
        with duckdb.connect() as db:
            db.execute("""COPY (SELECT * FROM (VALUES ('*.Testbrand.test'), ('testbrand.test'),
                ('test-brand-login.test'), ('otherbrand.test'), ('other.test')) t(name)) TO ? (FORMAT PARQUET)""",
                       [str(path)])

    with source.cache, patch("app.daily_ct.available_days", return_value=[day]), \
            patch("app.daily_ct.download_snapshot", new_callable=AsyncMock, side_effect=download) as fetch:
        rows, state = asyncio.run(source.fetch("testbrand", {}))
        assert {x.domain for x in rows} == {"testbrand.test", "test-brand-login.test"}
        assert all(x.payload["dataset_at"] == "2026-12-16" and "phishing_report" not in x.payload for x in rows)
        assert state["hosts_checked"] == 5
        assert not asyncio.run(source.fetch("testbrand", state))[0]
        assert asyncio.run(source.fetch("otherbrand", state))[0][0].domain == "otherbrand.test"
        assert fetch.await_count == 1


@pytest.mark.parametrize("host", ["bad.test", "us.aws.cdn.hf.co"])
def test_daily_ct_rejects_bad_redirect_or_checksum(tmp_path, host):
    def respond(request):
        if request.url.host == "huggingface.co":
            return httpx.Response(302, headers={"location": "https://" + host + "/file",
                "x-linked-size": "4", "x-linked-etag": hashlib.sha256(b"data").hexdigest()})
        assert host.endswith(".cdn.hf.co")
        return httpx.Response(200, content=b"oops")

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
            await download_snapshot(client, date.today(), tmp_path / "test")
    with pytest.raises(ValueError, match="metadata|Incomplete"):
        asyncio.run(run())


def test_ct_digit_prefilter_matches_visual_substitutions_only():
    from app.reports import prefilter
    pattern = prefilter("metbet", visual_digits=True)
    assert pattern.search("m37837")
    assert pattern.search("mettbet")
    assert not pattern.search("1234567890")
