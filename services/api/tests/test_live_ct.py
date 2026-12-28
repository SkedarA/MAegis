import asyncio
import gzip
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from app.live_ct import LiveCT, tile_path, parse_names, read_limited, starting_index

NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)
STAMP = int(NOW.timestamp() * 1000)
TILE = b"\n".join(json.dumps({"Timestamp": STAMP, "DNS": ["*.testbrand-login.test", "Testbrand-login.test"],
                             "Subject": {"CommonName": "otherbrand.test"}}).encode() for _ in range(256))


def test_continue_from_sample_and_read_partial():
    assert tile_path(1234005) == "tile/names/x001/x234/005"
    state = {"brands": {"a": {"logs": {"sycamore": {"tile": 2, "shard": "2027h1"}}}}}
    assert starting_index(state, "sycamore/2027h1", 990) == 768
    assert starting_index(state, "willow/2027h2", 990) == 512
    connector = LiveCT("sycamore/2027h1")
    partial = b"\n".join(TILE.splitlines()[:3])
    with patch("app.live_ct.read_limited", new_callable=AsyncMock, side_effect=[
            (b"log.sycamore.ct.letsencrypt.org/2027h1\n771\nhash", 2800),
            (TILE, 6200), (partial, 99)]) as fetch:
        size = asyncio.run(connector.head(None))
        end, latest = asyncio.run(connector.read_range(None, 766, size, NOW, asyncio.Semaphore(3)))
        assert end == 771 and latest == NOW.isoformat()
        assert fetch.call_args_list[1].args[1].endswith("tile/names/002")
        assert fetch.call_args_list[2].args[1].endswith("tile/names/003.p/3")
        rows = list(connector.matches(connector.hosts_seen, "testbrand"))
        assert [x.domain for x in rows] == ["testbrand-login.test"]
        assert rows[0].payload["ct_tile"] == 3 and "phishing_report" not in rows[0].payload
        assert asyncio.run(connector.read_range(None, end, size, NOW, asyncio.Semaphore(3))) == (end, None)
        assert fetch.await_count == 3


def test_partial_replaced_and_skip_previously_committed_entries():
    source = LiveCT("willow/2027h1")
    request = httpx.Request("GET", "https://provider.test")
    failure = httpx.HTTPStatusError("missing", request=request, response=httpx.Response(404, request=request))
    lines = TILE.splitlines()
    lines[1] = json.dumps({"Timestamp": STAMP, "DNS": ["new.test"]}).encode()
    with patch("app.live_ct.read_limited", side_effect=[failure, (b"\n".join(lines), 123)]):
        end, _ = asyncio.run(source.read_range(None, 1, 2, NOW, asyncio.Semaphore(3)))
        assert end == 2 and list(source.hosts_seen) == ["new.test"]


def test_allow_historical_but_reject_truncated_and_oversized():
    assert parse_names(TILE, NOW + timedelta(days=10))[0]
    with pytest.raises(ValueError, match="Incomplete"):
        parse_names(TILE.splitlines()[0], NOW)

    async def read(limit):
        def respond(request):
            return httpx.Response(200, headers={"content-encoding": "gzip"},
                                  stream=httpx.ByteStream(gzip.compress(TILE)))
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
            return await read_limited(client, "https://provider.test", limit)

    assert asyncio.run(read(24576))[0] == TILE
    with pytest.raises(ValueError, match="limit"):
        asyncio.run(read(5))


def test_missing_tile_cannot_be_skipped():
    with patch("app.live_ct.read_limited", side_effect=[(TILE, 1), httpx.ReadTimeout("timeout"), (TILE, 1)]):
        with pytest.raises(httpx.ReadTimeout):
            asyncio.run(LiveCT("willow/2027h1").read_range(None, 0, 768, NOW, asyncio.Semaphore(3)))
