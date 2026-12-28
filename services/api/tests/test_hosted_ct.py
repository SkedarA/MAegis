import asyncio
from unittest.mock import patch

import httpx
import pytest

from app.hosted_ct import HostedCT


def page(host, names, cursor=None):
    return {"apex": host, "sort": "name", "names": [
        {"name": name, "first_seen": day} for name, day in names
    ], "count": len(names), "next": cursor, "has_more": cursor is not None}


def response(data=None, code=200):
    return httpx.Response(code, json=data, request=httpx.Request("GET", "https://provider.test"))


def test_partial_results_cursor_retry_and_deduplication():
    source = HostedCT()
    source.platforms = ("pages.dev", "web.app", "github.io")
    first = page("pages.dev", [("*.brand.pages.dev", "2026-04-04"),
                               ("brand.pages.dev", "2025-01-01")], "brand")
    second = page("pages.dev", [("brand-login.pages.dev", "2026-01-01")])
    responses = [response(first), response(page("web.app", [])), response(code=502),
                 response(second), response(page("github.io", []))]
    with patch("httpx.AsyncClient.get", side_effect=responses) as get, patch("asyncio.sleep"):
        rows, partial = asyncio.run(source.fetch("brand", {}))
        assert [x.domain for x in rows] == ["brand.pages.dev"]
        assert rows[0].payload["observed_at"] == "2025-01-01"
        assert "github.io HTTP 502" in partial["warning"]
        assert "more pages" in partial["warning"]
        rows, done = asyncio.run(source.fetch("brand", partial))
        assert get.call_args_list[3].kwargs["params"]["after"] == "brand"
        assert [x.domain for x in rows] == ["brand-login.pages.dev"]
        assert "warning" not in done and get.await_count == 5
        assert not asyncio.run(source.fetch("brand", done))[0]
        assert get.await_count == 5


def test_rate_limit_stops_and_does_not_claim_success():
    with patch("httpx.AsyncClient.get", return_value=response(code=429)) as get:
        with pytest.raises(ValueError, match="429"):
            asyncio.run(HostedCT().fetch("brand", {}))
        assert get.await_count == 1


@pytest.mark.parametrize("name", ["brand.pages.dev.other.test", "other.pages.dev"])
def test_scope_and_cursor_validation(name):
    with pytest.raises(ValueError):
        HostedCT.parse_page(page("pages.dev", [(name, "2026-01-01")]), "pages.dev", "brand", None)
    with pytest.raises(ValueError):
        HostedCT.parse_page(page("pages.dev", [("brand.pages.dev", "2026-01-01")], "same"),
                            "pages.dev", "brand", "same")
