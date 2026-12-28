import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest

from app import market_sources as sources


def test_candidates_are_local_bounded_and_normalized():
    assert sources.candidates("Vela Bet", "RO")[:4] == [
        "velabet.ro", "velabet.com.ro", "velabet.com", "velabet.net"]
    assert "vela-bet.co.uk" in sources.candidates("Vela Bet", "GB")
    assert sources.candidates("Superbet", "GLOBAL") == ["superbet.com", "superbet.net"]
    assert len(sources.candidates("A " * 63, "GB")) == 4


@pytest.mark.parametrize("status,body,mime,dns,expected", [
    (200, b'{"ldhName":"SAMPLE.COM"}', "application/json", 3, "Registered"),
    (200, b'{"ldhName":"wrong.com"}', "application/json", 3, "Unverified"),
    (404, b'{"errorCode":404}', "application/rdap+json", 3, "Possibly available"),
    (404, b"", "application/rdap+json", 3, "Possibly available"),
    (404, b"", "application/rdap+json", 0, "DNS active"),
    (404, b"", "text/html", 3, "Unverified"),
    (429, b"", "application/json", 3, "Unverified"),
    (503, b"", "application/json", 2, "Unverified"),
])
def test_domain_evidence(status, body, mime, dns, expected):
    def respond(req):
        if req.url.host == "dns.google":
            return httpx.Response(200, json={"Status": dns, "Answer": [{"name": "sample.com.", "type": 2}]})
        assert req.url.host == "registry.test"
        return httpx.Response(status, content=body, headers={"content-type": mime})

    async def check():
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
            result = await sources.domain_check(client, "sample.com", "https://registry.test/")
            assert result[0] == expected
    asyncio.run(check())


def test_euipo_office_scope_status_and_classes():
    def respond(req):
        if req.method == "POST":
            assert req.url.host == "euipo.europa.eu"
            return httpx.Response(200, json={"access_token": "fixture"})
        assert req.headers["authorization"] == "Bearer fixture"
        assert "registrationOffice==EM or registrationOffice==RO" in req.url.params["query"]
        assert "secret" not in str(req.url)
        return httpx.Response(200, json={"trademarks": [{
            "wordMarkSpecification": {"verbalElement": "Sample"}, "registrationOffice": "RO",
            "status": "REGISTERED", "applicationNumber": "123", "niceClasses": [41]}]})

    async def check():
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
            with patch.object(sources, "get_settings", return_value=SimpleNamespace(
                    euipo_client_id="fixture", euipo_client_secret="secret")):
                assert await sources.trademarks(client, "Sample", "GB") == "manual"
                result = await sources.trademarks(client, "Sample", "RO")
                assert result[0]["classes"] == [41] and result[0]["status"] == "REGISTERED"
    asyncio.run(check())
