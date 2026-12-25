import httpx

from app.agents.mcp.cisa_kev import BASE_URL, CisaKevMcpClient
from app.domain.ioc.parser import parse_ioc

_KEV_ENTRY = {
    "cveID": "CVE-2021-44228",
    "vendorProject": "Apache",
    "product": "Log4j2",
    "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
    "dateAdded": "2021-12-10",
    "dueDate": "2021-12-24",
    "requiredAction": "Apply updates per vendor instructions.",
    "knownRansomwareCampaignUse": "Known",
    "ransomwareUse": "Known",
}


def build_client(handler, calls: list | None = None) -> CisaKevMcpClient:
    def counting_handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(str(request.url))
        return handler(request)

    transport = httpx.MockTransport(counting_handler)
    return CisaKevMcpClient(
        client=httpx.AsyncClient(transport=transport, base_url=BASE_URL),
    )


async def test_kev_listed_with_ransomware_is_critical() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("known_exploited_vulnerabilities.json")
        return httpx.Response(200, json={"vulnerabilities": [_KEV_ENTRY]})

    obs = await build_client(handler).query(parse_ioc("CVE-2021-44228"))
    assert obs.raw["in_kev"] is True
    assert obs.raw["product"] == "Log4j2"
    assert obs.reputation["score"] == 90
    assert obs.reputation["verdict"] == "malicious"
    assert "kev:ransomware" in obs.reputation["tags"]


async def test_kev_listed_without_ransomware_is_high() -> None:
    entry = {**_KEV_ENTRY, "ransomwareUse": "Unknown"}

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"vulnerabilities": [entry]})

    obs = await build_client(handler).query(parse_ioc("CVE-2021-44228"))
    assert obs.raw["in_kev"] is True
    assert obs.reputation["score"] == 75
    assert obs.reputation["verdict"] == "suspicious"
    assert "kev:no-ransomware" in obs.reputation["tags"]


async def test_not_in_kev_is_score_zero_not_a_safety_claim() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"vulnerabilities": [_KEV_ENTRY]})

    obs = await build_client(handler).query(parse_ioc("CVE-2099-0001"))
    assert obs.raw["in_kev"] is False
    assert obs.reputation["score"] == 0
    assert "kev:not-listed" in obs.reputation["tags"]


async def test_catalog_is_cached_for_the_ttl() -> None:
    calls: list[str] = []

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"vulnerabilities": [_KEV_ENTRY]})

    client = build_client(handler, calls)
    await client.query(parse_ioc("CVE-2021-44228"))
    await client.query(parse_ioc("CVE-2021-44228"))
    assert len(calls) == 1, calls


async def test_failed_refresh_falls_back_to_cached_catalog() -> None:
    state = {"fail": False}

    def handler(_: httpx.Request) -> httpx.Response:
        if state["fail"]:
            return httpx.Response(500, text="boom")
        return httpx.Response(200, json={"vulnerabilities": [_KEV_ENTRY]})

    client = build_client(handler)
    await client.query(parse_ioc("CVE-2021-44228"))
    state["fail"] = True
    obs = await client.query(parse_ioc("CVE-2021-44228"))
    # Stale KEV still answers the question; no error, no false "not listed".
    assert obs.raw["in_kev"] is True


async def test_unreachable_without_cache_is_structured_error() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="unavailable")

    obs = await build_client(handler).query(parse_ioc("CVE-2021-44228"))
    assert obs.raw["error"] == "cisa_kev_unreachable"


async def test_html_error_page_is_structured_error() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"<html>blocked by proxy</html>")

    obs = await build_client(handler).query(parse_ioc("CVE-2021-44228"))
    assert obs.raw["error"] == "cisa_kev_unreachable"


async def test_unsupported_type_is_error_and_never_fetches() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        raise AssertionError("should not be called")

    obs = await build_client(handler).query(parse_ioc("8.8.8.8"))
    assert obs.raw["error"] == "cisa_kev_unsupported_ioc"
