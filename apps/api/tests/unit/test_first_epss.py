import httpx

from app.agents.mcp.first_epss import BASE_URL, FirstEpssMcpClient
from app.domain.ioc.parser import parse_ioc


def build_client(handler, calls: list | None = None) -> FirstEpssMcpClient:
    def counting_handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(str(request.url))
        return handler(request)

    transport = httpx.MockTransport(counting_handler)
    return FirstEpssMcpClient(
        client=httpx.AsyncClient(transport=transport, base_url=BASE_URL),
    )


def epss_response(epss: str, percentile: str = "0.99981") -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "status": "OK",
            "statuscode": 200,
            "data": [
                {
                    "cve": "CVE-2021-44228",
                    "epss": epss,
                    "percentile": percentile,
                    "date": "2026-12-24",
                }
            ],
        },
    )


async def test_high_epss_maps_to_score_and_band() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/data/v1/epss")
        assert request.url.params.get("cve") == "CVE-2021-44228"
        return epss_response("0.97505")

    obs = await build_client(handler).query(parse_ioc("CVE-2021-44228"))
    assert obs.raw["epss"] == "0.97505"
    assert obs.raw["percentile"] == "0.99981"
    assert obs.reputation["score"] == 98  # 0.97505 * 100 rounds to 98
    assert "epss:exploitation-likely" in obs.reputation["tags"]


async def test_epss_bands_map_to_expected_tags() -> None:
    cases = [
        ("0.23", 23, "epss:exploitation-possible"),
        ("0.049", 5, "epss:exploitation-unlikely"),
        ("0", 0, "epss:score-zero"),
    ]
    for epss_value, score, tag in cases:

        def handler(_: httpx.Request, value: str = epss_value) -> httpx.Response:
            return epss_response(value)

        obs = await build_client(handler).query(parse_ioc("CVE-2021-44228"))
        assert obs.reputation["score"] == score, epss_value
        assert tag in obs.reputation["tags"], epss_value


async def test_missing_row_is_no_data_not_a_safety_claim() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "OK", "statuscode": 200, "data": []})

    obs = await build_client(handler).query(parse_ioc("CVE-2099-0001"))
    assert obs.raw["epss"] is None
    assert obs.reputation["score"] == 0
    assert "epss:no-data" in obs.reputation["tags"]


async def test_score_is_cached_per_cve_for_the_ttl() -> None:
    calls: list[str] = []

    def handler(_: httpx.Request) -> httpx.Response:
        return epss_response("0.5")

    client = build_client(handler, calls)
    await client.query(parse_ioc("CVE-2021-44228"))
    await client.query(parse_ioc("CVE-2021-44228"))
    assert len(calls) == 1, calls
    # A different CVE is a different cache key.
    await client.query(parse_ioc("CVE-2099-0001"))
    assert len(calls) == 2, calls


async def test_failed_refresh_falls_back_to_cached_score() -> None:
    state = {"fail": False}

    def handler(_: httpx.Request) -> httpx.Response:
        if state["fail"]:
            return httpx.Response(500, text="boom")
        return epss_response("0.42")

    client = build_client(handler)
    await client.query(parse_ioc("CVE-2021-44228"))
    state["fail"] = True
    client._ttl = 0.0  # force the refresh path on the second query
    obs = await client.query(parse_ioc("CVE-2021-44228"))
    # Stale EPSS still ranks the queue; no error, no false score 0.
    assert obs.reputation["score"] == 42
    assert "epss:stale-cache" in obs.reputation["tags"]


async def test_unreachable_without_cache_is_structured_error() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="unavailable")

    obs = await build_client(handler).query(parse_ioc("CVE-2021-44228"))
    assert obs.raw["error"] == "first_epss_unreachable"


async def test_html_error_page_is_structured_error() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"<html>blocked by proxy</html>")

    obs = await build_client(handler).query(parse_ioc("CVE-2021-44228"))
    assert obs.raw["error"] == "first_epss_unreachable"


async def test_malformed_probability_is_structured_error() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return epss_response("not-a-number")

    obs = await build_client(handler).query(parse_ioc("CVE-2021-44228"))
    assert obs.raw["error"] == "first_epss_malformed"


async def test_unsupported_type_is_error_and_never_fetches() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        raise AssertionError("should not be called")

    obs = await build_client(handler).query(parse_ioc("8.8.8.8"))
    assert obs.raw["error"] == "first_epss_unsupported_ioc"
