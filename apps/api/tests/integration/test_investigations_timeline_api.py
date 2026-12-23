from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from fastapi.testclient import TestClient

from app.domain.quota.service import get_quota_store
from app.main import app


def _row(ioc, *, hours_ago=1, severity="low", score=18, ioc_type="ipv4"):
    return {
        "normalized_ioc": ioc,
        "ioc_type": ioc_type,
        "risk_score": score,
        "severity": severity,
        "created_at": (datetime.now(UTC) - timedelta(hours=hours_ago)).isoformat(),
    }


def _stub_store(rows, captured):
    def history_for_ioc(user, normalized_ioc, limit):
        captured["normalized"] = normalized_ioc
        captured["limit"] = limit
        return [row for row in rows if row["normalized_ioc"] == normalized_ioc][:limit]

    return SimpleNamespace(history_for_ioc=history_for_ioc)


def test_timeline_endpoint_cache_headers() -> None:
    # Direct route call (no HTTP): the suite shares one anon rate-limit
    # bucket in a single CI process - extra GETs here previously tipped
    # an unrelated watchlist test into 429s.
    import asyncio

    from fastapi import Response

    from app.core.config import Settings
    from app.core.security import CurrentUser
    from app.api.v1.routes.investigations import ioc_timeline

    user = CurrentUser(user_id="u1", org_id="o1")

    async def _call(rows):
        resp = Response()
        captured: dict = {}
        payload = await ioc_timeline(
            response=resp,
            ioc="evil.example",
            user=user,
            settings=Settings(),
            store=_stub_store(rows, captured),
            limit=20,
        )
        return resp, payload

    fresh_resp, _ = asyncio.run(
        _call([_row("evil.example", hours_ago=1, severity="low", score=10, ioc_type="domain")])
    )
    stale_resp, _ = asyncio.run(
        _call([_row("evil.example", hours_ago=200, severity="low", score=10, ioc_type="domain")])
    )

    for resp in (fresh_resp, stale_resp):
        assert resp.headers["Cache-Control"] == "private, max-age=60"
        assert resp.headers["Vary"] == "Authorization"
    assert fresh_resp.headers["X-HuntDeck-Timeline-Stale"] == "false"
    assert stale_resp.headers["X-HuntDeck-Timeline-Stale"] == "true"


def test_timeline_endpoint_returns_chronological_drift_with_freshness() -> None:
    rows = [
        _row("evil.example", hours_ago=1, severity="critical", score=95, ioc_type="domain"),
        _row("evil.example", hours_ago=50, severity="low", score=18, ioc_type="domain"),
        _row("other.example", hours_ago=2, ioc_type="domain"),
    ]
    captured: dict = {}
    app.dependency_overrides[get_quota_store] = lambda: _stub_store(rows, captured)
    try:
        response = TestClient(app).get("/api/v1/investigations/timeline?ioc=evil.example")
    finally:
        app.dependency_overrides.pop(get_quota_store, None)

    assert response.status_code == 200
    payload = response.json()
    assert payload["ioc"] == "evil.example"
    assert payload["investigations"] == 2
    assert [p["severity"] for p in payload["points"]] == ["low", "critical"]
    assert payload["drift"] == "escalated"
    assert payload["score_delta"] == 77
    assert payload["stale"] is False
    assert payload["freshness_ttl_hours"] == 72
    assert captured["normalized"] == "evil.example"


def test_timeline_endpoint_rejects_malformed_ioc_without_quota() -> None:
    captured: dict = {}
    app.dependency_overrides[get_quota_store] = lambda: _stub_store([], captured)
    try:
        response = TestClient(app).get("/api/v1/investigations/timeline?ioc=not an ioc")
    finally:
        app.dependency_overrides.pop(get_quota_store, None)

    assert response.status_code == 422
    assert captured == {}


def test_timeline_endpoint_validates_limit_and_handles_empty_history() -> None:
    app.dependency_overrides[get_quota_store] = lambda: _stub_store([], {})
    try:
        client = TestClient(app)
        assert client.get("/api/v1/investigations/timeline?ioc=8.8.8.8&limit=0").status_code == 422
        assert (
            client.get("/api/v1/investigations/timeline?ioc=8.8.8.8&limit=101").status_code == 422
        )
        response = client.get("/api/v1/investigations/timeline?ioc=8.8.8.8")
    finally:
        app.dependency_overrides.pop(get_quota_store, None)

    assert response.status_code == 200
    assert response.json()["investigations"] == 0
    assert response.json()["points"] == []
