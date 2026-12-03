import json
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
        "result_json": json.dumps(
            {"mappings": {"mitre_attack": [{"id": "T1595", "name": "Active Scanning"}]}}
        ),
    }


def _stub_store(rows):
    return SimpleNamespace(
        recent_investigations=lambda *args, **kwargs: rows,
    )


def test_trending_endpoint_returns_ranked_trends_with_freshness() -> None:
    rows = [
        _row("8.8.8.8", hours_ago=5),
        _row("8.8.8.8", hours_ago=4),
        _row("evil.example", hours_ago=100, severity="high", score=82, ioc_type="domain"),
    ]
    app.dependency_overrides[get_quota_store] = lambda: _stub_store(rows)
    try:
        response = TestClient(app).get("/api/v1/investigations/trending?days=7&limit=10")
    finally:
        app.dependency_overrides.pop(get_quota_store, None)

    assert response.status_code == 200
    payload = response.json()
    assert payload["window_days"] == 7
    assert payload["total_in_window"] == 3
    assert payload["freshness_ttl_hours"] == 72
    assert [item["ioc"] for item in payload["trends"]] == ["8.8.8.8", "evil.example"]
    stale = next(item for item in payload["trends"] if item["ioc"] == "evil.example")
    assert stale["stale"] is True
    assert "re-investigate" in stale["revalidate_hint"]
    assert payload["rising_techniques"][0]["id"] == "T1595"
    assert set(payload["severity_momentum"]) == {
        "recent_high_critical",
        "previous_high_critical",
        "delta",
    }


def test_trending_endpoint_validates_window_params() -> None:
    app.dependency_overrides[get_quota_store] = lambda: _stub_store([])
    try:
        client = TestClient(app)
        assert client.get("/api/v1/investigations/trending?days=0").status_code == 422
        assert client.get("/api/v1/investigations/trending?days=91").status_code == 422
        assert client.get("/api/v1/investigations/trending?limit=0").status_code == 422
        assert client.get("/api/v1/investigations/trending?limit=51").status_code == 422
    finally:
        app.dependency_overrides.pop(get_quota_store, None)


def test_trending_endpoint_empty_history_returns_empty_contract() -> None:
    app.dependency_overrides[get_quota_store] = lambda: _stub_store([])
    try:
        response = TestClient(app).get("/api/v1/investigations/trending")
    finally:
        app.dependency_overrides.pop(get_quota_store, None)

    assert response.status_code == 200
    payload = response.json()
    assert payload["trends"] == []
    assert payload["total_in_window"] == 0
