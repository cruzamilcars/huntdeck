import json
from datetime import UTC, datetime, timedelta

from app.core.security import CurrentUser
from app.infrastructure.store import SqliteStore
from app.services.trending import build_trending


def _row(ioc, *, hours_ago=1, severity="low", score=18, ioc_type="ipv4", techniques=()):
    created = (datetime.now(UTC) - timedelta(hours=hours_ago)).isoformat()
    return {
        "normalized_ioc": ioc,
        "ioc_type": ioc_type,
        "risk_score": score,
        "severity": severity,
        "created_at": created,
        "result_json": json.dumps(
            {"mappings": {"mitre_attack": [{"id": tid, "name": name} for tid, name in techniques]}}
        ),
    }


def test_trending_ranks_by_count_then_recency() -> None:
    rows = [
        _row("8.8.8.8", hours_ago=5),
        _row("8.8.8.8", hours_ago=4),
        _row("example.com", hours_ago=1, ioc_type="domain"),
    ]
    payload = build_trending(rows, days=7, limit=10, ttl_hours=72)

    assert payload["window_days"] == 7
    assert payload["total_in_window"] == 3
    assert payload["freshness_ttl_hours"] == 72
    assert [item["ioc"] for item in payload["trends"]] == ["8.8.8.8", "example.com"]
    assert payload["trends"][0]["count"] == 2
    assert payload["trends"][0]["stale"] is False
    assert payload["trends"][0]["revalidate_hint"] is None


def test_trending_flags_stale_verdicts_with_revalidate_hint() -> None:
    rows = [_row("evil.example", hours_ago=100, severity="high", score=82)]
    payload = build_trending(rows, days=7, limit=10, ttl_hours=72)

    (item,) = payload["trends"]
    assert item["stale"] is True
    assert "re-investigate" in (item["revalidate_hint"] or "")


def test_trending_detects_severity_escalation() -> None:
    rows = [
        _row("evil.example", hours_ago=50, severity="low", score=18),
        _row("evil.example", hours_ago=1, severity="critical", score=95),
    ]
    payload = build_trending(rows, days=7, limit=10, ttl_hours=72)

    (item,) = payload["trends"]
    assert item["escalated"] is True
    assert item["latest_severity"] == "critical"
    assert item["stale"] is False


def test_trending_surfaces_rising_techniques_from_both_store_shapes() -> None:
    dict_row = _row(
        "a.example", hours_ago=2, techniques=[("T1566.002", "Phishing: Spearphishing Link")]
    )
    dict_row["result_json"] = json.loads(dict_row["result_json"])
    rows = [
        dict_row,  # Supabase shape: decoded jsonb object
        _row(
            "b.example",
            hours_ago=3,
            techniques=[("T1566.002", "Phishing: Spearphishing Link")],
        ),  # SQLite shape: JSON string
        {"normalized_ioc": "c.example", "created_at": None, "result_json": "{broken"},
    ]
    payload = build_trending(rows, days=7, limit=10, ttl_hours=72)

    assert payload["total_in_window"] == 2  # the dateless row is skipped, never fatal
    assert payload["rising_techniques"][0] == {
        "id": "T1566.002",
        "name": "Phishing: Spearphishing Link",
        "count": 2,
    }


def test_trending_reports_severity_momentum_and_respects_limit() -> None:
    rows = [
        _row("old.example", hours_ago=6 * 24, severity="high", score=80),
        _row("new.example", hours_ago=1, severity="critical", score=95),
        _row("new.example", hours_ago=2, severity="critical", score=91),
    ]
    payload = build_trending(rows, days=7, limit=1, ttl_hours=72)

    assert payload["severity_momentum"] == {
        "recent_high_critical": 2,
        "previous_high_critical": 1,
        "delta": 1,
    }
    assert len(payload["trends"]) == 1
    assert payload["trends"][0]["ioc"] == "new.example"


def test_trending_empty_history_returns_empty_contract() -> None:
    payload = build_trending([], days=7, limit=10, ttl_hours=72)

    assert payload["trends"] == []
    assert payload["rising_techniques"] == []
    assert payload["total_in_window"] == 0
    assert payload["severity_momentum"]["delta"] == 0


def test_sqlite_recent_investigations_scopes_window_and_user(tmp_path) -> None:
    from app.domain.ioc.types import IocType, ParsedIoc
    from app.schemas.investigation import InvestigationResponse, RiskSummary

    store = SqliteStore(str(tmp_path / "trending.db"))
    user = CurrentUser(user_id="u1", org_id="o1")
    other = CurrentUser(user_id="u2", org_id="o1")

    def _save(store_user, ioc):
        store.save_investigation(
            store_user,
            InvestigationResponse(
                ioc=ParsedIoc(raw=ioc, normalized=ioc, type=IocType.IPV4),
                risk=RiskSummary(score=18, severity="low"),
                modules={},
                mappings={},
                sources=["mock"],
                mcp_servers_queried=["mock"],
            ),
        )

    _save(user, "8.8.8.8")
    _save(user, "9.9.9.9")
    _save(other, "1.1.1.1")

    past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()

    rows = store.recent_investigations(user, past, 2000)
    assert {row["normalized_ioc"] for row in rows} == {"8.8.8.8", "9.9.9.9"}
    assert all("result_json" in row for row in rows)

    assert store.recent_investigations(user, future, 2000) == []
    assert store.recent_investigations(other, past, 2000) != []
    assert [row["normalized_ioc"] for row in store.recent_investigations(user, past, 1)] != []
    assert len(store.recent_investigations(user, past, 1)) == 1
