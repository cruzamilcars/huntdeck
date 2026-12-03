from datetime import UTC, datetime, timedelta

from app.core.security import CurrentUser
from app.infrastructure.store import SqliteStore
from app.services.timeline import build_timeline


def _row(ioc, *, hours_ago=1, severity="low", score=18, ioc_type="ipv4"):
    return {
        "normalized_ioc": ioc,
        "ioc_type": ioc_type,
        "risk_score": score,
        "severity": severity,
        "created_at": (datetime.now(UTC) - timedelta(hours=hours_ago)).isoformat(),
    }


def test_timeline_returns_chronological_points_with_drift() -> None:
    rows = [
        _row("evil.example", hours_ago=1, severity="critical", score=95, ioc_type="domain"),
        _row("evil.example", hours_ago=50, severity="low", score=18, ioc_type="domain"),
    ]
    payload = build_timeline("evil.example", "domain", rows, limit=20, ttl_hours=72)

    assert payload["ioc"] == "evil.example"
    assert payload["investigations"] == 2
    assert [p["severity"] for p in payload["points"]] == ["low", "critical"]
    assert payload["first_severity"] == "low"
    assert payload["latest_severity"] == "critical"
    assert payload["score_delta"] == 77
    assert payload["drift"] == "escalated"
    assert payload["stale"] is False
    assert payload["revalidate_hint"] is None


def test_timeline_detects_deescalation_and_caps_to_latest_limit() -> None:
    rows = [
        _row("8.8.8.8", hours_ago=1, severity="low", score=18),
        _row("8.8.8.8", hours_ago=5, severity="high", score=80),
        _row("8.8.8.8", hours_ago=9, severity="critical", score=95),
    ]
    payload = build_timeline("8.8.8.8", "ipv4", rows, limit=2, ttl_hours=72)

    assert payload["investigations"] == 2
    assert [p["risk_score"] for p in payload["points"]] == [80, 18]
    assert payload["drift"] == "de-escalated"
    assert payload["score_delta"] == 18 - 80


def test_timeline_flags_stale_verdict_with_revalidate_hint() -> None:
    rows = [_row("old.example", hours_ago=100, severity="high", score=82, ioc_type="domain")]
    payload = build_timeline("old.example", "domain", rows, limit=20, ttl_hours=72)

    assert payload["stale"] is True
    assert "re-investigate" in (payload["revalidate_hint"] or "")


def test_timeline_skips_malformed_rows_and_handles_empty_history() -> None:
    payload = build_timeline(
        "evil.example",
        "domain",
        [
            {"normalized_ioc": "evil.example", "created_at": None},
            {"normalized_ioc": "evil.example", "created_at": "not-a-date"},
        ],
        limit=20,
        ttl_hours=72,
    )
    assert payload["investigations"] == 0
    assert payload["points"] == []
    assert payload["drift"] == "stable"
    assert payload["first_seen"] is None
    assert payload["stale"] is False


def test_sqlite_history_for_ioc_scopes_user_and_ioc(tmp_path) -> None:
    from app.domain.ioc.types import IocType, ParsedIoc
    from app.schemas.investigation import InvestigationResponse, RiskSummary

    store = SqliteStore(str(tmp_path / "timeline.db"))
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
    _save(other, "8.8.8.8")

    rows = store.history_for_ioc(user, "8.8.8.8", 20)
    assert len(rows) == 1
    assert rows[0]["severity"] == "low"
    assert store.history_for_ioc(user, "9.9.9.9", 20) != []
    assert store.history_for_ioc(user, "1.1.1.1", 20) == []
    assert len(store.history_for_ioc(user, "8.8.8.8", 1)) == 1
