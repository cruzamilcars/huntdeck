"""Per-IOC verdict timeline + severity drift with an anti-obsolescence signal.

What: the chronological investigation history of a single normalized IOC —
every past verdict (score/severity/seen-at) oldest-first plus a drift summary
(first vs latest, escalated / de-escalated / stable). The market view every
TIP ships (MISP sightings, OTX pulses, VirusTotal history): "how has this
verdict moved?".

Why anti-obsolescence: a single latest verdict hides decay. The timeline
pairs each IOC with ``last_seen`` plus a ``stale`` flag computed against a
freshness TTL (default 72h, shared with the trending endpoint): anything
older than the TTL must be re-investigated before it drives a block/allow
decision. ``score_delta`` + ``drift`` make silent verdict flips visible.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from app.services.trending import SEVERITY_RANK, _parse_dt, _severity_rank

DEFAULT_TIMELINE_LIMIT = 20
MAX_TIMELINE_LIMIT = 100

Drift = Literal["escalated", "de-escalated", "stable"]


def _drift(first_severity: str | None, latest_severity: str | None) -> Drift:
    first = _severity_rank(first_severity)
    latest = _severity_rank(latest_severity)
    if latest > first:
        return "escalated"
    if latest < first:
        return "de-escalated"
    return "stable"


def build_timeline(
    ioc: str,
    ioc_type: str,
    rows: list[dict[str, Any]],
    *,
    limit: int = DEFAULT_TIMELINE_LIMIT,
    ttl_hours: int = 72,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Aggregate per-IOC investigation rows into the timeline contract.

    ``rows`` may arrive in any order (SQLite returns newest-first); malformed
    rows (missing/ unparsable ``created_at``) are skipped so one bad row can
    never fail the aggregation. Points are capped to the most recent
    ``limit`` and returned oldest-first for charting.
    """
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)

    parsed: list[tuple[float, str, int | None, str | None]] = []
    for row in rows:
        seen_at = _parse_dt(row.get("created_at"))
        if seen_at is None:
            continue
        parsed.append(
            (
                seen_at.timestamp(),
                str(row.get("created_at")),
                row.get("risk_score") if isinstance(row.get("risk_score"), (int, float)) else None,
                str(row.get("severity") or "unknown"),
            )
        )
    parsed.sort(key=lambda item: item[0])
    window = parsed[-max(limit, 0) :] if limit >= 0 else []

    points = [
        {"created_at": created, "risk_score": score, "severity": severity}
        for _, created, score, severity in window
    ]

    if not window:
        return {
            "ioc": ioc,
            "ioc_type": ioc_type,
            "generated_at": current.isoformat(),
            "investigations": 0,
            "first_seen": None,
            "last_seen": None,
            "freshness_ttl_hours": ttl_hours,
            "stale": False,
            "revalidate_hint": None,
            "first_severity": None,
            "latest_severity": None,
            "first_score": None,
            "latest_score": None,
            "score_delta": None,
            "drift": "stable",
            "points": [],
        }

    first_score = window[0][2]
    latest_score = window[-1][2]
    first_severity = window[0][3]
    latest_severity = window[-1][3]
    last_seen_dt = datetime.fromtimestamp(window[-1][0], tz=timezone.utc)
    stale = (current - last_seen_dt).total_seconds() > ttl_hours * 3600

    return {
        "ioc": ioc,
        "ioc_type": ioc_type,
        "generated_at": current.isoformat(),
        "investigations": len(window),
        "first_seen": window[0][1],
        "last_seen": window[-1][1],
        "freshness_ttl_hours": ttl_hours,
        "stale": stale,
        "revalidate_hint": (
            f"Last verdict older than {ttl_hours}h — re-investigate "
            "before it drives a block/allow decision."
            if stale
            else None
        ),
        "first_severity": first_severity,
        "latest_severity": latest_severity,
        "first_score": first_score,
        "latest_score": latest_score,
        "score_delta": (
            (int(latest_score) - int(first_score))
            if isinstance(first_score, (int, float)) and isinstance(latest_score, (int, float))
            else None
        ),
        "drift": _drift(first_severity, latest_severity),
        "points": points,
    }


__all__ = [
    "DEFAULT_TIMELINE_LIMIT",
    "MAX_TIMELINE_LIMIT",
    "SEVERITY_RANK",
    "build_timeline",
]
