"""Threat trends + verdict freshness aggregation.

What: roll the persisted investigation history into a market-style
"what is hot right now" view — most-investigated IOCs in the window,
rising MITRE ATT&CK techniques and high/critical severity momentum —
with an explicit anti-obsolescence signal on every trend item.

Why anti-obsolescence: threat-intel verdicts decay fast. A verdict from
two weeks ago is not evidence today. Every trend item therefore carries
``last_seen`` plus a ``stale`` flag computed against a freshness TTL:
anything older than the TTL must be re-investigated before it drives a
block/allow decision. The UI renders stale items with a REVALIDATE badge
instead of silently presenting old verdicts as current.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from typing import Any

SEVERITY_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

DEFAULT_WINDOW_DAYS = 7
MAX_WINDOW_DAYS = 90
DEFAULT_TREND_LIMIT = 10
MAX_TREND_LIMIT = 50
MAX_TECHNIQUES = 8
RECENT_ROWS_CAP = 2000


def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _techniques_from_result(result_json: Any) -> list[tuple[str, str]]:
    """Extract ``(technique_id, name)`` pairs from a stored investigation.

    ``result_json`` arrives as a JSON string from SQLite and as an already
    decoded object from Supabase; both shapes (plus corrupt/None payloads)
    are accepted so one malformed row can never fail the whole aggregation.
    """
    if result_json is None:
        return []
    if isinstance(result_json, bytes):
        try:
            result_json = result_json.decode("utf-8")
        except UnicodeDecodeError:
            return []
    if isinstance(result_json, str):
        try:
            payload = json.loads(result_json)
        except (ValueError, TypeError):
            return []
    elif isinstance(result_json, dict):
        payload = result_json
    else:
        return []
    mappings = payload.get("mappings") if isinstance(payload, dict) else None
    techniques = mappings.get("mitre_attack") if isinstance(mappings, dict) else None
    if not isinstance(techniques, list):
        return []
    pairs: list[tuple[str, str]] = []
    for item in techniques:
        if not isinstance(item, dict):
            continue
        technique_id = str(item.get("id") or "").strip()
        if technique_id:
            pairs.append((technique_id, str(item.get("name") or technique_id)))
    return pairs


def _severity_rank(severity: Any) -> int:
    return SEVERITY_RANK.get(str(severity or "unknown").lower(), 0)


def build_trending(
    rows: list[dict[str, Any]],
    *,
    days: int = DEFAULT_WINDOW_DAYS,
    limit: int = DEFAULT_TREND_LIMIT,
    ttl_hours: int = 72,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Aggregate persisted investigation rows into the trending contract."""
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)

    groups: dict[str, dict[str, Any]] = {}
    technique_names: dict[str, str] = {}
    technique_counts: Counter[str] = Counter()
    recent_high_critical = 0
    previous_high_critical = 0
    midpoint = current.timestamp() - (days * 86400 / 2)
    total = 0

    for row in rows:
        normalized = str(row.get("normalized_ioc") or "").strip()
        seen_at = _parse_dt(row.get("created_at"))
        if not normalized or seen_at is None:
            continue
        total += 1
        group = groups.setdefault(
            normalized,
            {
                "ioc": normalized,
                "ioc_type": str(row.get("ioc_type") or "unknown"),
                "count": 0,
                "first_seen": row.get("created_at"),
                "first_seen_ts": seen_at.timestamp(),
                "last_seen": row.get("created_at"),
                "last_seen_ts": seen_at.timestamp(),
                "first_severity": str(row.get("severity") or "unknown"),
                "latest_severity": str(row.get("severity") or "unknown"),
                "latest_score": row.get("risk_score"),
            },
        )
        group["count"] += 1
        if seen_at.timestamp() >= group["last_seen_ts"]:
            group["last_seen"] = row.get("created_at")
            group["last_seen_ts"] = seen_at.timestamp()
            group["latest_severity"] = str(row.get("severity") or "unknown")
            group["latest_score"] = row.get("risk_score")
        if seen_at.timestamp() <= group["first_seen_ts"]:
            group["first_seen"] = row.get("created_at")
            group["first_seen_ts"] = seen_at.timestamp()
            group["first_severity"] = str(row.get("severity") or "unknown")

        for technique_id, name in _techniques_from_result(row.get("result_json")):
            technique_counts[technique_id] += 1
            technique_names.setdefault(technique_id, name)

        if _severity_rank(row.get("severity")) >= SEVERITY_RANK["high"]:
            if seen_at.timestamp() >= midpoint:
                recent_high_critical += 1
            else:
                previous_high_critical += 1

    trends: list[dict[str, Any]] = []
    for group in groups.values():
        last_seen_dt = datetime.fromtimestamp(group["last_seen_ts"], tz=timezone.utc)
        stale = (current - last_seen_dt).total_seconds() > ttl_hours * 3600
        trends.append(
            {
                "ioc": group["ioc"],
                "ioc_type": group["ioc_type"],
                "count": group["count"],
                "first_seen": group["first_seen"],
                "last_seen": group["last_seen"],
                "latest_severity": group["latest_severity"],
                "latest_score": group["latest_score"],
                "escalated": _severity_rank(group["latest_severity"])
                > _severity_rank(group["first_severity"]),
                "stale": stale,
                "revalidate_hint": (
                    f"Verdict older than {ttl_hours}h — re-investigate "
                    "before it drives a block/allow decision."
                    if stale
                    else None
                ),
            }
        )
    trends.sort(key=lambda item: (item["count"], str(item["last_seen"])), reverse=True)

    rising = [
        {
            "id": technique_id,
            "name": technique_names.get(technique_id, technique_id),
            "count": count,
        }
        for technique_id, count in technique_counts.most_common(MAX_TECHNIQUES)
    ]

    return {
        "window_days": days,
        "generated_at": current.isoformat(),
        "total_in_window": total,
        "freshness_ttl_hours": ttl_hours,
        "trends": trends[: max(limit, 0)],
        "rising_techniques": rising,
        "severity_momentum": {
            "recent_high_critical": recent_high_critical,
            "previous_high_critical": previous_high_critical,
            "delta": recent_high_critical - previous_high_critical,
        },
    }


__all__ = [
    "DEFAULT_TREND_LIMIT",
    "DEFAULT_WINDOW_DAYS",
    "MAX_TREND_LIMIT",
    "MAX_WINDOW_DAYS",
    "RECENT_ROWS_CAP",
    "build_trending",
]
