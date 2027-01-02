import logging
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status

from app.core.config import Settings, get_settings
from app.core.security import CurrentUser, get_current_user
from app.domain.ioc.parser import parse_ioc
from app.domain.ioc.types import IocType
from app.domain.quota.service import QuotaDecision, get_quota_service, get_quota_store
from app.schemas.investigation import InvestigationResponse
from app.services.orchestrator import InvestigationOrchestrator, get_orchestrator
from app.services.webhooks import schedule_drift_notification
from .investigations import _idempotency_replay, _idempotency_save

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/watchlist", tags=["watchlist"])

_QUOTA_EXHAUSTED_DETAIL = "Daily free quota exhausted. Configure BYOK to continue."


def _quota_metadata(decision: QuotaDecision, settings: Settings, source: str) -> dict:
    """The ``quota`` payload the other routes persist, plus the spend audit.

    ``reason`` keeps the route name - that is the contract this module
    already exposed (``watchlist_recheck`` / ``watchlist_auto_recheck``) -
    while ``bucket`` carries which allowance paid (``platform_quota`` /
    ``byok``) exactly like every other route reports it in ``reason``.
    """
    return {
        "reason": source,
        "bucket": decision.reason,
        "free_queries_used": decision.free_queries_used,
        "byok_queries_used": decision.byok_queries_used,
        "daily_free_quota": settings.daily_free_quota,
    }


def _byok_providers(header: str | None) -> set[str]:
    return {provider.strip() for provider in (header or "").split(",") if provider.strip()}


@router.get("", response_model=list[dict])
async def list_watchlist(
    user: CurrentUser = Depends(get_current_user),
    store=Depends(get_quota_store),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
    settings: Settings = Depends(get_settings),
    quota_service=Depends(get_quota_service),
    x_byok_providers: str | None = Header(default=None),
    recheck_ttl_hours: int | None = Query(default=None, ge=0, le=720),
    recheck_max: int | None = Query(default=None, ge=0, le=10),
) -> list[dict]:
    """List watch items, lazily refreshing the stalest ones first.

    Items never checked or older than ``recheck_ttl_hours`` (default from
    ``WATCHLIST_RECHECK_TTL_HOURS``) are re-investigated automatically, at
    most ``recheck_max`` (default ``WATCHLIST_RECHECK_MAX``) per call so a
    single request can never exhaust quota. Set ``recheck_max=0`` for a
    read-only listing.

    Every refresh is a live investigation against the platform's provider
    keys, so it reserves ``daily_free_quota`` exactly like
    ``POST /investigations`` (a polling console used to get free, uncapped
    upstream spend from a GET). Exhausted quota never fails the listing:
    the items are still returned, the refresh loop just stops.
    """
    items = store.list_watch_items(user)
    ttl = settings.watchlist_recheck_ttl_hours if recheck_ttl_hours is None else recheck_ttl_hours
    budget = settings.watchlist_recheck_max if recheck_max is None else recheck_max
    if budget == 0:
        return _with_change_flags(items)

    cutoff = datetime.now(UTC) - timedelta(hours=ttl)
    stale = [item for item in items if _checked_before(item.get("last_checked_at"), cutoff)]
    stale.sort(key=lambda item: item.get("last_checked_at") or "")

    byok = _byok_providers(x_byok_providers)
    refreshed = 0
    for item in stale:
        if refreshed >= budget:
            break
        decision = quota_service.reserve(user, settings.daily_free_quota, byok)
        if not decision.allowed:
            break
        try:
            result = await orchestrator.investigate(
                item["raw_ioc"],
                used_byok=decision.used_byok,
                quota=_quota_metadata(decision, settings, "watchlist_auto_recheck"),
            )
            store.touch_watch_item(
                user, item["normalized_ioc"], result.risk.score, result.risk.severity
            )
            schedule_drift_notification(
                settings,
                normalized_ioc=item["normalized_ioc"],
                ioc_type=str(item.get("ioc_type") or ""),
                previous_severity=item.get("last_severity"),
                previous_score=item.get("last_risk_score"),
                severity=str(result.risk.severity),
                score=result.risk.score,
            )
            refreshed += 1
        except Exception:  # noqa: BLE001 - listing must survive provider failures
            logger.exception("Auto-recheck failed for %s", item["normalized_ioc"])

    if refreshed:
        return _with_change_flags(store.list_watch_items(user))
    return _with_change_flags(items)


def _checked_before(last_checked_at: str | None, cutoff: datetime) -> bool:
    if not last_checked_at:
        return True
    try:
        checked_at = datetime.fromisoformat(str(last_checked_at))
    except ValueError:
        return True
    if checked_at.tzinfo is None:
        checked_at = checked_at.replace(tzinfo=UTC)
    return checked_at < cutoff


def _with_change_flags(items: list[dict]) -> list[dict]:
    """Normalize the verdict-drift fields across stores.

    SQLite always returns previous_severity/previous_score/changed_at;
    Supabase only after migration 010 is applied - a missing column yields
    no key, and the ``changed`` flag must exist either way.
    """
    for item in items:
        item.setdefault("previous_severity", None)
        item.setdefault("previous_score", None)
        item.setdefault("changed_at", None)
        item["changed"] = bool(item.get("changed_at"))
    return items


@router.post("", response_model=dict, status_code=status.HTTP_201_CREATED)
async def add_to_watchlist(
    payload: dict,
    user: CurrentUser = Depends(get_current_user),
    store=Depends(get_quota_store),
) -> dict:
    raw_ioc = str(payload.get("ioc") or "").strip()
    parsed_ioc = parse_ioc(raw_ioc)
    if parsed_ioc.type == IocType.UNKNOWN:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Unsupported or malformed IOC.",
        )
    return store.add_watch_item(user, parsed_ioc, note=str(payload.get("note") or "") or None)


@router.delete("/{normalized_ioc}")
async def remove_from_watchlist(
    normalized_ioc: str,
    user: CurrentUser = Depends(get_current_user),
    store=Depends(get_quota_store),
) -> dict[str, bool]:
    removed = store.remove_watch_item(user, normalized_ioc)
    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Watch item not found.",
        )
    return {"removed": True}


@router.post("/{normalized_ioc}/recheck", response_model=InvestigationResponse)
async def recheck_watch_item(
    normalized_ioc: str,
    user: CurrentUser = Depends(get_current_user),
    store=Depends(get_quota_store),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
    settings: Settings = Depends(get_settings),
    quota_service=Depends(get_quota_service),
    x_byok_providers: str | None = Header(default=None),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> InvestigationResponse:
    # Mismo patron de #48/#49 (bulk/single): un retry de red en el recheck
    # re-ejecutaba la fan-out OSINT y quemaba cuota otra vez. Con la key, el
    # retry reproduce la respuesta original. Scope propio ("recheck") para
    # no cruzar shapes con bulk/single.
    replay_response = _idempotency_replay(user, "recheck", idempotency_key)
    if replay_response is not None:
        return replay_response
    items = store.list_watch_items(user)
    target = next((item for item in items if item["normalized_ioc"] == normalized_ioc), None)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Watch item not found.",
        )

    # Same quota semantics as POST /investigations: the button was a live
    # investigation that never touched daily_free_quota, so a client looping
    # on it burned the platform's provider keys for free (CWE-770, the same
    # cost-amplification family as the org-rotation fix in #37). The item is
    # resolved first, so a 404 still costs no quota.
    decision = quota_service.reserve(
        user, settings.daily_free_quota, _byok_providers(x_byok_providers)
    )
    if not decision.allowed:
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail=_QUOTA_EXHAUSTED_DETAIL,
        )

    result = await orchestrator.investigate(
        target["raw_ioc"],
        used_byok=decision.used_byok,
        quota=_quota_metadata(decision, settings, "watchlist_recheck"),
    )
    try:
        store.touch_watch_item(user, normalized_ioc, result.risk.score, result.risk.severity)
    except Exception:  # noqa: BLE001 - recheck must not fail because of persistence
        logger.exception("Failed to update watch item %s", normalized_ioc)
    schedule_drift_notification(
        settings,
        normalized_ioc=normalized_ioc,
        ioc_type=str(target.get("ioc_type") or ""),
        previous_severity=target.get("last_severity"),
        previous_score=target.get("last_risk_score"),
        severity=str(result.risk.severity),
        score=result.risk.score,
    )
    _idempotency_save(
        user, "recheck", idempotency_key, status.HTTP_200_OK, result.model_dump_json().encode()
    )
    return result
