import csv
import io
import logging
import re
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, status

from app.core.config import Settings, get_settings
from app.core.security import CurrentUser, get_current_user
from app.domain.ioc.parser import parse_ioc
from app.domain.ioc.types import IocType
from app.domain.quota.service import get_quota_service, get_quota_store
from app.schemas.investigation import InvestigationRequest, InvestigationResponse
from app.services.orchestrator import InvestigationOrchestrator, get_orchestrator

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/investigations", tags=["investigations"])


@router.get("/history", response_model=list[dict])
async def investigation_history(
    user: CurrentUser = Depends(get_current_user),
    store=Depends(get_quota_store),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[dict]:
    return store.list_investigations(user, limit, offset)


@router.get("/stats", response_model=dict)
async def investigation_stats(
    user: CurrentUser = Depends(get_current_user),
    store=Depends(get_quota_store),
    days: int = Query(default=14, ge=1, le=90),
) -> dict:
    return store.stats(user, days)


@router.get("/export")
async def export_investigation(
    ioc: str = Query(min_length=1, max_length=4096),
    format: Literal["csv", "txt"] = Query(default="txt"),
    user: CurrentUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
    quota_service=Depends(get_quota_service),
    store=Depends(get_quota_store),
    x_byok_providers: str | None = Header(default=None),
) -> Response:
    """Investigate an IOC and return a SIEM/CI-friendly txt or csv report.

    Same quota and BYOK semantics as ``POST /investigations``: malformed
    IOCs are rejected with 422 without consuming quota, exhausted quota
    returns 402 unless BYOK providers are supplied. The investigation is
    persisted best-effort so exports also land in history/stats.
    """
    parsed_ioc = parse_ioc(ioc)
    if parsed_ioc.type == IocType.UNKNOWN:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Unsupported or malformed IOC.",
        )

    byok_providers = {
        provider.strip() for provider in (x_byok_providers or "").split(",") if provider.strip()
    }
    quota_decision = quota_service.reserve(user, settings.daily_free_quota, byok_providers)
    if not quota_decision.allowed:
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail="Daily free quota exhausted. Configure BYOK to continue.",
        )

    result = await orchestrator.investigate(
        ioc,
        used_byok=quota_decision.used_byok,
        quota={
            "free_queries_used": quota_decision.free_queries_used,
            "byok_queries_used": quota_decision.byok_queries_used,
            "reason": quota_decision.reason,
            "daily_free_quota": settings.daily_free_quota,
        },
    )
    try:
        store.save_investigation(user, result)
    except Exception:  # noqa: BLE001 - persistence must never break the response
        logger.exception("Failed to persist investigation")

    filename = _export_filename(result.ioc.normalized, result.ioc.type, format)
    if format == "csv":
        return Response(
            content=_render_csv(result),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    return Response(
        content=_render_txt(result),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _export_filename(normalized: str, ioc_type: str, format: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", normalized).strip("._")[:64] or "ioc"
    return f"huntdeck-{safe}-{ioc_type}.{format}"


def _render_csv(result: InvestigationResponse) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["field", "value"])
    writer.writerow(["ioc.raw", result.ioc.raw])
    writer.writerow(["ioc.normalized", result.ioc.normalized])
    writer.writerow(["ioc.type", str(result.ioc.type)])
    writer.writerow(["risk.score", str(result.risk.score)])
    writer.writerow(["risk.severity", result.risk.severity])
    writer.writerow(["sources", ";".join(result.sources)])
    writer.writerow(["mcp_servers_queried", ";".join(result.mcp_servers_queried)])
    writer.writerow(["used_byok", str(result.used_byok)])
    writer.writerow(
        ["mitre_attack", ";".join(item.get("id", "") for item in result.mappings.mitre_attack)]
    )
    writer.writerow(["nist", ";".join(item.get("id", "") for item in result.mappings.nist)])
    writer.writerow(["iso", ";".join(item.get("id", "") for item in result.mappings.iso)])
    writer.writerow(["playbooks", ";".join(p.get("title", "") for p in result.playbooks)])
    return buffer.getvalue()


def _render_txt(result: InvestigationResponse) -> str:
    lines = [
        "HUNTDECK / IOC REPORT",
        "====================",
        f"RAW: {result.ioc.raw}",
        f"NORMALIZED: {result.ioc.normalized}",
        f"TYPE: {result.ioc.type}",
        f"RISK: {str(result.risk.severity).upper()} / {result.risk.score}",
        f"SOURCES: {', '.join(result.sources)}",
        f"MCP SERVERS: {', '.join(result.mcp_servers_queried)}",
        f"USED BYOK: {result.used_byok}",
        f"MITRE: {', '.join(item.get('id', '') for item in result.mappings.mitre_attack)}",
        f"NIST: {', '.join(item.get('id', '') for item in result.mappings.nist)}",
        f"ISO: {', '.join(item.get('id', '') for item in result.mappings.iso)}",
        f"PLAYBOOKS: {', '.join(p.get('title', '') for p in result.playbooks)}",
    ]
    return "\n".join(lines) + "\n"


@router.post("", response_model=InvestigationResponse, status_code=status.HTTP_200_OK)
async def investigate_ioc(
    payload: InvestigationRequest,
    user: CurrentUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
    quota_service=Depends(get_quota_service),
    store=Depends(get_quota_store),
    x_byok_providers: str | None = Header(default=None),
) -> InvestigationResponse:
    parsed_ioc = parse_ioc(payload.ioc)
    if parsed_ioc.type == IocType.UNKNOWN:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Unsupported or malformed IOC.",
        )

    byok_providers = {
        provider.strip() for provider in (x_byok_providers or "").split(",") if provider.strip()
    }
    quota_decision = quota_service.reserve(user, settings.daily_free_quota, byok_providers)
    if not quota_decision.allowed:
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail="Daily free quota exhausted. Configure BYOK to continue.",
        )

    result = await orchestrator.investigate(
        payload.ioc,
        used_byok=quota_decision.used_byok,
        quota={
            "free_queries_used": quota_decision.free_queries_used,
            "byok_queries_used": quota_decision.byok_queries_used,
            "reason": quota_decision.reason,
            "daily_free_quota": settings.daily_free_quota,
        },
    )
    try:
        store.save_investigation(user, result)
    except Exception:  # noqa: BLE001 - persistence must never break the response
        logger.exception("Failed to persist investigation")
    return result
