import asyncio
import csv
import io
import json
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, status

from app.core import metrics as http_metrics
from app.core.config import Settings, get_settings
from app.core.security import CurrentUser, get_current_user
from app.domain.ioc.parser import parse_ioc
from app.domain.ioc.types import IocType
from app.domain.quota.service import QuotaDecision, get_quota_service, get_quota_store
from app.schemas.investigation import (
    BulkInvestigationRequest,
    BulkInvestigationResponse,
    BulkTextRequest,
    BulkItemError,
    BulkSummary,
    InvestigationRequest,
    InvestigationResponse,
)
from app.services.orchestrator import InvestigationOrchestrator, get_orchestrator
from app.services.idempotency import get_idempotency_store, max_key_length
from app.services.timeline import (
    DEFAULT_TIMELINE_LIMIT,
    MAX_TIMELINE_LIMIT,
    build_timeline,
)
from app.services.trending import (
    MAX_TREND_LIMIT,
    MAX_WINDOW_DAYS,
    RECENT_ROWS_CAP,
    build_trending,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/investigations", tags=["investigations"])

MAX_BULK_IOCS = 25
_BULK_CONCURRENCY = 5


def _idempotency_replay(user: CurrentUser, scope: str, key: str | None) -> Response | None:
    """Valida la Idempotency-Key y devuelve el Response de replay, o None
    (sin key / miss). El scope separa endpoints: la respuesta de un bulk
    (shape BulkInvestigationResponse) nunca se reproduce en un single y
    viceversa, aunque el cliente reutilice la key.
    """
    if key is None:
        return None
    key = key.strip()
    if not key or len(key) > max_key_length():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Idempotency-Key must be 1-{max_key_length()} characters.",
        )
    replay = get_idempotency_store().get(f"{user.user_id}:{user.org_id}", f"{scope}|{key}")
    if replay is None:
        return None
    replay_status, replay_body = replay
    # El header va en el Response DEVUELTO: mutar el `response` de FastAPI
    # y devolver otro Response descarta los headers.
    return Response(
        content=replay_body,
        status_code=replay_status,
        media_type="application/json",
        headers={"X-Idempotent-Replay": "true"},
    )


def _idempotency_save(
    user: CurrentUser, scope: str, key: str | None, status_code: int, body: bytes
) -> None:
    """Guarda la respuesta para replay (solo 200: los 4xx limpios no
    investigaron nada y reintentarlos es seguro). Los callers serializan:
    modelos pydantic con ``model_dump_json().encode()`` y respuestas
    renderizadas (STIX) con el string encode."""
    if key:
        get_idempotency_store().put(
            f"{user.user_id}:{user.org_id}",
            f"{scope}|{key.strip()}",
            status_code,
            body,
        )


def parse_bulk_text(text: str, max_iocs: int = MAX_BULK_IOCS) -> tuple[list[str], bool]:
    """Split pasted text into IOCs: newlines/commas/semicolons/tabs,
    trimmed, deduped case-insensitively keeping first-seen casing.
    Returns (iocs, truncated) — truncated is True when unique entries
    exceeded the cap (tail dropped but reported, never silent)."""
    seen: set[str] = set()
    iocs: list[str] = []
    unique = 0
    for raw in re.split(r"[\n,;\t]+", text):
        value = raw.strip()
        if not value:
            continue
        key = value.lower()
        if key in seen:
            continue
        seen.add(key)
        unique += 1
        if len(iocs) < max_iocs:
            iocs.append(value)
    return iocs, unique > max_iocs


@router.get("/history", response_model=list[dict])
async def investigation_history(
    response: Response,
    user: CurrentUser = Depends(get_current_user),
    store=Depends(get_quota_store),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    q: str | None = Query(default=None, max_length=256),
    severity: Literal["critical", "high", "medium", "low", "unknown"] | None = Query(default=None),
) -> list[dict]:
    """History with optional text (``q``, case-insensitive substring of the
    normalized IOC) and severity filters - server-side so large histories
    page correctly instead of filtering the current page client-side.

    Pagination metadata travels in headers (``X-Total-Count`` matching the
    same filters, ``X-Has-Next``) so the body shape stays a plain list."""
    rows = store.list_investigations(user, limit, offset, query=q, severity=severity)
    total = store.count_investigations(user, query=q, severity=severity)
    response.headers["X-Total-Count"] = str(total)
    response.headers["X-Has-Next"] = "true" if offset + len(rows) < total else "false"
    return rows


@router.get("/stats", response_model=dict)
async def investigation_stats(
    user: CurrentUser = Depends(get_current_user),
    store=Depends(get_quota_store),
    days: int = Query(default=14, ge=1, le=90),
) -> dict:
    return store.stats(user, days)


@router.get("/trending", response_model=dict)
async def trending_threats(
    user: CurrentUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
    store=Depends(get_quota_store),
    days: int = Query(default=7, ge=1, le=MAX_WINDOW_DAYS),
    limit: int = Query(default=10, ge=1, le=MAX_TREND_LIMIT),
) -> dict:
    """Threat trends over the caller's investigation history + freshness flags.

    Ranks the most-investigated IOCs in the last ``days`` days, surfaces the
    rising MITRE ATT&CK techniques behind them and the high/critical severity
    momentum (recent half of the window vs the previous half) — the
    market-style "what is hot" view every TIP ships.

    Anti-obsolescence is built in: each item carries ``last_seen`` and a
    ``stale`` flag computed against ``TRENDING_FRESHNESS_TTL_HOURS``
    (default 72h). Stale items include a ``revalidate_hint`` — the verdict
    must be re-investigated before it drives a block/allow decision.
    Read-only: never consumes quota.
    """
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    rows = store.recent_investigations(user, since, RECENT_ROWS_CAP)
    return build_trending(
        rows,
        days=days,
        limit=limit,
        ttl_hours=settings.trending_freshness_ttl_hours,
    )


@router.get("/timeline", response_model=dict)
async def ioc_timeline(
    response: Response,
    ioc: str = Query(min_length=1, max_length=4096),
    user: CurrentUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
    store=Depends(get_quota_store),
    limit: int = Query(default=DEFAULT_TIMELINE_LIMIT, ge=1, le=MAX_TIMELINE_LIMIT),
) -> dict:
    """Per-IOC verdict timeline with severity drift + freshness flags.

    Chronological verdict history (oldest-first points) for one normalized
    IOC — the market-style "how has this verdict moved" view (MISP
    sightings / OTX pulses direction). ``drift`` reports
    escalated / de-escalated / stable between the first and latest verdict
    and ``score_delta`` quantifies the move.

    Anti-obsolescence is built in: ``stale`` is computed against
    ``TRENDING_FRESHNESS_TTL_HOURS`` (default 72h, shared with
    ``GET /investigations/trending``) and stale timelines carry a
    ``revalidate_hint`` — the verdict must be re-investigated before it
    drives a block/allow decision. Read-only: never consumes quota.
    """
    parsed = parse_ioc(ioc)
    if parsed.type == IocType.UNKNOWN:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Unsupported or malformed IOC.",
        )
    rows = store.history_for_ioc(user, parsed.normalized, limit)
    timeline = build_timeline(
        parsed.normalized,
        str(parsed.type),
        rows,
        limit=limit,
        ttl_hours=settings.trending_freshness_ttl_hours,
    )
    # Private short cache: verdict history changes only on new
    # investigations, and the payload is per-user (never shared caches).
    response.headers["Cache-Control"] = "private, max-age=60"
    response.headers["Vary"] = "Authorization"
    stale = bool(timeline.get("stale"))
    response.headers["X-HuntDeck-Timeline-Stale"] = "true" if stale else "false"
    return timeline


@router.get("/export")
async def export_investigation(
    ioc: str = Query(min_length=1, max_length=4096),
    format: Literal["csv", "txt", "stix"] = Query(default="txt"),
    user: CurrentUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
    quota_service=Depends(get_quota_service),
    store=Depends(get_quota_store),
    x_byok_providers: str | None = Header(default=None),
) -> Response:
    """Investigate an IOC and return a SIEM/CI-friendly txt, csv or STIX 2.1 report.

    Same quota and BYOK semantics as ``POST /investigations``: malformed
    IOCs are rejected with 422 without consuming quota, exhausted quota
    returns 402 unless BYOK providers are supplied. The investigation is
    persisted best-effort so exports also land in history/stats.

    The ``stix`` format returns a STIX 2.1 ``bundle`` (``application/stix+json``)
    with an ``identity`` (HuntDeck), an ``indicator`` for the investigated IOC,
    ``attack-pattern`` objects for the MITRE ATT&CK mappings and ``indicates``
    relationships — directly ingestible by MISP / OpenCTI. No deprecated
    ``x-misp-*`` custom properties are emitted (MISP-STIX 2026.11.12 direction);
    HuntDeck metadata travels in ``description`` fields.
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

    http_metrics.inc_export(format)
    filename = _export_filename(result.ioc.normalized, result.ioc.type, format)
    if format == "csv":
        return Response(
            content=_render_csv(result),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    if format == "stix":
        return Response(
            content=_render_stix(result),
            media_type="application/stix+json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    return Response(
        content=_render_txt(result),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/export/bulk")
async def export_investigations_bulk_stix(
    payload: BulkInvestigationRequest,
    user: CurrentUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
    quota_service=Depends(get_quota_service),
    store=Depends(get_quota_store),
    x_byok_providers: str | None = Header(default=None),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> Response:
    """STIX 2.1 bundle for a whole triage batch in one round-trip.

    Same per-IOC quota/BYOK semantics as ``POST /investigations/bulk`` and
    ``GET /export?format=stix``: malformed IOCs (422) and quota exhaustion
    (402) are reported per item in the ``X-HuntDeck-Export-Errors`` header
    count instead of failing the whole bundle; exact duplicates are
    investigated once. If nothing succeeded the dominant error is returned
    (402 when every valid IOC hit quota, else 422). Investigations are
    persisted best-effort like the other export paths.

    ``Idempotency-Key`` (optional): mismo patron que los endpoints que
    investigan (#48/#49/#53/#56) — el retry de un SOAR reproduce el bundle
    sin re-ejecutar la fan-out de los IOCs que investigo. Scope propio
    ("stix-bulk").
    """
    replay_response = _idempotency_replay(user, "stix-bulk", idempotency_key)
    if replay_response is not None:
        return replay_response
    byok_providers = {
        provider.strip() for provider in (x_byok_providers or "").split(",") if provider.strip()
    }
    seen: set[str] = set()
    results: list[InvestigationResponse] = []
    errors = 0
    valid_seen = False
    for raw in payload.iocs:
        if raw in seen:
            continue
        seen.add(raw)
        parsed_ioc = parse_ioc(raw)
        if parsed_ioc.type == IocType.UNKNOWN:
            errors += 1
            continue
        valid_seen = True
        quota_decision = quota_service.reserve(user, settings.daily_free_quota, byok_providers)
        if not quota_decision.allowed:
            errors += 1
            continue
        result = await orchestrator.investigate(
            raw,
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
        results.append(result)

    if not results:
        if valid_seen and errors:
            raise HTTPException(
                status_code=status.HTTP_402_PAYMENT_REQUIRED,
                detail="Daily free quota exhausted. Configure BYOK to continue.",
            )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="No valid IOCs to export.",
        )

    http_metrics.inc_export("stix_bulk", len(results))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    body = _render_stix_many(results)
    _idempotency_save(user, "stix-bulk", idempotency_key, status.HTTP_200_OK, body.encode())
    return Response(
        content=body,
        media_type="application/stix+json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="huntdeck-bulk-{stamp}.stix"',
            "X-HuntDeck-Export-Errors": str(errors),
            "X-HuntDeck-Export-Succeeded": str(len(results)),
        },
    )


def _export_filename(normalized: str, ioc_type: str, format: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", normalized).strip("._")[:64] or "ioc"
    return f"huntdeck-{safe}-{ioc_type}.{format}"


def _csv_safe(value: str) -> str:
    """Neutraliza formula injection (CWE-1236, OWASP CSV Injection).

    Las hojas de calculo evaluan celdas que empiezan con ``=``, ``+``,
    ``-``, ``@``, tab o CR aunque vayan entre comillas en el CSV (la
    cita es escapado de formato, no de ejecucion). El prefijo apostrofo
    es la mitigacion recomendada: Excel/LibreOffice lo muestran literal
    y el dato se conserva - un telefono ``+14155550101`` es un IOC
    valido que no debe perder el signo ni volverse formula. Campos
    numericos/enum (score, severity, type) no empiezan por esos
    caracteres: para ellos la funcion es identidad.
    """
    if value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def _render_csv(result: InvestigationResponse) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["field", "value"])
    writer.writerow(["ioc.raw", _csv_safe(result.ioc.raw)])
    writer.writerow(["ioc.normalized", _csv_safe(result.ioc.normalized)])
    writer.writerow(["ioc.type", str(result.ioc.type)])
    writer.writerow(["risk.score", str(result.risk.score)])
    writer.writerow(["risk.severity", result.risk.severity])
    writer.writerow(["sources", _csv_safe(";".join(result.sources))])
    writer.writerow(["mcp_servers_queried", _csv_safe(";".join(result.mcp_servers_queried))])
    writer.writerow(["used_byok", str(result.used_byok)])
    writer.writerow(
        [
            "mitre_attack",
            _csv_safe(";".join(item.get("id", "") for item in result.mappings.mitre_attack)),
        ]
    )
    writer.writerow(
        ["nist", _csv_safe(";".join(item.get("id", "") for item in result.mappings.nist))]
    )
    writer.writerow(
        ["iso", _csv_safe(";".join(item.get("id", "") for item in result.mappings.iso))]
    )
    writer.writerow(
        ["playbooks", _csv_safe(";".join(p.get("title", "") for p in result.playbooks))]
    )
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


def _stix_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _stix_pattern(ioc_type: str, normalized: str) -> str:
    """Map a HuntDeck IOC to a STIX 2.1 indicator pattern.

    Core SCOs use the standard STIX 2.1 objects (ipv4-addr, ipv6-addr,
    domain-name, url, file hashes, email-addr, vulnerability). Wallet /
    transaction types use
    the OpenCTI ``cryptocurrency-wallet`` / ``cryptocurrency-transaction``
    extension objects (see OpenCTI data model docs); phone / social / ENS fall
    back to ``user-account:account_login`` — the closest core SCO — so the
    bundle stays ingestible instead of failing the whole document (MISP-STIX
    2026.11.12 direction: preserve content, never fail the document).
    """
    escaped = normalized.replace("'", "\\'")
    match str(ioc_type):
        case "ipv4":
            return f"[ipv4-addr:value='{escaped}']"
        case "ipv6":
            return f"[ipv6-addr:value='{escaped}']"
        case "domain":
            return f"[domain-name:value='{escaped}']"
        case "url":
            return f"[url:value='{escaped}']"
        case "md5":
            return f"[file:hashes.'MD5'='{escaped}']"
        case "sha1":
            return f"[file:hashes.'SHA1'='{escaped}']"
        case "sha256":
            return f"[file:hashes.'SHA-256'='{escaped}']"
        case "email":
            return f"[email-addr:value='{escaped}']"
        case "cve":
            # Core SCO: vulnerability.name carries the CVE id (STIX 2.1);
            # SIEMs (MISP/OpenCTI) index it as a vulnerability object.
            return f"[vulnerability:name='{escaped}']"
        case "phone" | "social_handle" | "ens_name":
            login = escaped.split("/", 1)[-1] if "/" in escaped else escaped
            return f"[user-account:account_login='{login}']"
        case "ethereum_address" | "bitcoin_address" | "solana_address":
            return f"[cryptocurrency-wallet:address='{escaped}']"
        case "tx_hash":
            return f"[cryptocurrency-transaction:hash='{escaped}']"
        case _:
            return f"[artifact:description='{str(ioc_type)}:{escaped}']"


def _stix_attack_url(technique_id: str) -> str:
    base = technique_id.split(".")[0]
    if "." in technique_id:
        return f"https://attack.mitre.org/techniques/{base}/{technique_id.split('.')[1]}"
    return f"https://attack.mitre.org/techniques/{base}"


def _stix_identity(now: str) -> dict:
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'huntdeck')}",
        "created": now,
        "modified": now,
        "name": "HuntDeck",
        "description": "HuntDeck OSINT investigation hub",
        "identity_class": "system",
    }


def _stix_objects_for(result: InvestigationResponse, now: str) -> list[dict]:
    """Indicator + attack-patterns + indicates relationships for one IOC."""
    ioc_type = str(result.ioc.type)
    normalized = result.ioc.normalized

    indicator_id = (
        f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'huntdeck:{ioc_type}:{normalized}')}"
    )
    severity = str(result.risk.severity)
    labels = (
        ["malicious-activity"]
        if severity in {"high", "critical"}
        else (["suspicious"] if severity in {"low", "medium"} else [])
    )

    description = (
        f"HuntDeck investigation of {ioc_type} {normalized}. "
        f"RAW: {result.ioc.raw}. Risk {severity}/{result.risk.score}. "
        f"Sources: {', '.join(result.sources) or 'none'}. "
        f"MCP: {', '.join(result.mcp_servers_queried) or 'none'}. "
        f"BYOK: {result.used_byok}."
    )
    indicator = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": indicator_id,
        "created": now,
        "modified": now,
        "name": f"HuntDeck: {ioc_type} {normalized}",
        "description": description,
        "pattern": _stix_pattern(ioc_type, normalized),
        "pattern_type": "stix",
        "valid_from": now,
        "labels": labels,
        "confidence": int(result.risk.score),
    }

    objects: list[dict] = [indicator]
    for item in result.mappings.mitre_attack:
        technique_id = str(item.get("id", "")).strip()
        if not technique_id:
            continue
        attack_id = (
            f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_URL, f'mitre-attack:{technique_id}')}"
        )
        objects.append(
            {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": attack_id,
                "created": now,
                "modified": now,
                "name": str(item.get("name", technique_id)),
                "description": str(item.get("reason", "")),
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": technique_id,
                        "url": _stix_attack_url(technique_id),
                    }
                ],
            }
        )
        objects.append(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid.uuid5(uuid.NAMESPACE_URL, f'{indicator_id}:{attack_id}')}",
                "created": now,
                "modified": now,
                "relationship_type": "indicates",
                "source_ref": indicator_id,
                "target_ref": attack_id,
                "description": f"{normalized} indicates {technique_id}",
            }
        )

    return objects


def _render_stix(result: InvestigationResponse) -> str:
    """Render the investigation as a STIX 2.1 bundle (stdlib only)."""
    now = _stix_now()
    objects = [_stix_identity(now), *_stix_objects_for(result, now)]
    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }
    return json.dumps(bundle, indent=2)


def _render_stix_many(results: list[InvestigationResponse]) -> str:
    """One STIX 2.1 bundle for many IOCs: shared identity, per-IOC
    indicators, attack-patterns/relationships deduplicated by object id
    (the same technique indicated by 10 IOCs appears once)."""
    now = _stix_now()
    objects: list[dict] = [_stix_identity(now)]
    seen: set[str] = set()
    for result in results:
        for obj in _stix_objects_for(result, now):
            if obj["id"] in seen:
                continue
            seen.add(obj["id"])
            objects.append(obj)
    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }
    return json.dumps(bundle, indent=2)


@router.post("/bulk/text", response_model=BulkInvestigationResponse, status_code=status.HTTP_200_OK)
async def investigate_bulk_text(
    payload: BulkTextRequest,
    response: Response,
    user: CurrentUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
    quota_service=Depends(get_quota_service),
    store=Depends(get_quota_store),
    x_byok_providers: str | None = Header(default=None),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> BulkInvestigationResponse:
    """Bulk triage from raw pasted text (one IOC per line / comma separated).

    Parses server-side with the same rules as the console preview
    (split, trim, case-insensitive dedup first-seen, cap 25) and then runs
    the exact ``POST /investigations/bulk`` flow. ``truncated`` in the
    response is True when unique entries exceeded the cap. Empty after
    parsing -> 422 without consuming quota.

    ``Idempotency-Key`` (optional): mismo patron que ``POST /bulk`` (#48) —
    el retry de un SIEM que manda texto pegado reproduce la respuesta sin
    re-ejecutar la fan-out. Scope propio ("bulk-text") para no cruzar con
    el bulk JSON (el shape lleva ``truncated`` extra).
    """
    replay_response = _idempotency_replay(user, "bulk-text", idempotency_key)
    if replay_response is not None:
        return replay_response
    iocs, truncated = parse_bulk_text(payload.text)
    if not iocs:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="No IOCs found in the pasted text.",
        )
    result = await investigate_bulk(
        payload=BulkInvestigationRequest(iocs=iocs),
        response=response,
        user=user,
        settings=settings,
        orchestrator=orchestrator,
        quota_service=quota_service,
        store=store,
        x_byok_providers=x_byok_providers,
        idempotency_key=None,  # el scope/replay vive en ESTE handler (bulk-text)
    )
    result.truncated = truncated
    _idempotency_save(
        user, "bulk-text", idempotency_key, status.HTTP_200_OK, result.model_dump_json().encode()
    )
    return result


@router.post("/bulk", response_model=BulkInvestigationResponse, status_code=status.HTTP_200_OK)
async def investigate_bulk(
    payload: BulkInvestigationRequest,
    response: Response,
    user: CurrentUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
    quota_service=Depends(get_quota_service),
    store=Depends(get_quota_store),
    x_byok_providers: str | None = Header(default=None),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> BulkInvestigationResponse:
    """Investigate up to ``MAX_BULK_IOCS`` IOCs in one round-trip (alert triage / SOAR).

    Same quota and BYOK semantics as ``POST /investigations``, applied per IOC:
    malformed IOCs are reported as ``422`` errors without consuming quota, and
    quota exhaustion is reported per item as ``402``. Exact duplicates are
    investigated once (first-seen order) so a pasted alert list never burns
    quota twice. Investigations run with bounded concurrency and per-item
    isolation - one failing IOC or provider never fails the batch.
    Each successful investigation is persisted best-effort like the single
    endpoint so bulk results also land in history/stats.

    ``Idempotency-Key`` (optional, <=128 chars): a network retry with the same
    key replays the original response without re-running the OSINT fan-out
    (``X-Idempotent-Replay: true``) - the #32 dedup is WITHIN a batch, not
    across requests, and a retried 25-IOC alert used to burn the caller's
    daily quota a second time. Scoped to the caller's identity.
    """
    if idempotency_key is not None:
        idempotency_key = idempotency_key.strip()
    replay_response = _idempotency_replay(user, "bulk", idempotency_key)
    if replay_response is not None:
        return replay_response

    byok_providers = {
        provider.strip() for provider in (x_byok_providers or "").split(",") if provider.strip()
    }

    seen: set[str] = set()
    unique_iocs: list[str] = []
    for raw in payload.iocs:
        if raw not in seen:
            seen.add(raw)
            unique_iocs.append(raw)

    # (input index, error) so the final error list follows request order.
    errors: list[tuple[int, BulkItemError]] = []
    pending: list[tuple[int, str, QuotaDecision]] = []
    for index, raw in enumerate(unique_iocs):
        if parse_ioc(raw).type == IocType.UNKNOWN:
            errors.append(
                (index, BulkItemError(ioc=raw, status=422, detail="Unsupported or malformed IOC."))
            )
            continue
        decision = quota_service.reserve(user, settings.daily_free_quota, byok_providers)
        if not decision.allowed:
            errors.append(
                (
                    index,
                    BulkItemError(
                        ioc=raw,
                        status=402,
                        detail="Daily free quota exhausted. Configure BYOK to continue.",
                    ),
                )
            )
            continue
        pending.append((index, raw, decision))

    semaphore = asyncio.Semaphore(_BULK_CONCURRENCY)

    async def _investigate_one(raw: str, decision) -> InvestigationResponse:
        async with semaphore:
            result = await orchestrator.investigate(
                raw,
                used_byok=decision.used_byok,
                quota={
                    "free_queries_used": decision.free_queries_used,
                    "byok_queries_used": decision.byok_queries_used,
                    "reason": decision.reason,
                    "daily_free_quota": settings.daily_free_quota,
                },
            )
        try:
            store.save_investigation(user, result)
        except Exception:  # noqa: BLE001 - persistence must never break the response
            logger.exception("Failed to persist investigation")
        http_metrics.inc_investigation("bulk")
        return result

    outcomes = await asyncio.gather(
        *(_investigate_one(raw, decision) for _, raw, decision in pending),
        return_exceptions=True,
    )
    results: list[InvestigationResponse] = []
    for (index, raw, _), outcome in zip(pending, outcomes):
        if isinstance(outcome, Exception):
            logger.warning("bulk.investigation.failed", extra={"ioc": raw, "error": str(outcome)})
            errors.append(
                (index, BulkItemError(ioc=raw, status=500, detail="Investigation failed."))
            )
        else:
            results.append(outcome)

    errors.sort(key=lambda item: item[0])
    result = BulkInvestigationResponse(
        results=results,
        errors=[error for _, error in errors],
        summary=BulkSummary(
            requested=len(payload.iocs),
            unique=len(unique_iocs),
            succeeded=len(results),
            failed=len(errors),
        ),
    )
    # Solo los 200 se guardan para replay: los 4xx limpios no investigaron
    # nada (sin doble gasto que evitar) y reintentarlos es seguro.
    _idempotency_save(
        user, "bulk", idempotency_key, status.HTTP_200_OK, result.model_dump_json().encode()
    )
    return result


@router.post("", response_model=InvestigationResponse, status_code=status.HTTP_200_OK)
async def investigate_ioc(
    payload: InvestigationRequest,
    user: CurrentUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
    quota_service=Depends(get_quota_service),
    store=Depends(get_quota_store),
    x_byok_providers: str | None = Header(default=None),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> InvestigationResponse:
    replay_response = _idempotency_replay(user, "single", idempotency_key)
    if replay_response is not None:
        return replay_response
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
    http_metrics.inc_investigation("single")
    _idempotency_save(
        user, "single", idempotency_key, status.HTTP_200_OK, result.model_dump_json().encode()
    )
    return result
