"""Outbound webhooks for verdict-drift events (best-effort delivery).

When a watchlist re-check moves severity or score, HuntDeck POSTs a
signed JSON event to ``WEBHOOK_URL`` (HMAC-SHA256 in
``X-HuntDeck-Signature`` when ``WEBHOOK_SIGNING_SECRET`` is set) so SOAR /
chatops / ticketing react without polling. Delivery never breaks the
listing that triggered it: failures are logged and swallowed, timeout 5 s.
No retries (the next re-check re-detects nothing — drift is a one-shot
transition; at-most-once delivery is documented, not disguised).
"""

import asyncio
import hashlib
import hmac
import json
import logging
from datetime import UTC, datetime
from typing import Any

import httpx

logger = logging.getLogger(__name__)

# Referencias a las tasks de entrega en vuelo: sin el set, asyncio puede
# recolectar una task pendiente a mitad del POST (el loop no guarda refs de
# tasks fire-and-forget). discard al terminar = set siempre vacio en reposo.
_pending: set[asyncio.Task[bool]] = set()


def build_drift_payload(
    normalized_ioc: str,
    ioc_type: str,
    previous_severity: str | None,
    previous_score: int | None,
    severity: str,
    score: int,
) -> bytes:
    event = {
        "event": "verdict.changed",
        "ioc": normalized_ioc,
        "ioc_type": ioc_type,
        "previous_severity": previous_severity,
        "previous_score": previous_score,
        "severity": severity,
        "score": score,
        "changed_at": datetime.now(UTC).isoformat(),
    }
    return json.dumps(event, separators=(",", ":"), sort_keys=True).encode()


def sign_body(body: bytes, secret: str | None) -> str | None:
    if not secret:
        return None
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


async def post_webhook(
    url: str,
    body: bytes,
    signature: str | None,
    transport: httpx.BaseTransport | None = None,
) -> bool:
    """POST one signed event. Returns True on 2xx; never raises."""
    headers = {
        "Content-Type": "application/json",
        "X-HuntDeck-Event": "verdict.changed",
    }
    if signature:
        headers["X-HuntDeck-Signature"] = f"sha256={signature}"
    try:
        async with httpx.AsyncClient(timeout=5.0, transport=transport) as client:
            response = await client.post(url, content=body, headers=headers)
        return 200 <= response.status_code < 300
    except Exception:  # noqa: BLE001 - delivery must never break the caller
        logger.exception("webhook delivery failed")
        return False


async def maybe_notify_drift(
    settings: Any,
    *,
    normalized_ioc: str,
    ioc_type: str,
    previous_severity: str | None,
    previous_score: int | None,
    severity: str,
    score: int,
    transport: httpx.BaseTransport | None = None,
) -> bool:
    """Emit verdict.changed iff a previous verdict existed and it moved."""
    url = getattr(settings, "webhook_url", None)
    if not url:
        return False
    if previous_severity is None:
        return False  # first-ever check: nothing to drift from
    if severity == previous_severity and score == previous_score:
        return False
    body = build_drift_payload(
        normalized_ioc, ioc_type, previous_severity, previous_score, severity, score
    )
    signature = sign_body(body, getattr(settings, "webhook_signing_secret", None))
    return await post_webhook(url, body, signature, transport=transport)


def schedule_drift_notification(
    settings: Any,
    *,
    normalized_ioc: str,
    ioc_type: str,
    previous_severity: str | None,
    previous_score: int | None,
    severity: str,
    score: int,
    transport: httpx.BaseTransport | None = None,
) -> None:
    """Fire-and-forget: la entrega del webhook NO bloquea la respuesta del
    caller. Antes los call sites hacian ``await maybe_notify_drift(...)`` en
    el request path — un webhook lento retrasaba la respuesta del recheck o
    del GET de la watchlist hasta 5s por drift (un poller de SIEM se los
    comia todos). La entrega sigue siendo best-effort con timeout 5s y
    never-raises dentro de ``post_webhook``; aqui solo se deja de esperarla.
    Sin WEBHOOK_URL no se crea task (cero overhead en el camino frecuente).
    """
    if not getattr(settings, "webhook_url", None):
        return
    try:
        task = asyncio.create_task(
            maybe_notify_drift(
                settings,
                normalized_ioc=normalized_ioc,
                ioc_type=ioc_type,
                previous_severity=previous_severity,
                previous_score=previous_score,
                severity=severity,
                score=score,
                transport=transport,
            )
        )
    except RuntimeError:
        # Sin event loop (uso fuera de un handler async): entrega perdida
        # best-effort, nunca un crash por el webhook.
        logger.warning("drift notification skipped: no running event loop")
        return
    _pending.add(task)
    task.add_done_callback(_pending.discard)
