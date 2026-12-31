"""Verdict-drift webhooks: signed payload, gating, best-effort delivery."""

import asyncio
import hashlib
import hmac
import json

import httpx
import pytest

from app.core.config import Settings
from app.services import webhooks as webhooks_mod
from app.services.webhooks import (
    build_drift_payload,
    maybe_notify_drift,
    post_webhook,
    schedule_drift_notification,
    sign_body,
)


def _capture(status=200):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["headers"] = dict(request.headers)
        seen["body"] = request.content
        return httpx.Response(status)

    return seen, httpx.MockTransport(handler)


def test_sign_body_hmac_sha256() -> None:
    body = b'{"a":1}'
    sig = sign_body(body, "s3cret")
    assert sig == hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert sign_body(body, None) is None
    assert sign_body(body, "") is None


def test_build_drift_payload_shape() -> None:
    body = build_drift_payload("evil.example", "domain", "low", 12, "critical", 90)
    event = json.loads(body)
    assert event["event"] == "verdict.changed"
    assert event["ioc"] == "evil.example"
    assert event["previous_severity"] == "low"
    assert event["severity"] == "critical"
    assert event["score"] == 90
    assert event["changed_at"]


@pytest.mark.asyncio
async def test_delivery_posts_signed_event() -> None:
    seen, transport = _capture(204)
    ok = await post_webhook(
        "https://hooks.example/huntdeck",
        b'{"event":"verdict.changed"}',
        sign_body(b'{"event":"verdict.changed"}', "s3cret"),
        transport=transport,
    )
    assert ok is True
    assert seen["url"] == "https://hooks.example/huntdeck"
    assert seen["headers"]["x-huntdeck-event"] == "verdict.changed"
    expected = hmac.new(b"s3cret", b'{"event":"verdict.changed"}', hashlib.sha256).hexdigest()
    assert seen["headers"]["x-huntdeck-signature"] == f"sha256={expected}"


@pytest.mark.asyncio
async def test_delivery_failure_returns_false_never_raises() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)

    ok = await post_webhook(
        "https://hooks.example/x", b"{}", None, transport=httpx.MockTransport(boom)
    )
    assert ok is False


@pytest.mark.asyncio
async def test_maybe_notify_gating() -> None:
    seen, transport = _capture()
    base = dict(
        normalized_ioc="evil.example",
        ioc_type="domain",
        severity="critical",
        score=90,
    )
    # Sin URL configurada: nunca envia.
    assert (
        await maybe_notify_drift(
            Settings(webhook_url=None),
            previous_severity="low",
            previous_score=12,
            transport=transport,
            **base,
        )
        is False
    )
    # Primer check (sin previo): no es drift.
    assert (
        await maybe_notify_drift(
            Settings(webhook_url="https://hooks.example/x"),
            previous_severity=None,
            previous_score=None,
            transport=transport,
            **base,
        )
        is False
    )
    # Estable: no envia.
    assert (
        await maybe_notify_drift(
            Settings(webhook_url="https://hooks.example/x"),
            previous_severity="critical",
            previous_score=90,
            transport=transport,
            **base,
        )
        is False
    )
    assert "url" not in seen
    # Drift real: envia una vez.
    assert (
        await maybe_notify_drift(
            Settings(webhook_url="https://hooks.example/x", webhook_signing_secret="s3cret"),
            previous_severity="low",
            previous_score=12,
            transport=transport,
            **base,
        )
        is True
    )
    assert seen["url"] == "https://hooks.example/x"


@pytest.mark.asyncio
async def test_schedule_delivers_in_background() -> None:
    """Fire-and-forget: schedule NO espera el POST (la respuesta del caller
    no se retrasa por el webhook) y la entrega ocurre en la task de fondo."""
    seen, transport = _capture(204)
    schedule_drift_notification(
        Settings(webhook_url="https://hooks.example/huntdeck", webhook_signing_secret=None),
        normalized_ioc="evil.example",
        ioc_type="domain",
        previous_severity="low",
        previous_score=12,
        severity="critical",
        score=90,
        transport=transport,
    )
    # La task corre en el loop del test: esperar el set _pending (referencia
    # viva de las tasks en vuelo) hasta que la entrega termine.
    while webhooks_mod._pending:
        await asyncio.sleep(0)
    assert seen["url"] == "https://hooks.example/huntdeck"
    assert seen["headers"]["x-huntdeck-event"] == "verdict.changed"


@pytest.mark.asyncio
async def test_schedule_sin_url_no_crea_task() -> None:
    """Sin WEBHOOK_URL: schedule no crea task ni entrega (cero overhead en
    el camino frecuente)."""
    seen, transport = _capture()
    schedule_drift_notification(
        Settings(webhook_url=None),
        normalized_ioc="evil.example",
        ioc_type="domain",
        previous_severity="low",
        previous_score=12,
        severity="critical",
        score=90,
        transport=transport,
    )
    await asyncio.sleep(0)
    assert seen.get("url") is None
    assert not webhooks_mod._pending
