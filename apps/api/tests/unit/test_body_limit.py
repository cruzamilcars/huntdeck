"""BodySizeLimitMiddleware: honest 413 before any handler reads the body.

Mostly direct-ASGI tests (no HTTP client, no quota, no state): both
refusal paths and the pass-through cases. The last test wires the real
app and asserts the 413 still carries the security headers, proving the
middleware sits innermost as intended.
"""

import asyncio
import json

from app.core.middleware import BodySizeLimitMiddleware

MAX = 1024


def _scope(headers: list[tuple[bytes, bytes]]) -> dict:
    return {
        "type": "http",
        "method": "POST",
        "path": "/x",
        "headers": headers,
        "query_string": b"",
    }


async def _call(chunks: list[bytes], headers: list[tuple[bytes, bytes]]) -> list[dict]:
    """Run the middleware over a fake inner app that echoes the byte count."""
    sent: list[dict] = []
    state = {"consumed": 0, "inner_called": False}

    async def receive() -> dict:
        if state["consumed"] >= len(chunks):
            return {"type": "http.disconnect"}
        index = state["consumed"]
        state["consumed"] += 1
        return {
            "type": "http.request",
            "body": chunks[index],
            "more_body": index < len(chunks) - 1,
        }

    async def send(message: dict) -> None:
        sent.append(message)

    async def inner(scope: dict, inner_receive, inner_send) -> None:
        state["inner_called"] = True
        total = 0
        while True:
            message = await inner_receive()
            if message["type"] != "http.request":
                break
            total += len(message.get("body", b""))
            if not message.get("more_body"):
                break
        await inner_send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await inner_send(
            {"type": "http.response.body", "body": json.dumps({"len": total}).encode()}
        )

    middleware = BodySizeLimitMiddleware(inner, max_bytes=MAX)
    await middleware(_scope(headers), receive, send)
    sent.append({"inner_called": state["inner_called"]})  # type: ignore[dict-item]
    return sent


def test_declared_content_length_over_cap_is_413_without_reading() -> None:
    sent = asyncio.run(
        _call(
            chunks=[b"x" * 10],
            headers=[(b"content-length", str(MAX + 1).encode())],
        )
    )
    assert sent[0]["status"] == 413
    detail = json.loads(sent[1]["body"])["detail"]
    assert str(MAX) in detail
    # The body was never handed to the app at all.
    assert sent[2]["inner_called"] is False


def test_streamed_body_over_cap_is_413() -> None:
    # No content-length header (chunked/lying client): counted as it streams.
    sent = asyncio.run(_call(chunks=[b"x" * 700, b"x" * 700], headers=[]))
    assert sent[0]["status"] == 413
    assert sent[2]["inner_called"] is True  # refused mid-stream, not up front


def test_body_at_exact_cap_passes() -> None:
    sent = asyncio.run(_call(chunks=[b"x" * 600, b"x" * 424], headers=[]))
    assert sent[0]["status"] == 200
    assert json.loads(sent[1]["body"])["len"] == MAX


def test_small_body_with_content_length_passes() -> None:
    sent = asyncio.run(_call(chunks=[b"hello"], headers=[(b"content-length", b"5")]))
    assert sent[0]["status"] == 200
    assert json.loads(sent[1]["body"])["len"] == 5


def test_app_rejects_oversized_body_with_413_and_security_headers() -> None:
    from fastapi.testclient import TestClient

    from app.main import app

    client = TestClient(app)
    response = client.post(
        "/api/v1/investigations",
        content=b"x" * (2 * 1024 * 1024),
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413
    # Innermost placement: the 413 still passes through SecurityHeaders.
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert "limit" in response.json()["detail"]
