import json
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from threading import Lock
from typing import Callable

from fastapi import Request, Response, status
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import Settings

_MAX_TRACKED_IDENTITIES = 1024
# Techo del dict de identidades del rate limiter: al alcanzarlo se barren
# las entradas sin actividad en la ventana actual (amortizado, O(n) cada
# ~max identidades nuevas).

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        # CSP para proteger contra clickjacking (UI redressing) y otros ataques de framing
        # La política permite que la app solo sea embebida por sí misma (top-level)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "base-uri 'none'; "
            "form-action 'self'; "
            "object-src 'none'; "
            "frame-ancestors 'none';"
        )
        # HSTS solo cuando la respuesta viaja por TLS (directo o detrás de un proxy que reenvía HTTPS)
        proto = request.headers.get("x-forwarded-proto") or request.url.scheme
        if proto == "https":
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Per-identity sliding-window rate limiter..."""

    def __init__(self, app, settings: Settings) -> None:
        super().__init__(app)
        self.settings = settings
        self._lock = Lock()
        self._hits: dict[str, deque[datetime]] = defaultdict(deque)

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if request.url.path == "/health":
            return await call_next(request)

        identity, limit = self._identity_and_limit(request)
        now = datetime.now(UTC)
        window_start = now - timedelta(minutes=1)

        with self._lock:
            if len(self._hits) >= _MAX_TRACKED_IDENTITIES:
                stale = [
                    key for key, hits in self._hits.items() if not hits or hits[-1] < window_start
                ]
                for key in stale:
                    del self._hits[key]

            hits = self._hits[identity]
            while hits and hits[0] < window_start:
                hits.popleft()
            if len(hits) >= limit:
                retry_after = max(1, int((hits[0] + timedelta(minutes=1) - now).total_seconds()))
                response = Response(
                    content='{"detail":"Rate limit exceeded."}',
                    media_type="application/json",
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                )
                response.headers["Retry-After"] = str(retry_after)
                self._set_limit_headers(response, limit, 0)
                return response
            hits.append(now)
            remaining = max(0, limit - len(hits))

        response = await call_next(request)
        self._set_limit_headers(response, limit, remaining)
        return response

    @staticmethod
    def _set_limit_headers(response: Response, limit: int, remaining: int) -> None:
        response.headers["X-RateLimit-Limit"] = str(limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)

    def _identity_and_limit(self, request: Request) -> tuple[str, int]:
        api_key = request.headers.get("x-api-key")
        if api_key:
            fingerprint = sha256(api_key.encode()).hexdigest()[:12]
            return f"key:{fingerprint}", self.settings.service_rate_limit_per_minute
        client = request.client.host if request.client else "unknown"
        return client, self.settings.rate_limit_per_minute


class BodyTooLarge(Exception):
    """Streamed body exceeded the cap; BodySizeLimitMiddleware answers 413."""


class BodySizeLimitMiddleware:
    """Reject oversized request bodies before any handler reads them.

    Two paths to an honest ``413``: a ``Content-Length`` over the cap is
    refused up front (the body is never read at all), and bodies without a
    usable header (chunked or lying clients) are counted as they stream in.
    A truncated read would surface later as a misleading ``400`` parse
    error instead of naming the real problem.
    """

    def __init__(self, app: Callable, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        declared = _content_length(scope)
        if declared is not None and declared > self.max_bytes:
            await self._send_413(send)
            return

        received = 0

        async def guarded_receive() -> dict:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise BodyTooLarge
            return message

        try:
            await self.app(scope, guarded_receive, send)
        except BodyTooLarge:
            await self._send_413(send)

    async def _send_413(self, send: Callable) -> None:
        body = json.dumps(
            {"detail": f"Request body exceeds the {self.max_bytes} byte limit."}
        ).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


def _content_length(scope: dict) -> int | None:
    for name, value in scope.get("headers", []):
        if name == b"content-length":
            try:
                return int(value)
            except ValueError:
                return None
    return None
