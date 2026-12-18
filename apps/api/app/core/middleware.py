from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from threading import Lock
from typing import Callable

from fastapi import Request, Response, status
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import Settings

# Techo del dict de identidades del rate limiter: al alcanzarlo se barren
# las entradas sin actividad en la ventana actual (amortizado, O(n) cada
# ~max identidades nuevas).
_MAX_TRACKED_IDENTITIES = 1024


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        # HSTS solo cuando la respuesta realmente viaja por TLS (directo o
        # detrás de un proxy que reenvía el proto): en dev HTTP el header
        # obligaría al navegador a exigir HTTPS para la API local.
        proto = request.headers.get("x-forwarded-proto") or request.url.scheme
        if proto == "https":
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Per-identity sliding-window rate limiter.

    Anonymous traffic is bucketed per client IP. Requests carrying an
    ``X-API-Key`` service credential get their own, much larger bucket (the
    key itself is validated downstream; here only its fingerprint shapes the
    identity) so SIEM/CI integrations do not compete with browser traffic.
    """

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
            # Los identificadores nunca se borraban: con IPs rotadas (IPv6
            # da 2^64) el dict crecía sin techo - agotamiento de memoria
            # sin gastar cuota. Barrido amortizado cuando el dict crece.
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
                # Retry-After: segundos hasta que el hit mas viejo salga de
                # la ventana. Sin el, los clientes reintentan a ciegas y
                # queman la ventana entera en un loop de 429.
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
