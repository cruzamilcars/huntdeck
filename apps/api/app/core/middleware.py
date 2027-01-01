import json
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from threading import Lock
from typing import Callable

import jwt
from fastapi import Request, Response, status
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import Settings

# Techo del dict de identidades del rate limiter: al alcanzarlo se barren
# las entradas sin actividad en la ventana actual (amortizado, O(n) cada
# ~max identidades nuevas).
_MAX_TRACKED_IDENTITIES = 1024


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    # Rutas de documentacion interactiva (Swagger UI / ReDoc): HTML+JS con
    # scripts inline y CDN, montados por FastAPI para desarrolladores. Sin
    # CSP quedan como estaban (sin header); romperlas con default-src
    # 'none' seria una regresion visible sin beneficio de seguridad real.
    _DOCS_PREFIXES = ("/docs", "/redoc", "/openapi.json")

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        # CSP: X-Frame-Options ya bloquea el framing en navegadores viejos,
        # pero frame-ancestors es la directiva moderna (y la unica que
        # cubre el caso de multiples niveles de anidamiento). Una API que
        # sirve JSON nunca debe renderizarse dentro de un frame: la
        # respuesta puede terminar en el navegador (descarga de un export,
        # error con traceback en dev) y ahi el clickjacking es real
        # (CWE-1021). 'none' por la misma razon que X-Frame-Options: DENY.
        # default-src 'none' porque la API no carga subrecursos (JSON puro);
        # base-uri y form-action NO heredan de default-src, se declaran.
        # Se entrega como header HTTP: los navegadores ignoran
        # frame-ancestors dentro de un <meta http-equiv> por spec.
        # /docs, /redoc y /openapi.json (HTML interactivo de dev-tools)
        # quedan excluidos: sin CSP, como estaban, sin romper Swagger UI.
        if not request.url.path.startswith(self._DOCS_PREFIXES):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
            )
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
        # Bearer JWT: bucket PROPIO por el claim `sub` (el user_id del token)
        # — los tokens ROTAN cada hora (el fingerprint del token crudo seria
        # bypaseable rotando; el sub es la identidad estable). Sin el branch,
        # los usuarios autenticados compartian el bucket anonimo con toda su
        # IP: detras de un NAT corporativo, un usuario saturado limitaba a
        # todos. El token se decodifica SIN verificar firma (la auth es
        # downstream, #20/#32): aqui solo se extrae el sub para shaped la
        # identidad — un token invalido cae al bucket de su IP (fail-closed
        # al bucket compartido).
        bearer = request.headers.get("authorization")
        if bearer and bearer.lower().startswith("bearer ") and self.settings.supabase_jwt_secret:
            token = bearer[7:].strip()
            try:
                claims = jwt.decode(
                    token,
                    self.settings.supabase_jwt_secret,
                    algorithms=["HS256"],
                    audience="authenticated",
                    options={"verify_signature": True, "verify_aud": False},
                )
                sub = claims.get("sub")
                if sub:
                    return f"bearer:{sub}", self.settings.rate_limit_per_minute
            except jwt.PyJWTError:
                pass  # token invalido: bucket de IP (como anonimo)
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
