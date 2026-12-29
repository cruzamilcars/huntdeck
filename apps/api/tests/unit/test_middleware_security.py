"""Security middleware: response headers (incl. HSTS solo bajo TLS) y el
techo de memoria del rate limiter (identidades nunca se borraban -> un
atacante rotando IPs crecía el dict sin límite)."""

from datetime import UTC, datetime, timedelta

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.middleware import (
    _MAX_TRACKED_IDENTITIES,
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
)


def _app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    app = FastAPI()
    app.add_middleware(RateLimitMiddleware, settings=settings)
    app.add_middleware(SecurityHeadersMiddleware)

    @app.get("/ping")
    async def ping() -> dict[str, str]:
        return {"ok": "1"}

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


def test_security_headers_present() -> None:
    client = TestClient(_app())
    response = client.get("/ping")
    assert response.status_code == 200
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert "geolocation=()" in response.headers["Permissions-Policy"]
    # CSP cerrada (CWE-1021): la API sirve JSON, nunca carga subrecursos ni
    # debe renderizarse en un frame. base-uri y form-action NO heredan de
    # default-src: sin declararlos quedan abiertos.
    csp = response.headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "base-uri 'none'" in csp
    assert "form-action 'none'" in csp


def test_csp_excludes_interactive_docs_routes() -> None:
    """/docs y /redoc son HTML interactivo (Swagger UI: scripts inline y
    CDN). Sin CSP quedan como estaban: romperlas con default-src 'none'
    seria una regresion sin beneficio de seguridad real. La API real
    (JSON) SI lleva la politica completa."""
    client = TestClient(_app())
    docs = client.get("/docs")
    assert docs.status_code == 200
    assert "Content-Security-Policy" not in docs.headers
    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    assert "Content-Security-Policy" not in openapi.headers
    # Y un endpoint real de la API la conserva.
    ping = client.get("/ping")
    assert "Content-Security-Policy" in ping.headers


def test_hsts_only_over_https() -> None:
    client = TestClient(_app())
    # HTTP puro (dev local): sin HSTS, para no obligar HTTPS a la API local.
    plain = client.get("/ping")
    assert "Strict-Transport-Security" not in plain.headers
    # Detrás de un proxy TLS: X-Forwarded-Proto https -> HSTS.
    tls = client.get("/ping", headers={"X-Forwarded-Proto": "https"})
    assert tls.headers["Strict-Transport-Security"] == ("max-age=63072000; includeSubDomains")


def test_rate_limit_exhausts_per_identity() -> None:
    settings = Settings(rate_limit_per_minute=2)
    client = TestClient(_app(settings))
    assert client.get("/ping").status_code == 200
    assert client.get("/ping").status_code == 200
    limited = client.get("/ping")
    assert limited.status_code == 429
    assert limited.json()["detail"] == "Rate limit exceeded."


def test_rate_limit_headers_on_success_and_429() -> None:
    settings = Settings(rate_limit_per_minute=3)
    client = TestClient(_app(settings))

    first = client.get("/ping")
    assert first.headers["X-RateLimit-Limit"] == "3"
    assert first.headers["X-RateLimit-Remaining"] == "2"

    second = client.get("/ping")
    assert second.headers["X-RateLimit-Remaining"] == "1"

    assert client.get("/ping").status_code == 200
    limited = client.get("/ping")
    assert limited.status_code == 429
    assert limited.headers["X-RateLimit-Limit"] == "3"
    assert limited.headers["X-RateLimit-Remaining"] == "0"
    retry_after = int(limited.headers["Retry-After"])
    assert 1 <= retry_after <= 60


def test_rate_limit_evicts_stale_identities() -> None:
    """Un atacante rotando IPs no debe crecer el dict sin techo: al llegar
    al máximo se barren las identidades sin actividad en la ventana."""
    mw = RateLimitMiddleware(None, Settings(rate_limit_per_minute=10_000))
    now = datetime.now(UTC)

    # Rellenar hasta el techo con identidades viejas (fuera de la ventana).
    stale_time = now - timedelta(minutes=5)
    for i in range(_MAX_TRACKED_IDENTITIES):
        mw._hits[f"10.0.0.{i % 256}.{i // 256}"] = [stale_time]

    request = type(
        "R",
        (),
        {
            "url": type("U", (), {"path": "/ping"})(),
            "headers": {},
            "client": type("C", (), {"host": "fresh-ip"})(),
        },
    )

    # dispatch es async; correr el barrido directamente (la parte sincrónica
    # vive en dispatch, así que simulamos una llamada real con asyncio).
    import asyncio

    async def call_next(_request):
        from fastapi import Response

        return Response(status_code=200)

    asyncio.run(mw.dispatch(request, call_next))

    # Las identidades rancias fueron barridas; la nueva queda viva.
    assert len(mw._hits) <= _MAX_TRACKED_IDENTITIES
    assert "fresh-ip" in mw._hits
    assert all(key == "fresh-ip" for key in mw._hits)


def test_rate_limit_health_exempt() -> None:
    client = TestClient(_app(Settings(rate_limit_per_minute=1)))
    for _ in range(10):
        assert client.get("/health").status_code == 200


def test_cors_preflight_allows_idempotency_key() -> None:
    """El console es cross-origin (web :3000 -> API :8000): el POST con el
    header custom Idempotency-Key dispara un preflight OPTIONS. Sin
    permitirlo en Access-Control-Allow-Headers, el preflight rechaza y la
    investigacion nunca ejecuta (el E2E lo detecto en #50)."""
    from app.main import app

    client = TestClient(app)
    preflight = client.options(
        "/api/v1/investigations",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "idempotency-key",
        },
    )
    assert preflight.status_code == 200, preflight.text
    allowed = preflight.headers.get("access-control-allow-headers", "")
    assert "idempotency-key" in allowed.lower(), allowed
