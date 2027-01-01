"""Rate limit por Bearer JWT: bucket PROPIO por el claim `sub` (el user_id
del token) — los tokens ROTAN cada hora (el fingerprint del token crudo
seria bypaseable rotando; el sub es la identidad estable). Sin el branch,
los usuarios autenticados compartian el bucket anonimo con toda su IP:
detras de un NAT corporativo, un usuario saturado limitaba a todos.
"""

import jwt as pyjwt
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.middleware import RateLimitMiddleware

SECRET = "test-secret-rate-limit-bearer"


def _make_token(sub: str) -> str:
    return pyjwt.encode(
        {"sub": sub, "role": "authenticated"},
        SECRET,
        algorithm="HS256",
    )


def _app() -> TestClient:
    from fastapi import FastAPI

    from app.core.middleware import SecurityHeadersMiddleware

    settings = Settings(
        supabase_jwt_secret=SECRET,
        rate_limit_per_minute=3,
    )
    app = FastAPI()
    app.add_middleware(RateLimitMiddleware, settings=settings)
    app.add_middleware(SecurityHeadersMiddleware)

    @app.get("/ping")
    async def ping() -> dict[str, str]:
        return {"ok": "1"}

    return TestClient(app)


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_bearer_bucket_por_sub() -> None:
    """El mismo sub con tokens REFRESCADOS (firma distinta, mismo payload
    salvo iat/exp) comparte bucket — la identidad es el sub, no el token."""
    client = _app()
    # Tokens "refrescados" del mismo usuario: mismo sub, firma distinta.
    token_a = pyjwt.encode(
        {"sub": "user-1", "role": "authenticated", "iat": 1000},
        SECRET,
        algorithm="HS256",
    )
    token_b = pyjwt.encode(
        {"sub": "user-1", "role": "authenticated", "iat": 2000},
        SECRET,
        algorithm="HS256",
    )
    assert token_a != token_b, "el fixture debe simular tokens refrescados"

    for _ in range(3):
        assert client.get("/ping", headers=_headers(token_a)).status_code == 200
    # El token refrescado del MISMO sub comparte bucket: 4º request -> 429.
    refreshed = client.get("/ping", headers=_headers(token_b))
    assert refreshed.status_code == 429


def test_usuarios_distintos_buckets_distintos() -> None:
    """Dos usuarios autenticados NO comparten bucket: el flood de uno no
    limita al otro (el vector NAT)."""
    client = _app()
    token_1 = pyjwt.encode({"sub": "user-1"}, SECRET, algorithm="HS256")
    token_2 = pyjwt.encode({"sub": "user-2"}, SECRET, algorithm="HS256")

    for _ in range(3):
        assert client.get("/ping", headers=_headers(token_1)).status_code == 200

    # user-2 con su propio bucket: 200, no 429.
    assert client.get("/ping", headers=_headers(token_2)).status_code == 200


def test_token_invalido_cae_al_bucket_de_ip() -> None:
    """Un token que no firma -> bucket de IP (fail-closed al compartido):
    un atacante con tokens basura no obtiene buckets propios."""
    client = _app()
    for _ in range(3):
        r = client.get("/ping", headers={"Authorization": "Bearer garbage-token"})
        assert r.status_code == 200, "los tokens basura no deben 401 aqui (la auth es downstream)"
    # El 4º request desde la misma IP (con o sin token) -> 429 compartido.
    assert client.get("/ping").status_code == 429


def test_sin_jwt_el_anonimo_sigue_por_ip() -> None:
    """Sin Bearer, el bucket anonimo por IP funciona como siempre (regresion
    del branch nuevo: el anonimo no debe obtener bucket por fingerprint)."""
    client = _app()
    for _ in range(3):
        assert client.get("/ping").status_code == 200
    assert client.get("/ping").status_code == 429
