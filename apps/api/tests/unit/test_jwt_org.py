"""CWE-639 en el path JWT: la org efectiva sale del token firmado.

El header X-Org-Id lo controla el cliente: si el path JWT lo acepta,
rotarlo mints un bucket de cuota (org, user) nuevo por request ->
investigaciones gratis ilimitadas y amplificacion de coste upstream.
Misma doctrina que el binding de las API keys (test_api_keys.py).

Llamadas directas a get_current_user con un Settings propio: sin
TestClient, sin red, sin cuota.
"""

import asyncio

import jwt as pyjwt
import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

from app.core.config import Settings
from app.core.security import get_current_user

SECRET = "test-secret"


def _token(org: str | None, sub: str = "user-1") -> str:
    claims: dict = {"sub": sub, "email": "analyst@example.com", "aud": "authenticated"}
    if org is not None:
        claims["user_metadata"] = {"default_org_id": org}
    return pyjwt.encode(claims, SECRET, algorithm="HS256")


async def _user(token: str, x_org_id: str | None = None):
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
    return await get_current_user(
        credentials=credentials,
        x_org_id=x_org_id,
        x_api_key=None,
        settings=Settings(supabase_jwt_secret=SECRET),
    )


def test_header_cannot_override_token_org() -> None:
    """Token de la org real + header de la org victima -> org real."""
    user = asyncio.run(_user(_token("org-real"), x_org_id="org-victim"))
    assert user.org_id == "org-real"
    assert user.user_id == "user-1"


def test_header_ignored_when_token_has_no_org() -> None:
    """Sin claim en el token el header tampoco manda: org por defecto."""
    user = asyncio.run(_user(_token(None), x_org_id="org-rotated"))
    # Settings sin supabase_url -> org dev por defecto (fail closed).
    assert user.org_id == "dev-org"


def test_token_org_used_without_header() -> None:
    user = asyncio.run(_user(_token("org-real")))
    assert user.org_id == "org-real"


def test_quota_bucket_stable_across_header_rotation() -> None:
    """La economia del fix: rotar X-Org-Id ya no multiplica buckets."""
    token = _token("org-real")
    first = asyncio.run(_user(token, x_org_id="org-aaaa"))
    second = asyncio.run(_user(token, x_org_id="org-bbbb"))
    third = asyncio.run(_user(token, x_org_id=None))
    assert first.org_id == second.org_id == third.org_id == "org-real"


def test_malformed_claim_falls_back_to_default_org() -> None:
    """Claim no string / vacio -> org por defecto, nunca el header."""
    claims = {
        "sub": "user-1",
        "aud": "authenticated",
        "user_metadata": {"default_org_id": ["not", "a", "string"]},
    }
    token = pyjwt.encode(claims, SECRET, algorithm="HS256")
    user = asyncio.run(_user(token, x_org_id="org-evil"))
    assert user.org_id == "dev-org"

    claims["user_metadata"] = {"default_org_id": "   "}
    token = pyjwt.encode(claims, SECRET, algorithm="HS256")
    user = asyncio.run(_user(token, x_org_id="org-evil"))
    assert user.org_id == "dev-org"


def test_invalid_token_still_401() -> None:
    """El endurecimiento no abre otra via: tokens rotos siguen en 401."""
    with pytest.raises(HTTPException) as exc:
        asyncio.run(_user("not-a-jwt"))
    assert exc.value.status_code == 401
