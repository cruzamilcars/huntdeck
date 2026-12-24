from dataclasses import dataclass
from hashlib import sha256
from uuid import UUID

import jwt
from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import Settings, get_settings

bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class CurrentUser:
    user_id: str
    org_id: str
    email: str | None = None
    roles: tuple[str, ...] = ("analyst",)


def hash_api_key(key: str) -> str:
    """Hash a service API key for storage; the plaintext is never persisted."""
    return sha256(("huntdeck:" + key).encode()).hexdigest()


def _resolve_api_key_user(
    api_key: str,
) -> CurrentUser | None:
    """Resolve a service API key (X-API-Key / Bearer) to a user, or None.

    Uses the local store so service tokens work without Supabase.
    The org ALWAYS comes from the key's binding, never from the
    ``X-Org-Id`` header: otherwise a valid key of org A could read org B
    by sending the header (horizontal escalation, CWE-639).
    """
    from app.domain.quota.service import get_quota_store

    store = get_quota_store()
    bound_org = store.verify_api_key(hash_api_key(api_key))
    if bound_org is None:
        return None
    return CurrentUser(
        user_id="svc-api-key",
        org_id=bound_org,
        email="svc@api",
        roles=("service",),
    )


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    x_org_id: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
    settings: Settings = Depends(get_settings),
) -> CurrentUser:
    org_id = _normalize_org_id(x_org_id)

    if x_api_key:
        user = _resolve_api_key_user(x_api_key)
        if user is not None:
            return user
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
        )

    if not settings.supabase_jwt_secret:
        # Fail-closed: a deployment that forgot SUPABASE_JWT_SECRET must not
        # silently open every route to anonymous traffic (the previous
        # behavior). Local dev opts in explicitly with ALLOW_DEV_AUTH=1.
        if not settings.allow_dev_auth:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    "Authentication not configured: set SUPABASE_JWT_SECRET, or"
                    " ALLOW_DEV_AUTH=1 explicitly for local development."
                ),
            )
        return CurrentUser(
            user_id=_default_dev_user_id(),
            org_id=org_id,
            email="dev@local",
        )

    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token.",
        )

    try:
        claims = jwt.decode(
            credentials.credentials,
            settings.supabase_jwt_secret,
            algorithms=["HS256"],
            audience="authenticated",
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid bearer token.",
        ) from exc

    subject = claims.get("sub")
    if not subject:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token has no subject.",
        )

    return CurrentUser(
        user_id=str(subject),
        # La org sale SOLO del token firmado, jamas del header X-Org-Id
        # (misma doctrina que las API keys arriba, CWE-639): el header lo
        # controla el cliente, asi que rotarlo mintia un bucket de cuota
        # nuevo por request (investigaciones gratis ilimitadas ->
        # amplificacion de coste upstream) y permitia escribir filas bajo
        # orgs arbitrarias. user_metadata.default_org_id es el mismo claim
        # que lee la web (session.ts); sin claim -> org por defecto, que
        # es ademas lo que la web honesta enviaba (nunca manda el header
        # porque el claim no esta poblado): cero regresion.
        org_id=_jwt_org_id(claims) or _default_dev_org_id(),
        email=claims.get("email"),
        roles=tuple(claims.get("app_metadata", {}).get("roles", ["analyst"])),
    )


def _jwt_org_id(claims: dict) -> str | None:
    """Extrae la org vinculada dentro del token decodificado.

    Solo acepta strings no vacios de user_metadata.default_org_id; cualquier
    otra forma (claim ausente, tipo raro, vacio) devuelve None y el caller
    cae en la org por defecto - fail closed, nunca en el header.
    """
    meta = claims.get("user_metadata")
    if not isinstance(meta, dict):
        return None
    value = meta.get("default_org_id")
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _normalize_org_id(value: str | None) -> str:
    if value is None or not value.strip():
        return _default_dev_org_id()
    try:
        return str(UUID(value))
    except ValueError:
        return value.strip()


_DEV_ORG_ID = "00000000-0000-0000-0000-000000000001"
_DEV_USER_ID = "00000000-0000-0000-0000-000000000002"


def _default_dev_org_id() -> str:
    from app.core.config import get_settings

    settings = get_settings()
    if settings.supabase_url and (
        settings.supabase_service_role_key or settings.supabase_secret_key
    ):
        return _DEV_ORG_ID
    return "dev-org"


def _default_dev_user_id() -> str:
    from app.core.config import get_settings

    settings = get_settings()
    if settings.supabase_url and (
        settings.supabase_service_role_key or settings.supabase_secret_key
    ):
        return _DEV_USER_ID
    return "dev-user"
