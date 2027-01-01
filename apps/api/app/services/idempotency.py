"""Idempotency-Key para los endpoints que consumen cuota OSINT (patron
Stripe): ``POST /investigations/bulk`` (#48), ``POST /investigations``
(#49), ``POST /watchlist/{ioc}/recheck`` (#53) y ``POST
/investigations/bulk/text`` (#56).

Un retry de red en cualquiera de ellos re-ejecutaba la fan-out OSINT
completa (12+ providers por IOC) y quemaba la cuota diaria del caller
otra vez: el dedup de #32 es DENTRO del batch, no entre requests. Con
``Idempotency-Key``, el retry reproduce la respuesta original sin volver
a investigar (header ``X-Idempotent-Replay: true``).

Diseno:
- Scope ``(identity, scope|key)``: la identity es ``user_id:org_id`` del
  caller y el scope separa endpoints (bulk/bulk-text/single/recheck no
  cruzan shapes ni semantica). Dos clientes con la misma key nunca
  colisionan (ni pueden leer la respuesta del otro - CWE-639 hermana).
- Backend por configuracion: sin ``REDIS_URL`` el store es en memoria
  (proceso unico, 1 worker); con ``REDIS_URL`` los replays sobreviven al
  restart del proceso (un restart entre el request original y el retry
  perdía el replay y el retry re-ejecutaba = doble cuota). La interfaz
  get/put es identica — el handler no cambia.
- Techo de memoria y barrido amortizado en el store en memoria, mismo
  patron del rate limiter (``middleware.py``).
- Techo PER-IDENTITY (en memoria): un caller autenticado no desplaza los
  replays de otros (CWE-770, #52). En Redis el TTL 24h hace el trabajo
  (las keys expiran solas; el techo lo fija maxmemory del operador).
- TTL 24h: pasado ese tiempo la key expira y un retry vuelve a ejecutar
  (el resultado de un triage viejo no debe revivir un dia despues).
"""

import base64
import json
from abc import ABC, abstractmethod
from datetime import UTC, datetime, timedelta
from threading import Lock

from app.core.config import Settings, get_settings

_MAX_ENTRIES = 1024
_MAX_PER_IDENTITY = 64
_TTL = timedelta(hours=24)
_TTL_SECONDS = int(_TTL.total_seconds())
_MAX_KEY_LEN = 128
_REDIS_PREFIX = "huntdeck:idempotency:"


def max_key_length() -> int:
    return _MAX_KEY_LEN


class IdempotencyBackend(ABC):
    """Interfaz del backend de replay: get/put por (identity, scoped_key)."""

    @abstractmethod
    def get(self, identity: str, scoped_key: str) -> tuple[int, bytes] | None:
        """Respuesta guardada, o None (miss/expirada)."""

    @abstractmethod
    def put(self, identity: str, scoped_key: str, status_code: int, body: bytes) -> None:
        """Guarda la respuesta para replay."""


class InMemoryIdempotencyBackend(IdempotencyBackend):
    """Backend en memoria (proceso unico, 1 worker). Los replays se pierden
    con el restart — para sobrevivirlo, REDIS_URL."""

    def __init__(self) -> None:
        self._lock = Lock()
        # (identity, key) -> (status_code, body, stored_at)
        self._entries: dict[tuple[str, str], tuple[int, bytes, datetime]] = {}

    def get(self, identity: str, scoped_key: str) -> tuple[int, bytes] | None:
        with self._lock:
            entry = self._entries.get((identity, scoped_key))
            if entry is None:
                return None
            status_code, body, at = entry
            if datetime.now(UTC) - at > _TTL:
                del self._entries[(identity, scoped_key)]
                return None
            return status_code, body

    def put(self, identity: str, scoped_key: str, status_code: int, body: bytes) -> None:
        with self._lock:
            now = datetime.now(UTC)
            if len(self._entries) >= _MAX_ENTRIES and (identity, scoped_key) not in self._entries:
                cutoff = now - _TTL
                stale = [k for k, (_, _, at) in self._entries.items() if at < cutoff]
                for k in stale:
                    del self._entries[k]
                if len(self._entries) >= _MAX_ENTRIES:
                    oldest = min(self._entries, key=lambda k: self._entries[k][2])
                    del self._entries[oldest]
            # Techo per-identity: el flood de keys nuevas de UN caller
            # desplaza SUS keys viejas, nunca las de otro caller (CWE-770).
            if (identity, scoped_key) not in self._entries:
                own = [k for k in self._entries if k[0] == identity]
                if len(own) >= _MAX_PER_IDENTITY:
                    oldest_own = min(own, key=lambda k: self._entries[k][2])
                    del self._entries[oldest_own]
            self._entries[(identity, scoped_key)] = (status_code, body, now)


class RedisIdempotencyBackend(IdempotencyBackend):
    """Backend Redis (los replays sobreviven al restart del proceso). Los
    replays de <24h viven con TTL; el techo lo fija maxmemory del operador
    (el per-identity cap es un detalle del store en memoria)."""

    def __init__(self, url: str) -> None:
        import redis  # noqa: PLC0415 - dependencia opcional, como cache.py

        self._redis = redis.Redis.from_url(url)
        self._prefix = _REDIS_PREFIX

    def _full_key(self, identity: str, scoped_key: str) -> str:
        return f"{self._prefix}{identity}:{scoped_key}"

    def get(self, identity: str, scoped_key: str) -> tuple[int, bytes] | None:
        raw = self._redis.get(self._full_key(identity, scoped_key))
        if raw is None:
            return None
        try:
            entry = json.loads(raw)
            return entry["status"], base64.b64decode(entry["body"])
        except (TypeError, ValueError, KeyError):
            return None

    def put(self, identity: str, scoped_key: str, status_code: int, body: bytes) -> None:
        payload = json.dumps(
            {
                "status": status_code,
                "body": base64.b64encode(body).decode("ascii"),
            }
        )
        self._redis.set(self._full_key(identity, scoped_key), payload, ex=_TTL_SECONDS)


class IdempotencyStore(IdempotencyBackend):
    """Facade: delega en el backend configurado (Redis si REDIS_URL, memoria
    si no). La interfaz get/put es identica — el handler no cambia."""

    def __init__(self, backend: IdempotencyBackend) -> None:
        self._backend = backend

    def get(self, identity: str, scoped_key: str) -> tuple[int, bytes] | None:
        return self._backend.get(identity, scoped_key)

    def put(self, identity: str, scoped_key: str, status_code: int, body: bytes) -> None:
        self._backend.put(identity, scoped_key, status_code, body)


_store: IdempotencyStore | None = None


def get_idempotency_store() -> IdempotencyStore:
    """Backend por configuracion: Redis si REDIS_URL (replays sobreviven al
    restart), memoria si no (proceso unico). Mismo patron que
    ``cache.get_cache_backend``."""
    global _store
    if _store is None:
        settings: Settings = get_settings()
        if settings.redis_url:
            try:
                _store = IdempotencyStore(RedisIdempotencyBackend(settings.redis_url))
            except RuntimeError as exc:
                # redis no instalado: memoria, como cache.py.
                import logging

                logging.getLogger(__name__).warning(
                    "idempotency.backend.fallback", extra={"error": str(exc)}
                )
                _store = IdempotencyStore(InMemoryIdempotencyBackend())
        else:
            _store = IdempotencyStore(InMemoryIdempotencyBackend())
    return _store
