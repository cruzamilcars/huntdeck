"""Idempotency-Key para ``POST /investigations/bulk`` (patron Stripe).

Un retry de red en un bulk de 25 IOCs re-ejecutaba la fan-out OSINT
completa (12+ providers por IOC) y quemaba la cuota diaria del caller
otra vez: el dedup de #32 es DENTRO del batch, no entre requests. Con
``Idempotency-Key``, el retry reproduce la respuesta original sin volver
a investigar (header ``X-Idempotent-Replay: true``).

Diseno:
- Scope ``(identity, key)``: la identity es ``user_id:org_id`` del caller,
  asi dos clientes que elijan la misma key nunca colisionan (ni pueden
  leer la respuesta del otro - CWE-639 hermana).
- Techo de memoria y barrido amortizado, mismo patron del rate limiter
  (``middleware.py``): ``_MAX_ENTRIES`` entradas; si aun asi sigue lleno
  de keys nuevas, sale la mas vieja por timestamp (techo duro, nunca
  crece sin techo).
- Techo PER-IDENTITY (``_MAX_PER_IDENTITY``): sin el, un solo caller
  autenticado llenaba el techo global con keys nuevas y DESPLAZABA los
  replays de los demas (eviction global del mas viejo) - la garantia de
  replay era desplazable cross-tenant con un bucle de requests (familia
  CWE-770, como el dict sin techo del rate limiter). Ahora cada identity
  lleva su propio techo: el flood de un atacante solo desplaza SUS
  propias keys.
- TTL 24h: pasado ese tiempo la key expira y un retry vuelve a ejecutar
  (el resultado de un triage viejo no debe revivir un dia despues).
"""

from datetime import UTC, datetime, timedelta
from threading import Lock

_MAX_ENTRIES = 1024
_MAX_PER_IDENTITY = 64
_TTL = timedelta(hours=24)
_MAX_KEY_LEN = 128


def max_key_length() -> int:
    return _MAX_KEY_LEN


class IdempotencyStore:
    """Replay cache (status, body) por (identity, Idempotency-Key)."""

    def __init__(self) -> None:
        self._lock = Lock()
        # (identity, key) -> (status_code, body, stored_at)
        self._entries: dict[tuple[str, str], tuple[int, bytes, datetime]] = {}

    def get(self, identity: str, key: str) -> tuple[int, bytes] | None:
        """Respuesta guardada para (identity, key), o None (miss/expirada)."""
        with self._lock:
            entry = self._entries.get((identity, key))
            if entry is None:
                return None
            status_code, body, at = entry
            if datetime.now(UTC) - at > _TTL:
                del self._entries[(identity, key)]
                return None
            return status_code, body

    def put(self, identity: str, key: str, status_code: int, body: bytes) -> None:
        with self._lock:
            now = datetime.now(UTC)
            if len(self._entries) >= _MAX_ENTRIES and (identity, key) not in self._entries:
                cutoff = now - _TTL
                stale = [k for k, (_, _, at) in self._entries.items() if at < cutoff]
                for k in stale:
                    del self._entries[k]
                if len(self._entries) >= _MAX_ENTRIES:
                    oldest = min(self._entries, key=lambda k: self._entries[k][2])
                    del self._entries[oldest]
            # Techo per-identity: el flood de keys nuevas de UN caller
            # desplaza SUS keys viejas, nunca las de otro caller.
            if (identity, key) not in self._entries:
                own = [k for k in self._entries if k[0] == identity]
                if len(own) >= _MAX_PER_IDENTITY:
                    oldest_own = min(own, key=lambda k: self._entries[k][2])
                    del self._entries[oldest_own]
            self._entries[(identity, key)] = (status_code, body, now)


_store: IdempotencyStore | None = None


def get_idempotency_store() -> IdempotencyStore:
    global _store
    if _store is None:
        _store = IdempotencyStore()
    return _store
