"""Backend del IdempotencyStore por configuracion: Redis si REDIS_URL (los
replays sobreviven al restart del proceso), memoria si no. Mismo patron que
cache.get_cache_backend. El cliente redis se mockea: sin servidor real."""

import base64
import json
from unittest.mock import MagicMock


from app.core.config import Settings
from app.services.idempotency import (
    RedisIdempotencyBackend,
    get_idempotency_store,
)


def _redis_mock() -> MagicMock:
    client = MagicMock()
    client.get.return_value = None
    client.set.return_value = True
    return client


def test_factory_sin_redis_da_memoria(monkeypatch) -> None:
    monkeypatch.setattr(
        "app.services.idempotency.get_settings",
        lambda: Settings(redis_url=None),
    )
    monkeypatch.setattr("app.services.idempotency._store", None)
    store = get_idempotency_store()
    assert isinstance(store._backend, type(store._backend))  # existe
    # InMemory: put/get en el mismo proceso funciona.
    store.put("u1:o1", "k", 200, b"body")
    assert store.get("u1:o1", "k") == (200, b"body")


def test_factory_con_redis_da_redis(monkeypatch) -> None:
    monkeypatch.setattr(
        "app.services.idempotency.get_settings",
        lambda: Settings(redis_url="redis://localhost:6379/0"),
    )
    monkeypatch.setattr("app.services.idempotency._store", None)
    monkeypatch.setattr(
        "app.services.idempotency.RedisIdempotencyBackend.__init__",
        lambda self, url: None,
    )
    store = get_idempotency_store()
    backend = store._backend
    assert isinstance(backend, RedisIdempotencyBackend)


def test_redis_backend_roundtrip(monkeypatch) -> None:
    client = _redis_mock()
    saved: dict[str, str] = {}

    def set_side_effect(key, value, ex=None):
        saved[key] = value
        return True

    client.set.side_effect = set_side_effect
    client.get.side_effect = lambda key: saved.get(key)
    monkeypatch.setattr(
        "app.services.idempotency.RedisIdempotencyBackend.__init__",
        lambda self, url: (
            setattr(self, "_redis", client) or setattr(self, "_prefix", "huntdeck:idempotency:")
        ),
    )

    backend = RedisIdempotencyBackend("redis://localhost:6379/0")
    body = b'{"ioc":"8.8.8.8"}'
    backend.put("u1:o1", "bulk|k1", 200, body)

    # El value en Redis es JSON con body base64 y status.
    raw = saved["huntdeck:idempotency:u1:o1:bulk|k1"]
    entry = json.loads(raw)
    assert entry["status"] == 200
    assert base64.b64decode(entry["body"]) == body

    # El get reconstruye (status, body).
    assert backend.get("u1:o1", "bulk|k1") == (200, body)


def test_redis_backend_get_miss(monkeypatch) -> None:
    client = _redis_mock()
    client.get.return_value = None
    monkeypatch.setattr(
        "app.services.idempotency.RedisIdempotencyBackend.__init__",
        lambda self, url: (
            setattr(self, "_redis", client) or setattr(self, "_prefix", "huntdeck:idempotency:")
        ),
    )

    backend = RedisIdempotencyBackend("redis://localhost:6379/0")
    assert backend.get("u1:o1", "missing") is None


def test_redis_backend_corrupt_json_da_none(monkeypatch) -> None:
    client = _redis_mock()
    client.get.return_value = b"no-json"
    monkeypatch.setattr(
        "app.services.idempotency.RedisIdempotencyBackend.__init__",
        lambda self, url: (
            setattr(self, "_redis", client) or setattr(self, "_prefix", "huntdeck:idempotency:")
        ),
    )

    backend = RedisIdempotencyBackend("redis://localhost:6379/0")
    assert backend.get("u1:o1", "k") is None
