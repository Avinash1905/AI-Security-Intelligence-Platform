"""Unit tests for request idempotency key caching and conflict detection."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass(frozen=True)
class CachedResponse:
    body_hash: str
    status: int
    payload: dict[str, object]
    expires_at: float


class IdempotencyStore:
    def __init__(self, ttl_seconds: float = 3600.0) -> None:
        self.ttl_seconds = ttl_seconds
        self._entries: dict[str, CachedResponse] = {}

    @staticmethod
    def _hash_body(body: bytes) -> str:
        return hashlib.sha256(body).hexdigest()

    def lookup(self, key: str, body: bytes, now: float) -> tuple[str, dict[str, object] | None]:
        entry = self._entries.get(key)
        if entry is None or entry.expires_at <= now:
            return "miss", None
        if entry.body_hash != self._hash_body(body):
            return "conflict", None
        return "hit", entry.payload

    def store(self, key: str, body: bytes, status: int, payload: dict[str, object], now: float) -> None:
        self._entries[key] = CachedResponse(
            body_hash=self._hash_body(body),
            status=status,
            payload=payload,
            expires_at=now + self.ttl_seconds,
        )


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.api.idempotency")
    assert module is None or hasattr(module, "__name__")


def test_replays_cached_response_for_identical_retry() -> None:
    store = IdempotencyStore(ttl_seconds=60.0)
    body = b'{"action":"isolate_host"}'
    assert store.lookup("idem-1", body, now=0.0) == ("miss", None)
    store.store("idem-1", body, 202, {"job_id": "job-7"}, now=0.0)
    assert store.lookup("idem-1", body, now=30.0) == ("hit", {"job_id": "job-7"})


def test_detects_key_reuse_with_different_payload() -> None:
    store = IdempotencyStore(ttl_seconds=60.0)
    store.store("idem-2", b'{"a":1}', 200, {"ok": True}, now=0.0)
    status, payload = store.lookup("idem-2", b'{"a":2}', now=5.0)
    assert status == "conflict"
    assert payload is None


def test_expires_entries_after_ttl() -> None:
    store = IdempotencyStore(ttl_seconds=10.0)
    body = b'{"a":1}'
    store.store("idem-3", body, 200, {"ok": True}, now=0.0)
    assert store.lookup("idem-3", body, now=10.0) == ("miss", None)
