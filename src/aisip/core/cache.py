"""Thread-safe LRU/TTL cache and deterministic content hashing utilities."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Generic, TypeVar

from aisip.core.exceptions import CacheError

K = TypeVar("K")
V = TypeVar("V")

_MISSING: Any = object()


def content_hash(data: str | bytes, *, algorithm: str = "sha256", length: int | None = None) -> str:
    """Compute a deterministic hex digest for strings or byte payloads."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    try:
        hasher = hashlib.new(algorithm)
    except ValueError as exc:
        raise CacheError(f"Unsupported hash algorithm: {algorithm!r}", cause=exc) from exc
    hasher.update(raw)
    digest = hasher.hexdigest()
    return digest[:length] if length is not None else digest


def hash_mapping(
    mapping: Mapping[str, Any],
    *,
    exclude_keys: Sequence[str] = (),
    algorithm: str = "sha256",
    length: int | None = None,
) -> str:
    """Compute a canonical digest for a nested mapping independent of key order."""
    excluded = frozenset(exclude_keys)
    filtered = {k: v for k, v in mapping.items() if k not in excluded}
    canonical = json.dumps(filtered, sort_keys=True, separators=(",", ":"), default=str)
    return content_hash(canonical, algorithm=algorithm, length=length)


def cache_key(*parts: Any, kwargs: Mapping[str, Any] | None = None) -> str:
    """Build a stable cache key from positional and keyword components."""
    payload: dict[str, Any] = {"args": list(parts)}
    if kwargs:
        payload["kwargs"] = dict(kwargs)
    return hash_mapping(payload, algorithm="sha256", length=32)


@dataclass(frozen=True)
class CacheStats:
    """Snapshot of cache performance counters."""

    hits: int
    misses: int
    evictions: int
    expirations: int
    size: int
    max_size: int

    @property
    def hit_rate(self) -> float:
        total = self.hits + self.misses
        return self.hits / total if total > 0 else 0.0


@dataclass
class _CacheEntry(Generic[V]):
    value: V
    expires_at: float | None


class LRUTTLCache(Generic[K, V]):
    """Thread-safe bounded cache combining LRU eviction with per-entry TTL expiration."""

    def __init__(
        self,
        max_size: int = 1_024,
        default_ttl: float | None = 300.0,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_size < 1:
            raise CacheError("Cache max_size must be >= 1", context={"max_size": max_size})
        if default_ttl is not None and default_ttl < 0.0:
            raise CacheError("Cache default_ttl must be >= 0 or None", context={"default_ttl": default_ttl})
        self.max_size = max_size
        self.default_ttl = default_ttl
        self._clock = clock
        self._entries: OrderedDict[K, _CacheEntry[V]] = OrderedDict()
        self._lock = threading.RLock()
        self._hits = 0
        self._misses = 0
        self._evictions = 0
        self._expirations = 0

    def _is_expired(self, entry: _CacheEntry[V], now: float) -> bool:
        return entry.expires_at is not None and now >= entry.expires_at

    def get(self, key: K, default: V | None = None) -> V | None:
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self._misses += 1
                return default
            if self._is_expired(entry, now):
                del self._entries[key]
                self._expirations += 1
                self._misses += 1
                return default
            self._entries.move_to_end(key)
            self._hits += 1
            return entry.value

    def set(self, key: K, value: V, *, ttl: float | None = None) -> None:
        effective_ttl = self.default_ttl if ttl is None else ttl
        if effective_ttl is not None and effective_ttl < 0.0:
            raise CacheError("Entry ttl must be >= 0 or None", context={"ttl": effective_ttl})
        now = self._clock()
        expires_at = None if effective_ttl is None else (now + effective_ttl)
        with self._lock:
            if key in self._entries:
                self._entries.move_to_end(key)
            self._entries[key] = _CacheEntry(value=value, expires_at=expires_at)
            while len(self._entries) > self.max_size:
                self._entries.popitem(last=False)
                self._evictions += 1

    def get_or_compute(self, key: K, factory: Callable[[], V], *, ttl: float | None = None) -> V:
        """Return cached value or compute, store, and return it via ``factory``."""
        found = self.get(key, default=_MISSING)
        if found is not _MISSING:
            return found  # type: ignore[return-value]
        value = factory()
        self.set(key, value, ttl=ttl)
        return value

    def delete(self, key: K) -> bool:
        with self._lock:
            return self._entries.pop(key, None) is not None

    def contains(self, key: K) -> bool:
        return self.get(key, default=_MISSING) is not _MISSING

    def purge_expired(self) -> int:
        """Remove all expired entries and return how many were dropped."""
        now = self._clock()
        removed = 0
        with self._lock:
            expired_keys = [k for k, entry in self._entries.items() if self._is_expired(entry, now)]
            for key in expired_keys:
                del self._entries[key]
                removed += 1
            self._expirations += removed
        return removed

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def stats(self) -> CacheStats:
        with self._lock:
            return CacheStats(
                hits=self._hits,
                misses=self._misses,
                evictions=self._evictions,
                expirations=self._expirations,
                size=len(self._entries),
                max_size=self.max_size,
            )

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def __contains__(self, key: object) -> bool:
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)  # type: ignore[arg-type]
            if entry is None:
                return False
            if self._is_expired(entry, now):
                del self._entries[key]  # type: ignore[arg-type]
                self._expirations += 1
                return False
            return True


class Memoizer:
    """Lightweight function memoization wrapper backed by an ``LRUTTLCache``."""

    def __init__(
        self,
        func: Callable[..., Any],
        *,
        max_size: int = 256,
        ttl: float | None = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._func = func
        self._cache: LRUTTLCache[str, Any] = LRUTTLCache(
            max_size=max_size,
            default_ttl=ttl,
            clock=clock,
        )

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        key = cache_key(self._func.__qualname__, *args, kwargs=kwargs)
        return self._cache.get_or_compute(key, lambda: self._func(*args, **kwargs))

    def invalidate(self) -> None:
        self._cache.clear()

    def stats(self) -> CacheStats:
        return self._cache.stats()


__all__ = [
    "CacheStats",
    "LRUTTLCache",
    "Memoizer",
    "cache_key",
    "content_hash",
    "hash_mapping",
]
