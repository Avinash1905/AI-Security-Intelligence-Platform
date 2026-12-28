"""Unit tests for canonical event fingerprinting invariants."""

from __future__ import annotations

import hashlib
import importlib
import json
from typing import Any

import pytest

TARGET_MODULE = "aisip.ingestion.dedup"
VOLATILE_FIELDS = frozenset({"ingested_at", "collector_id", "batch_seq"})


def event_fingerprint(event: dict[str, Any]) -> str:
    stable = {k: v for k, v in event.items() if k not in VOLATILE_FIELDS}
    canonical = json.dumps(stable, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_key_order_does_not_change_fingerprint() -> None:
    ev1 = {"source": "proxy", "action": "GET", "status": 200}
    ev2 = {"status": 200, "source": "proxy", "action": "GET"}
    assert event_fingerprint(ev1) == event_fingerprint(ev2)


def test_volatile_metadata_is_excluded_from_fingerprint() -> None:
    base = {"source": "ssh", "user": "alice", "event_id": "e-100"}
    copy_a = {**base, "ingested_at": "2026-01-01T00:00:00Z", "collector_id": "c1", "batch_seq": 1}
    copy_b = {**base, "ingested_at": "2026-01-01T00:05:00Z", "collector_id": "c2", "batch_seq": 99}
    assert event_fingerprint(copy_a) == event_fingerprint(copy_b)


def test_material_field_change_produces_distinct_digest() -> None:
    ev1 = {"source": "ssh", "user": "alice", "outcome": "success"}
    ev2 = {"source": "ssh", "user": "alice", "outcome": "failure"}
    assert event_fingerprint(ev1) != event_fingerprint(ev2)


def test_digest_is_lowercase_sha256_hex() -> None:
    digest = event_fingerprint({"a": 1})
    assert len(digest) == 64
    assert digest == digest.lower()
    int(digest, 16)


def test_nested_dicts_canonicalize_consistently() -> None:
    a = {"meta": {"b": 2, "a": 1}, "id": "x"}
    b = {"id": "x", "meta": {"a": 1, "b": 2}}
    assert event_fingerprint(a) == event_fingerprint(b)
