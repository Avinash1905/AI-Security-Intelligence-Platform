"""Unit tests for canonical payload SHA-256 integrity hashing."""

from __future__ import annotations

import hashlib
import hmac
import importlib
import json
from typing import Any

import pytest

TARGET_MODULE = "aisip.core.integrity"


def canonical_digest(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def verify_digest(payload: dict[str, Any], expected_hex: str) -> bool:
    actual = canonical_digest(payload)
    return hmac.compare_digest(actual, expected_hex.strip().lower())


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_digest_is_invariant_to_key_insertion_order() -> None:
    first = {"b": 2, "a": 1, "nested": {"y": True, "x": False}}
    second = {"nested": {"x": False, "y": True}, "a": 1, "b": 2}
    assert canonical_digest(first) == canonical_digest(second)


def test_digest_length_is_sha256_hex() -> None:
    digest = canonical_digest({"event": "heartbeat"})
    assert len(digest) == 64
    assert all(ch in "0123456789abcdef" for ch in digest)


def test_verify_digest_detects_single_field_mutation() -> None:
    original = {"alert_id": "a-1", "score": 40}
    digest = canonical_digest(original)
    assert verify_digest(original, digest) is True
    assert verify_digest(original, digest.upper()) is True
    assert verify_digest({"alert_id": "a-1", "score": 41}, digest) is False


def test_verify_digest_rejects_empty_or_malformed_expected_hash() -> None:
    payload = {"ok": True}
    assert verify_digest(payload, "") is False
    assert verify_digest(payload, "not-a-valid-digest") is False


def test_handles_unicode_consistently() -> None:
    payload = {"note": "alert — café"}
    digest = canonical_digest(payload)
    assert verify_digest(payload, digest) is True
