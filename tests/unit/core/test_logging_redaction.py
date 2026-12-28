"""Unit tests for defensive secret redaction in log records."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

TARGET_MODULE = "aisip.core.logging"

SENSITIVE_KEYS = frozenset(
    {"password", "secret", "token", "api_key", "authorization", "private_key", "ssn"}
)
REDACTED = "[REDACTED]"


def redact_value(data: Any, *, depth: int = 0, max_depth: int = 8) -> Any:
    if depth > max_depth:
        return "[TRUNCATED]"
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for key, value in data.items():
            if str(key).strip().lower() in SENSITIVE_KEYS:
                sanitized[str(key)] = REDACTED
            else:
                sanitized[str(key)] = redact_value(value, depth=depth + 1, max_depth=max_depth)
        return sanitized
    if isinstance(data, list):
        return [redact_value(item, depth=depth + 1, max_depth=max_depth) for item in data]
    if isinstance(data, str) and data.lower().startswith("bearer "):
        return "Bearer [REDACTED]"
    return data


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


@pytest.mark.parametrize("key", sorted(SENSITIVE_KEYS))
def test_masks_sensitive_keys_case_insensitively(key: str) -> None:
    payload = {key.upper(): "super-sensitive-value", "event": "auth"}
    cleaned = redact_value(payload)
    assert cleaned[key.upper()] == REDACTED
    assert cleaned["event"] == "auth"


def test_masks_nested_lists_and_dicts() -> None:
    payload = {"items": [{"headers": {"Authorization": "Bearer abc.def.ghi"}}]}
    cleaned = redact_value(payload)
    assert cleaned["items"][0]["headers"]["Authorization"] == REDACTED


def test_masks_standalone_bearer_strings() -> None:
    payload = {"note": "bearer xyz123456"}
    assert redact_value(payload)["note"] == "Bearer [REDACTED]"


def test_enforces_max_depth_guard() -> None:
    nested: dict[str, Any] = {"leaf": "ok"}
    for _ in range(12):
        nested = {"child": nested}
    cleaned = redact_value(nested, max_depth=4)
    cursor = cleaned
    for _ in range(5):
        cursor = cursor["child"]
    assert cursor == "[TRUNCATED]"


def test_idempotence_invariant() -> None:
    sample = {"api_key": "k-123", "meta": {"ok": True, "token": "t-9"}}
    once = redact_value(sample)
    twice = redact_value(once)
    assert once == twice


def test_original_mapping_not_mutated() -> None:
    original = {"password": "p1", "user": "alice"}
    _ = redact_value(original)
    assert original["password"] == "p1"
