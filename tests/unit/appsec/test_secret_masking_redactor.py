"""Unit tests for defensive secret redaction in structured audit logs."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

SENSITIVE_KEYS = frozenset(
    {"password", "secret", "api_key", "authorization", "access_token", "client_secret"}
)
REDACTED = "[REDACTED]"


def redact_mapping(data: Any) -> Any:
    """Recursively mask sensitive field values without mutating the original object."""
    if isinstance(data, dict):
        result: dict[str, Any] = {}
        for key, value in data.items():
            norm_key = str(key).strip().lower().replace("-", "_")
            if norm_key in SENSITIVE_KEYS or norm_key.endswith("_token"):
                result[key] = REDACTED
            else:
                result[key] = redact_mapping(value)
        return result
    if isinstance(data, list):
        return [redact_mapping(item) for item in data]
    if isinstance(data, tuple):
        return tuple(redact_mapping(item) for item in data)
    return data


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.appsec.redaction")
    except ImportError:
        pytest.skip("aisip.appsec.redaction not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_nested_sensitive_fields_are_masked() -> None:
    payload = {
        "user": "alice",
        "headers": {"Authorization": "Bearer sample-placeholder"},
        "config": {"api-key": "dummy-value", "refresh_token": "tok-placeholder"},
    }
    cleaned = redact_mapping(payload)
    assert cleaned["user"] == "alice"
    assert cleaned["headers"]["Authorization"] == REDACTED
    assert cleaned["config"]["api-key"] == REDACTED
    assert cleaned["config"]["refresh_token"] == REDACTED


def test_original_mapping_is_not_mutated() -> None:
    original = {"secret": "placeholder-123", "nested": [{"password": "pw"}]}
    cleaned = redact_mapping(original)
    assert original["secret"] == "placeholder-123"
    assert cleaned["secret"] == REDACTED
    assert original["nested"][0]["password"] == "pw"
    assert cleaned["nested"][0]["password"] == REDACTED


def test_non_sensitive_scalars_and_tuples_preserved() -> None:
    source = {"count": 3, "tags": ("ok", {"client_secret": "val"})}
    cleaned = redact_mapping(source)
    assert cleaned == {"count": 3, "tags": ("ok", {"client_secret": REDACTED})}
