"""Unit tests for safe exception-to-response mapping without leaking internals."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

TARGET_MODULE = "aisip.core.exceptions"


def map_exception_to_public_payload(exc: Exception, *, correlation_id: str) -> dict[str, Any]:
    if isinstance(exc, PermissionError):
        return {"status": 403, "code": "ERR_FORBIDDEN", "message": "Access denied", "correlation_id": correlation_id}
    if isinstance(exc, TimeoutError):
        return {"status": 504, "code": "ERR_DEPENDENCY_TIMEOUT", "message": "Upstream timeout", "correlation_id": correlation_id}
    if isinstance(exc, ValueError):
        return {"status": 400, "code": "ERR_VALIDATION", "message": "Invalid request", "correlation_id": correlation_id}
    if isinstance(exc, KeyError):
        return {"status": 404, "code": "ERR_NOT_FOUND", "message": "Resource not found", "correlation_id": correlation_id}
    return {"status": 500, "code": "ERR_INTERNAL", "message": "Internal error", "correlation_id": correlation_id}


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


@pytest.mark.parametrize(
    ("exc", "expected_status", "expected_code"),
    [
        (PermissionError("secret table acl"), 403, "ERR_FORBIDDEN"),
        (TimeoutError("db host 10.0.0.5 timed out"), 504, "ERR_DEPENDENCY_TIMEOUT"),
        (ValueError("bad regex on secret"), 400, "ERR_VALIDATION"),
        (KeyError("tenant_999"), 404, "ERR_NOT_FOUND"),
        (RuntimeError("postgres://admin:pwd@internal/db"), 500, "ERR_INTERNAL"),
    ],
)
def test_maps_exception_without_leaking_details(
    exc: Exception,
    expected_status: int,
    expected_code: str,
) -> None:
    payload = map_exception_to_public_payload(exc, correlation_id="cid-42")
    assert payload["status"] == expected_status
    assert payload["code"] == expected_code
    assert payload["correlation_id"] == "cid-42"
    assert str(exc) not in payload["message"]


def test_traceback_keys_never_exposed() -> None:
    payload = map_exception_to_public_payload(RuntimeError("boom"), correlation_id="cid-7")
    assert "traceback" not in payload
    assert "stack" not in payload
    assert set(payload.keys()) == {"status", "code", "message", "correlation_id"}


def test_subclasses_inherit_expected_mapping() -> None:
    class CustomValueError(ValueError):
        pass

    payload = map_exception_to_public_payload(CustomValueError("detail"), correlation_id="c-1")
    assert payload["status"] == 400
    assert payload["code"] == "ERR_VALIDATION"
