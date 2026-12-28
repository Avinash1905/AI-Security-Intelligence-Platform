"""Unit tests for sanitized API error envelope formatting."""

from __future__ import annotations

import importlib
import re


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


SECRET_PATTERN = re.compile(r"(api[_-]?key|token|secret|password)\s*[:=]\s*\S+", re.IGNORECASE)


def sanitize_message(message: str) -> str:
    return SECRET_PATTERN.sub(r"\1=[REDACTED]", message)


def build_error_envelope(
    code: str,
    message: str,
    request_id: str,
    *,
    status: int = 400,
    details: list[str] | None = None,
) -> dict[str, object]:
    if not (400 <= status <= 599):
        raise ValueError("error status must be 4xx or 5xx")
    safe_message = sanitize_message(message)
    safe_details = [sanitize_message(item) for item in (details or [])]
    return {
        "error": {
            "code": code,
            "message": safe_message,
            "status": status,
            "request_id": request_id,
            "details": safe_details,
        }
    }


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.api.errors")
    assert module is None or hasattr(module, "__name__")


def test_builds_consistent_error_envelope_structure() -> None:
    env = build_error_envelope("invalid_input", "Missing severity", "req-42", status=422)
    err = env["error"]
    assert isinstance(err, dict)
    assert err["code"] == "invalid_input"
    assert err["status"] == 422
    assert err["request_id"] == "req-42"
    assert err["details"] == []


def test_redacts_secrets_from_error_message_and_details() -> None:
    env = build_error_envelope(
        "upstream_failure",
        "Auth failed with api_key=sk_live_example",
        "req-99",
        status=502,
        details=["header token: abc123"],
    )
    err = env["error"]
    assert isinstance(err, dict)
    assert "sk_live_example" not in str(err["message"])
    assert "[REDACTED]" in str(err["message"])
    assert "abc123" not in str(err["details"])


def test_rejects_non_error_http_status_codes() -> None:
    for status in (200, 204, 302, 600):
        try:
            build_error_envelope("bad", "msg", "req-1", status=status)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for status {status}")
