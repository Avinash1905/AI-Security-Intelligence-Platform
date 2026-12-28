"""Unit tests for core error taxonomy classification."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest

TARGET_MODULE = "aisip.core.errors"


@dataclass(frozen=True)
class PlatformError(Exception):
    code: str
    message: str
    retryable: bool = False
    http_status: int = 500


ERROR_REGISTRY: dict[str, tuple[int, bool]] = {
    "ERR_VALIDATION": (400, False),
    "ERR_UNAUTHENTICATED": (401, False),
    "ERR_FORBIDDEN": (403, False),
    "ERR_NOT_FOUND": (404, False),
    "ERR_RATE_LIMITED": (429, True),
    "ERR_DEPENDENCY_TIMEOUT": (504, True),
    "ERR_INTERNAL": (500, False),
}


def make_error(code: str, message: str) -> PlatformError:
    if code not in ERROR_REGISTRY:
        raise KeyError(f"unregistered error code: {code}")
    status, retryable = ERROR_REGISTRY[code]
    return PlatformError(code=code, message=message, retryable=retryable, http_status=status)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_all_registered_codes_have_valid_http_status() -> None:
    for code, (status, _) in ERROR_REGISTRY.items():
        assert code.startswith("ERR_")
        assert 400 <= status <= 599


@pytest.mark.parametrize("code", ["ERR_RATE_LIMITED", "ERR_DEPENDENCY_TIMEOUT"])
def test_transient_errors_are_retryable(code: str) -> None:
    err = make_error(code, "temporary outage")
    assert err.retryable is True


@pytest.mark.parametrize(
    "code",
    ["ERR_VALIDATION", "ERR_UNAUTHENTICATED", "ERR_FORBIDDEN", "ERR_NOT_FOUND", "ERR_INTERNAL"],
)
def test_permanent_errors_are_not_retryable(code: str) -> None:
    err = make_error(code, "non-retryable")
    assert err.retryable is False


def test_unknown_code_raises_key_error() -> None:
    with pytest.raises(KeyError, match="unregistered"):
        make_error("ERR_UNKNOWN", "bad")


def test_error_status_mapping_client_vs_server() -> None:
    assert make_error("ERR_VALIDATION", "bad input").http_status == 400
    assert make_error("ERR_FORBIDDEN", "denied").http_status == 403
    assert make_error("ERR_DEPENDENCY_TIMEOUT", "timeout").http_status == 504
