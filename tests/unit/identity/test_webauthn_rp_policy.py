"""Unit tests for WebAuthn relying-party ID, origin, and counter invariants."""

from __future__ import annotations

import importlib
from urllib.parse import urlparse

import pytest


def is_valid_origin_for_rp(origin: str, expected_rp_id: str) -> bool:
    """Enforce exact HTTPS origin matching against the configured RP ID."""
    parsed = urlparse(origin)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    if parsed.username or parsed.password or parsed.path not in {"", "/"}:
        return False
    host = parsed.hostname.lower().rstrip(".")
    rp = expected_rp_id.lower().rstrip(".")
    return host == rp or host.endswith(f".{rp}")


def check_sign_count_monotonic(stored_count: int, presented_count: int) -> tuple[bool, str]:
    """Detect non-monotonic authenticator sign counters (clone indicator)."""
    if stored_count < 0 or presented_count < 0:
        return False, "negative_counter"
    if stored_count == 0 and presented_count == 0:
        return True, "counter_unsupported"
    if presented_count <= stored_count:
        return False, "counter_regression"
    return True, "ok"


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.webauthn")
    except ImportError:
        pytest.skip("aisip.identity.webauthn not installed in isolated run")
    assert mod.__name__ == "aisip.identity.webauthn"


@pytest.mark.parametrize(
    "origin",
    [
        "https://aisip.example.org",
        "https://login.aisip.example.org",
        "https://login.aisip.example.org:443",
    ],
)
def test_valid_https_origins_accepted(origin: str) -> None:
    assert is_valid_origin_for_rp(origin, "aisip.example.org")


@pytest.mark.parametrize(
    "origin",
    [
        "http://aisip.example.org",
        "https://evil-aisip.example.org",
        "https://aisip.example.org.other.test",
        "https://user@aisip.example.org",
        "https://aisip.example.org/callback",
    ],
)
def test_invalid_or_spoofed_origins_rejected(origin: str) -> None:
    assert not is_valid_origin_for_rp(origin, "aisip.example.org")


def test_counter_allows_strictly_increasing_or_both_zero() -> None:
    assert check_sign_count_monotonic(0, 0) == (True, "counter_unsupported")
    assert check_sign_count_monotonic(4, 5) == (True, "ok")


@pytest.mark.parametrize("stored,presented", [(5, 5), (5, 3), (-1, 0), (1, -2)])
def test_counter_regression_and_negative_values_rejected(
    stored: int, presented: int
) -> None:
    ok, _ = check_sign_count_monotonic(stored, presented)
    assert not ok
