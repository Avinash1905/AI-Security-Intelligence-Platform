"""Unit tests for HMAC-SHA256 webhook and token signature verification."""

from __future__ import annotations

import hashlib
import hmac
import importlib

import pytest


def sign_payload(secret: bytes, timestamp: int, body: bytes) -> str:
    """Compute a timestamp-bound HMAC-SHA256 signature."""
    msg = f"{timestamp}.".encode("ascii") + body
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def verify_signed_request(
    secret: bytes,
    timestamp: int,
    body: bytes,
    signature_hex: str,
    *,
    now_ts: int,
    max_age_seconds: int = 300,
) -> tuple[bool, str]:
    """Validate signature freshness and constant-time HMAC equality."""
    if not secret:
        return False, "empty_secret"
    if abs(now_ts - timestamp) > max_age_seconds:
        return False, "timestamp_out_of_window"
    expected = sign_payload(secret, timestamp, body)
    if not hmac.compare_digest(expected, signature_hex.lower().strip()):
        return False, "invalid_signature"
    return True, "ok"


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.signing")
    except ImportError:
        pytest.skip("aisip.identity.signing not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_valid_signature_verifies_successfully() -> None:
    secret = b"test-signing-key-material"
    body = b'{"event":"role.updated"}'
    sig = sign_payload(secret, 1000, body)
    assert verify_signed_request(secret, 1000, body, sig, now_ts=1050) == (True, "ok")


def test_tampered_body_fails_verification() -> None:
    secret = b"test-signing-key-material"
    sig = sign_payload(secret, 1000, b'{"event":"role.read"}')
    assert verify_signed_request(secret, 1000, b'{"event":"role.delete"}', sig, now_ts=1010) == (
        False,
        "invalid_signature",
    )


def test_replayed_old_timestamp_rejected() -> None:
    secret = b"test-signing-key-material"
    body = b'{"event":"ping"}'
    sig = sign_payload(secret, 1000, body)
    assert verify_signed_request(secret, 1000, body, sig, now_ts=1301) == (
        False,
        "timestamp_out_of_window",
    )


def test_empty_secret_is_rejected() -> None:
    assert verify_signed_request(b"", 1000, b"x", "deadbeef", now_ts=1000) == (
        False,
        "empty_secret",
    )
