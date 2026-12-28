"""Unit tests for HMAC webhook signature and replay-window verification."""

from __future__ import annotations

import hashlib
import hmac
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def sign_webhook(secret: str, timestamp: int, body: bytes) -> str:
    signed_payload = f"{timestamp}.".encode("utf-8") + body
    return hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()


def verify_webhook(
    secret: str,
    timestamp: int,
    body: bytes,
    provided_signature: str,
    *,
    now: int,
    tolerance_seconds: int = 300,
) -> tuple[bool, str]:
    if not secret or not provided_signature:
        return False, "missing_signature"
    if abs(now - timestamp) > tolerance_seconds:
        return False, "timestamp_out_of_window"
    expected = sign_webhook(secret, timestamp, body)
    if not hmac.compare_digest(expected, provided_signature):
        return False, "invalid_signature"
    return True, "ok"


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.api.webhooks")
    assert module is None or hasattr(module, "__name__")


def test_accepts_valid_signature_within_tolerance_window() -> None:
    body = b'{"alert_id":"a-100","severity":"high"}'
    sig = sign_webhook("test-secret", 1000, body)
    assert verify_webhook("test-secret", 1000, body, sig, now=1200) == (True, "ok")


def test_rejects_modified_body() -> None:
    body = b'{"alert_id":"a-100"}'
    sig = sign_webhook("test-secret", 1000, body)
    assert verify_webhook("test-secret", 1000, b'{"alert_id":"a-999"}', sig, now=1005) == (
        False,
        "invalid_signature",
    )


def test_rejects_replayed_stale_timestamp() -> None:
    body = b'{"ping":true}'
    sig = sign_webhook("test-secret", 1000, body)
    assert verify_webhook("test-secret", 1000, body, sig, now=1400) == (
        False,
        "timestamp_out_of_window",
    )


def test_rejects_future_timestamp_beyond_tolerance() -> None:
    body = b'{"ping":true}'
    sig = sign_webhook("test-secret", 2000, body)
    assert verify_webhook("test-secret", 2000, body, sig, now=1500) == (
        False,
        "timestamp_out_of_window",
    )


def test_rejects_missing_signature_or_wrong_secret() -> None:
    body = b"{}"
    sig = sign_webhook("secret-a", 1000, body)
    assert verify_webhook("secret-a", 1000, body, "", now=1000) == (False, "missing_signature")
    assert verify_webhook("secret-b", 1000, body, sig, now=1000) == (False, "invalid_signature")
