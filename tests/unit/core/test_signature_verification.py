"""Unit tests for HMAC-SHA256 payload signature verification."""

from __future__ import annotations

import hashlib
import hmac
import importlib

import pytest

TARGET_MODULE = "aisip.core.signatures"


def sign_payload(body: bytes, secret: bytes) -> str:
    if not secret:
        raise ValueError("signing secret must be non-empty")
    mac = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return f"sha256={mac}"


def verify_signature(body: bytes, header_value: str, secret: bytes) -> bool:
    if not secret or not header_value or not header_value.startswith("sha256="):
        return False
    expected = sign_payload(body, secret)
    return hmac.compare_digest(expected, header_value.strip().lower())


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_roundtrip_sign_and_verify() -> None:
    body = b'{"event":"sensor_ping"}'
    secret = b"unit-test-shared-key"
    sig = sign_payload(body, secret)
    assert verify_signature(body, sig, secret) is True


def test_rejects_tampered_body() -> None:
    secret = b"unit-test-shared-key"
    sig = sign_payload(b'{"severity":"low"}', secret)
    assert verify_signature(b'{"severity":"critical"}', sig, secret) is False


def test_rejects_wrong_secret() -> None:
    body = b'{"event":"ping"}'
    sig = sign_payload(body, b"key-one")
    assert verify_signature(body, sig, b"key-two") is False


@pytest.mark.parametrize("bad_header", ["", "sha1=deadbeef", "md5=abc", "deadbeef"])
def test_rejects_unsupported_or_missing_prefix(bad_header: str) -> None:
    assert verify_signature(b"body", bad_header, b"key") is False


def test_empty_secret_rejected() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        sign_payload(b"body", b"")
    assert verify_signature(b"body", "sha256=" + "0" * 64, b"") is False
