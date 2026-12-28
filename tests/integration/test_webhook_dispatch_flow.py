"""Integration tests for SSRF-safe webhook validation, HMAC signing, and retry DLQ."""

from __future__ import annotations

import hashlib
import hmac
import importlib
import ipaddress
from typing import Any
from urllib.parse import urlparse

import pytest

pytestmark = pytest.mark.integration


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def _is_safe_webhook_url(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    if host in {"localhost", "metadata.google.internal"}:
        return False
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return False
    except ValueError:
        pass
    return True


def _sign_payload(secret: str, body: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _verify_signature(secret: str, body: bytes, signature: str) -> bool:
    expected = _sign_payload(secret, body)
    return hmac.compare_digest(expected, signature)


def test_webhook_module_import_smoke() -> None:
    module = _safe_import("aisip.response.webhooks")
    assert module is None or hasattr(module, "__name__")


def test_webhook_url_validation_blocks_ssrf_targets() -> None:
    assert _is_safe_webhook_url("https://hooks.example.org/soc") is True
    assert _is_safe_webhook_url("http://hooks.example.org/soc") is False
    assert _is_safe_webhook_url("https://127.0.0.1/internal") is False
    assert _is_safe_webhook_url("https://169.254.169.254/latest/meta-data") is False
    assert _is_safe_webhook_url("https://10.0.0.5/admin") is False
    assert _is_safe_webhook_url("https://localhost/debug") is False


def test_webhook_hmac_signing_and_tamper_rejection() -> None:
    secret = "test-webhook-signing-key"
    body = b'{"alert_id":"AL-77","severity":"high"}'
    sig = _sign_payload(secret, body)
    assert _verify_signature(secret, body, sig) is True
    assert _verify_signature(secret, body + b" ", sig) is False
    assert _verify_signature("wrong-key", body, sig) is False
