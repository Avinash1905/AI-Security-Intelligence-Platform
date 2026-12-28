"""Unit tests for defensive credential hygiene scanning."""

from __future__ import annotations

import importlib
import re

import pytest

TARGET_MODULE = "aisip.core.credentials"

CREDENTIAL_PATTERNS = (
    ("private_key_header", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("url_with_password", re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@")),
    ("bearer_literal", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}")),
)


def detect_credential_risks(text: str) -> list[str]:
    findings: list[str] = []
    for label, pattern in CREDENTIAL_PATTERNS:
        if pattern.search(text):
            findings.append(label)
    return findings


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_clean_configuration_has_no_findings() -> None:
    sample = "db_url=postgres://internal.service:5432/aisip\nauth=env:AISIP_TOKEN"
    assert detect_credential_risks(sample) == []


def test_detects_private_key_pem_marker() -> None:
    sample = "-----BEGIN RSA PRIVATE KEY-----\nplaceholder\n-----END RSA PRIVATE KEY-----"
    assert "private_key_header" in detect_credential_risks(sample)


def test_detects_embedded_url_credentials() -> None:
    sample = "connect https://svc_user:redactedpass@api.example.invalid/feed"
    assert "url_with_password" in detect_credential_risks(sample)


def test_detects_hardcoded_bearer_token() -> None:
    sample = "Authorization: Bearer abcdefghijklmnopqrstuvwx1234"
    assert "bearer_literal" in detect_credential_risks(sample)


def test_ignores_short_placeholder_bearer_text() -> None:
    sample = "Authorization: Bearer <TOKEN>"
    assert detect_credential_risks(sample) == []
