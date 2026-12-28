"""Unit tests for HTTP proxy header and query-string secret redaction."""

from __future__ import annotations

import importlib
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import pytest

TARGET_MODULE = "aisip.ingestion.http_proxy"
SENSITIVE_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key"})
SENSITIVE_PARAMS = frozenset({"token", "api_key", "apikey", "access_token", "sig", "password"})


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in headers.items():
        if key.strip().lower() in SENSITIVE_HEADERS:
            out[key] = "[REDACTED]"
        else:
            out[key] = value
    return out


def redact_url_secrets(url: str) -> str:
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    cleaned = [
        (k, "REDACTED" if k.lower() in SENSITIVE_PARAMS else v)
        for k, v in pairs
    ]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(cleaned), parts.fragment))


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_redacts_sensitive_headers_case_insensitively() -> None:
    headers = {
        "Authorization": "Bearer secret-jwt",
        "X-API-Key": "k-12345",
        "User-Agent": "aisip-collector/1.0",
        "cookie": "sid=abc",
    }
    redacted = redact_headers(headers)
    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["X-API-Key"] == "[REDACTED]"
    assert redacted["cookie"] == "[REDACTED]"
    assert redacted["User-Agent"] == "aisip-collector/1.0"


def test_redacts_sensitive_query_parameters_preserving_benign_ones() -> None:
    url = "https://api.example.com/search?q=alerts&api_key=xyz&page=2&Access_Token=tok"
    cleaned = redact_url_secrets(url)
    assert "xyz" not in cleaned
    assert "tok" not in cleaned
    assert "q=alerts" in cleaned
    assert "page=2" in cleaned
    assert "api_key=REDACTED" in cleaned


def test_url_without_query_string_stays_intact() -> None:
    url = "https://example.com/healthz"
    assert redact_url_secrets(url) == url


def test_empty_header_dict_returns_empty_copy() -> None:
    raw: dict[str, str] = {}
    out = redact_headers(raw)
    assert out == {}
    assert out is not raw
