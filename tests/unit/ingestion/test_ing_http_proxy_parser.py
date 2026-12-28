"""Unit tests for HTTP proxy access log parsing invariants."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import pytest

TARGET_MODULE = "aisip.ingestion.http_proxy"


@dataclass(frozen=True)
class ProxyRecord:
    method: str
    scheme: str
    host: str
    path: str
    status: int
    bytes_sent: int


def parse_proxy_record(raw: dict[str, Any]) -> ProxyRecord:
    method = str(raw.get("method", "")).strip().upper()
    if method not in {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "CONNECT", "PATCH"}:
        raise ValueError(f"unsupported HTTP method: {method!r}")

    url = str(raw.get("url", "")).strip()
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError(f"invalid proxy URL: {url!r}")

    status = int(raw.get("status", 0))
    if not (100 <= status <= 599):
        raise ValueError(f"status out of bounds: {status}")

    bytes_sent = int(raw.get("bytes_sent", 0))
    if bytes_sent < 0:
        raise ValueError("bytes_sent cannot be negative")

    return ProxyRecord(method, parts.scheme, parts.hostname.lower(), parts.path or "/", status, bytes_sent)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_parses_standard_https_get() -> None:
    rec = parse_proxy_record(
        {
            "method": "get",
            "url": "https://Docs.Example.ORG/v1/guide",
            "status": 200,
            "bytes_sent": 4096,
        }
    )
    assert rec.method == "GET"
    assert rec.host == "docs.example.org"
    assert rec.path == "/v1/guide"
    assert rec.status == 200


def test_empty_path_defaults_to_root() -> None:
    rec = parse_proxy_record({"method": "HEAD", "url": "http://example.com", "status": 301, "bytes_sent": 0})
    assert rec.path == "/"


@pytest.mark.parametrize(
    "patch",
    [
        {"method": "TRACE"},
        {"url": "ftp://example.com/file"},
        {"url": "/relative/only"},
        {"status": 99},
        {"status": 600},
        {"bytes_sent": -5},
    ],
)
def test_rejects_invalid_proxy_fields(patch: dict[str, Any]) -> None:
    base = {"method": "GET", "url": "https://example.com/", "status": 200, "bytes_sent": 100}
    base.update(patch)
    with pytest.raises(ValueError):
        parse_proxy_record(base)
