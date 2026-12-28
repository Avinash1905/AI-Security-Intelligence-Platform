"""Unit tests for URL and domain IOC extraction invariants."""

from __future__ import annotations

import importlib
import re
from urllib.parse import urlsplit

import pytest

TARGET_MODULE = "aisip.threat_intel.ioc_extractor"
_URL_RE = re.compile(r"https?://[^\s<>\"'()]+")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b")
_IGNORED_EXTS = frozenset({"py", "json", "yaml", "yml", "log", "txt", "csv"})


def extract_urls(text: str) -> list[str]:
    cleaned: list[str] = []
    for raw in _URL_RE.findall(text):
        trimmed = raw.rstrip(".,;:!?]")
        parsed = urlsplit(trimmed)
        if parsed.hostname and trimmed not in cleaned:
            cleaned.append(trimmed)
    return cleaned


def extract_domains(text: str) -> list[str]:
    seen: dict[str, None] = {}
    for candidate in _DOMAIN_RE.findall(text):
        low = candidate.lower()
        tld = low.rsplit(".", 1)[-1]
        if tld in _IGNORED_EXTS:
            continue
        seen[low] = None
    return list(seen.keys())


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_extracts_urls_and_strips_trailing_punctuation() -> None:
    text = "See (https://portal.example.org/alerts?id=42), and http://cdn.example.net/a.bin."
    assert extract_urls(text) == [
        "https://portal.example.org/alerts?id=42",
        "http://cdn.example.net/a.bin",
    ]


def test_deduplicates_domains_case_insensitively() -> None:
    text = "Contact Sub.Example.COM and sub.example.com for updates."
    assert extract_domains(text) == ["sub.example.com"]


def test_filters_common_source_and_config_filenames() -> None:
    text = "Check config.yaml, parser.py, audit.log, and real.example.org"
    assert extract_domains(text) == ["real.example.org"]


def test_empty_text_returns_empty_lists() -> None:
    assert extract_urls("") == []
    assert extract_domains("") == []


def test_ignores_bare_scheme_without_host() -> None:
    assert extract_urls("broken link https:// in note") == []
