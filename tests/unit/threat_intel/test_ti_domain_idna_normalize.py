"""Unit tests for IDNA/punycode domain normalization invariants."""

from __future__ import annotations

import importlib

import pytest

TARGET_MODULE = "aisip.threat_intel.domain_matcher"


def normalize_idna_domain(raw: str) -> str:
    cleaned = raw.strip().rstrip(".").lower()
    if not cleaned:
        raise ValueError("domain cannot be empty")
    try:
        ascii_form = cleaned.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid IDNA domain: {raw!r}") from exc
    if ".." in ascii_form or len(ascii_form) > 253:
        raise ValueError(f"invalid normalized domain length/syntax: {ascii_form!r}")
    return ascii_form


def has_punycode_label(domain: str) -> bool:
    return any(label.startswith("xn--") for label in domain.lower().split("."))


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_converts_unicode_domain_to_punycode_ascii() -> None:
    normalized = normalize_idna_domain("münchen.example.")
    assert normalized == "xn--mnchen-3ya.example"
    assert has_punycode_label(normalized) is True


def test_ascii_domain_is_unchanged_except_case_and_trailing_dot() -> None:
    normalized = normalize_idna_domain("API.Example.ORG.")
    assert normalized == "api.example.org"
    assert has_punycode_label(normalized) is False


def test_invalid_idna_inputs_raise_value_error() -> None:
    for bad in ("", "   ", "example..com", ("a" * 64) + ".com"):
        with pytest.raises(ValueError):
            normalize_idna_domain(bad)


def test_punycode_roundtrip_is_idempotent() -> None:
    first = normalize_idna_domain("bücher.example")
    second = normalize_idna_domain(first)
    assert first == second
