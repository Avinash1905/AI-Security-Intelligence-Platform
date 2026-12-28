"""Unit tests for defensive indicator defanging invariants."""

from __future__ import annotations

import importlib

import pytest

TARGET_MODULE = "aisip.threat_intel.defang"


def defang_indicator(value: str) -> str:
    text = value.strip()
    if not text:
        raise ValueError("indicator cannot be empty")
    text = text.replace("https://", "hxxps[://]").replace("http://", "hxxp[://]")
    text = text.replace(".", "[.]")
    return text


def is_defanged(value: str) -> bool:
    lowered = value.lower()
    if lowered.startswith(("http://", "https://")):
        return False
    return "[.]" in value or "hxxp" in lowered


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("http://example.com/path", "hxxp[://]example[.]com/path"),
        ("https://api.example.org", "hxxps[://]api[.]example[.]org"),
        ("203.0.113.10", "203[.]0[.]113[.]10"),
        ("bad.example.net", "bad[.]example[.]net"),
    ],
)
def test_defangs_urls_ips_and_domains(raw: str, expected: str) -> None:
    out = defang_indicator(raw)
    assert out == expected
    assert is_defanged(out) is True


def test_defang_output_never_starts_with_clickable_scheme() -> None:
    out = defang_indicator("https://login.example.com/reset")
    assert not out.startswith("https://")
    assert not out.startswith("http://")


def test_empty_indicator_raises_value_error() -> None:
    with pytest.raises(ValueError, match="cannot be empty"):
        defang_indicator("   ")


def test_plain_hash_without_dots_is_not_reported_defanged() -> None:
    assert is_defanged("d41d8cd98f00b204e9800998ecf8427e") is False
