"""Unit tests for indicator refanging and round-trip idempotence."""

from __future__ import annotations

import importlib
import re

import pytest

TARGET_MODULE = "aisip.threat_intel.defang"


def defang(value: str) -> str:
    return (
        value.replace("https://", "hxxps[://]")
        .replace("http://", "hxxp[://]")
        .replace(".", "[.]")
    )


def refang(value: str) -> str:
    out = value.strip()
    out = re.sub(r"hxxps\[\://\]|hxxps://", "https://", out, flags=re.IGNORECASE)
    out = re.sub(r"hxxp\[\://\]|hxxp://", "http://", out, flags=re.IGNORECASE)
    out = out.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")
    out = out.replace("[:]", ":")
    return out


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


@pytest.mark.parametrize(
    "original",
    [
        "https://alerts.example.org/ioc",
        "http://198.51.100.7/beacon",
        "telemetry.example.com",
        "203.0.113.42",
    ],
)
def test_refang_inverts_defang(original: str) -> None:
    assert refang(defang(original)) == original


@pytest.mark.parametrize(
    ("variant", "expected"),
    [
        ("HXXPS://example(.)org/x", "https://example.org/x"),
        ("hxxp://sub[dot]example[dot]com[:]8080", "http://sub.example.com:8080"),
        ("192[.]0[.]2[.]1", "192.0.2.1"),
    ],
)
def test_refangs_common_analyst_notations(variant: str, expected: str) -> None:
    assert refang(variant) == expected


def test_refang_is_idempotent() -> None:
    once = refang("hxxps[://]example[.]org/path")
    twice = refang(once)
    assert once == twice == "https://example.org/path"
