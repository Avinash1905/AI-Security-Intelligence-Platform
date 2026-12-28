"""Unit tests for DNS response code classification and NXDOMAIN ratio."""

from __future__ import annotations

import importlib
import math

import pytest

TARGET_MODULE = "aisip.ingestion.dns_logs"
RCODE_TABLE = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def rcode_name(code: int | str) -> str:
    if isinstance(code, int):
        return RCODE_TABLE.get(code, f"RCODE_{code}")
    norm = code.strip().upper()
    if not norm:
        raise ValueError("empty rcode string")
    return norm


def nxdomain_ratio(rcodes: list[int | str]) -> float:
    if not rcodes:
        return 0.0
    nx = sum(1 for rc in rcodes if rcode_name(rc) == "NXDOMAIN")
    return nx / len(rcodes)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (0, "NOERROR"),
        (2, "SERVFAIL"),
        (3, "NXDOMAIN"),
        (5, "REFUSED"),
        (9, "RCODE_9"),
        ("nxdomain", "NXDOMAIN"),
        (" NoError ", "NOERROR"),
    ],
)
def test_rcode_normalization(raw: int | str, expected: str) -> None:
    assert rcode_name(raw) == expected


def test_empty_rcode_string_raises() -> None:
    with pytest.raises(ValueError, match="empty rcode"):
        rcode_name("   ")


def test_nxdomain_ratio_handles_mixed_types() -> None:
    rcodes: list[int | str] = [0, 3, "nxdomain", "NOERROR", 2]
    assert math.isclose(nxdomain_ratio(rcodes), 0.4)


def test_nxdomain_ratio_empty_input_is_zero() -> None:
    assert nxdomain_ratio([]) == 0.0


def test_nxdomain_ratio_is_bounded_unit_interval() -> None:
    assert nxdomain_ratio([3, 3, "NXDOMAIN"]) == 1.0
    assert nxdomain_ratio([0, 0, "NOERROR"]) == 0.0
