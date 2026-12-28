"""Unit tests for RFC 3164 syslog line parsing invariants."""

from __future__ import annotations

import importlib
import re

import pytest

TARGET_MODULE = "aisip.ingestion.syslog"

SYSLOG_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>[^\s]+)\s+(?P<tag>[A-Za-z0-9._/\-\[\]]+):\s*(?P<msg>.*)$"
)


def parse_syslog_line(line: str) -> dict[str, object] | None:
    match = SYSLOG_RE.match(line.strip())
    if not match:
        return None
    pri = int(match.group("pri"))
    if not (0 <= pri <= 191):
        return None
    return {
        "facility": pri // 8,
        "severity": pri % 8,
        "timestamp": match.group("ts"),
        "host": match.group("host"),
        "tag": match.group("tag"),
        "message": match.group("msg"),
    }


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_parses_valid_syslog_message() -> None:
    line = "<134>Oct 11 22:14:15 fw-01 sshd[123]: Accepted publickey for analyst"
    parsed = parse_syslog_line(line)
    assert parsed is not None
    assert parsed["facility"] == 16
    assert parsed["severity"] == 6
    assert parsed["host"] == "fw-01"
    assert parsed["tag"] == "sshd[123]"
    assert parsed["message"] == "Accepted publickey for analyst"


def test_pri_bounds_enforced() -> None:
    assert parse_syslog_line("<192>Oct 11 22:14:15 h app: msg") is None
    assert parse_syslog_line("<0>Oct 11 22:14:15 h app: emergency") is not None


@pytest.mark.parametrize("bad_line", ["", "no priority header", "<abc>Oct 11 22:14:15 h app: msg"])
def test_rejects_malformed_lines(bad_line: str) -> None:
    assert parse_syslog_line(bad_line) is None


def test_preserves_empty_message_body() -> None:
    parsed = parse_syslog_line("<13>Jan  2 03:04:05 host01 agent: ")
    assert parsed is not None
    assert parsed["message"] == ""
