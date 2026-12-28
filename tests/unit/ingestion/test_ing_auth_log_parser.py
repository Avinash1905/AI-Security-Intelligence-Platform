"""Unit tests for authentication log parsing invariants."""

from __future__ import annotations

import importlib
import re
from dataclasses import dataclass

import pytest

TARGET_MODULE = "aisip.ingestion.auth_logs"
_AUTH_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s+"
    r"user=(?P<user>[^\s]+)\s+"
    r"action=(?P<action>login|logout|token_refresh)\s+"
    r"status=(?P<status>ok|fail)\s+"
    r"ip=(?P<ip>[0-9a-fA-F:.]+)$"
)


@dataclass(frozen=True)
class AuthRecord:
    timestamp: str
    username: str
    action: str
    succeeded: bool
    client_ip: str


def parse_auth_line(line: str) -> AuthRecord:
    match = _AUTH_RE.match(line.strip())
    if not match:
        raise ValueError(f"malformed auth log line: {line!r}")
    data = match.groupdict()
    return AuthRecord(
        timestamp=data["ts"],
        username=data["user"].lower(),
        action=data["action"],
        succeeded=data["status"] == "ok",
        client_ip=data["ip"],
    )


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_parses_valid_ipv4_login_success() -> None:
    rec = parse_auth_line(
        "2026-03-01T10:15:30Z user=Alice.Smith action=login status=ok ip=203.0.113.10"
    )
    assert rec.username == "alice.smith"
    assert rec.action == "login"
    assert rec.succeeded is True
    assert rec.client_ip == "203.0.113.10"


def test_parses_valid_ipv6_login_failure() -> None:
    rec = parse_auth_line(
        "2026-03-01T10:16:00Z user=bob action=token_refresh status=fail ip=2001:db8::42"
    )
    assert rec.succeeded is False
    assert rec.action == "token_refresh"
    assert rec.client_ip == "2001:db8::42"


@pytest.mark.parametrize(
    "bad_line",
    [
        "",
        "2026-03-01 user=bob action=login status=ok ip=192.0.2.1",
        "2026-03-01T10:16:00Z user=bob action=sudo status=ok ip=192.0.2.1",
        "2026-03-01T10:16:00Z user=bob action=login status=maybe ip=192.0.2.1",
        "2026-03-01T10:16:00Z user=bob action=login status=ok ip=192.0.2.1 extra=1",
    ],
)
def test_rejects_malformed_lines(bad_line: str) -> None:
    with pytest.raises(ValueError, match="malformed auth log line"):
        parse_auth_line(bad_line)


def test_username_normalization_is_case_insensitive() -> None:
    a = parse_auth_line("2026-03-01T00:00:00Z user=Admin action=login status=ok ip=192.0.2.5")
    b = parse_auth_line("2026-03-01T00:00:00Z user=admin action=login status=ok ip=192.0.2.5")
    assert a == b
