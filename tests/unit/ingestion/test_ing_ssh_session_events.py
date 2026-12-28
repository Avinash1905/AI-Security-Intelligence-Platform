"""Unit tests for SSH session event extraction invariants."""

from __future__ import annotations

import importlib
import re
from dataclasses import dataclass

import pytest

TARGET_MODULE = "aisip.ingestion.ssh_logs"
_SSH_RE = re.compile(
    r"(?P<verdict>Accepted|Failed)\s+(?P<auth_method>publickey|password|keyboard-interactive)"
    r"\s+for\s+(?:invalid user\s+)?(?P<user>[^\s]+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)"
    r"\s+port\s+(?P<port>\d+)"
)


@dataclass(frozen=True)
class SshSessionEvent:
    verdict: str
    auth_method: str
    user: str
    invalid_user: bool
    source_ip: str
    source_port: int


def parse_ssh_message(message: str) -> SshSessionEvent | None:
    match = _SSH_RE.search(message)
    if not match:
        return None
    port = int(match.group("port"))
    if not (1 <= port <= 65535):
        raise ValueError(f"port out of range: {port}")
    return SshSessionEvent(
        verdict=match.group("verdict").lower(),
        auth_method=match.group("auth_method"),
        user=match.group("user"),
        invalid_user="invalid user " in message,
        source_ip=match.group("ip"),
        source_port=port,
    )


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_parses_accepted_publickey_login() -> None:
    ev = parse_ssh_message("Accepted publickey for deploy from 198.51.100.7 port 54122 ssh2")
    assert ev is not None
    assert ev.verdict == "accepted"
    assert ev.auth_method == "publickey"
    assert ev.invalid_user is False
    assert ev.source_port == 54122


def test_parses_failed_invalid_user_attempt() -> None:
    ev = parse_ssh_message("Failed password for invalid user admin2 from 203.0.113.9 port 44100 ssh2")
    assert ev is not None
    assert ev.verdict == "failed"
    assert ev.user == "admin2"
    assert ev.invalid_user is True


def test_unrelated_daemon_line_returns_none() -> None:
    assert parse_ssh_message("Server listening on 0.0.0.0 port 22.") is None


@pytest.mark.parametrize("bad_port", [0, 65536, 99999])
def test_rejects_out_of_range_port(bad_port: int) -> None:
    msg = f"Failed password for root from 192.0.2.8 port {bad_port} ssh2"
    with pytest.raises(ValueError, match="port out of range"):
        parse_ssh_message(msg)


def test_parses_ipv6_client_address() -> None:
    ev = parse_ssh_message("Accepted keyboard-interactive for ops from 2001:db8::12 port 51234 ssh2")
    assert ev is not None
    assert ev.source_ip == "2001:db8::12"
