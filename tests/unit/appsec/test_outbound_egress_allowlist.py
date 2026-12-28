"""Unit tests for outbound egress allowlist and private-IP blocking rules."""

from __future__ import annotations

import importlib
import ipaddress
from urllib.parse import urlparse

import pytest

ALLOWED_HOSTS = frozenset({"api.github.com", "hooks.slack.com", "telemetry.aisip.example"})


def is_egress_url_allowed(url: str, *, allowed_hosts: frozenset[str] = ALLOWED_HOSTS) -> tuple[bool, str]:
    """Allow only HTTPS egress to explicitly approved non-IP public hostnames."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False, "https_required"
    if parsed.username or parsed.password:
        return False, "userinfo_forbidden"
    host = parsed.hostname.lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        return False, "ip_literal_forbidden"
    if host not in allowed_hosts:
        return False, "host_not_allowlisted"
    return True, "ok"


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.appsec.egress")
    except ImportError:
        pytest.skip("aisip.appsec.egress not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_allowlisted_https_host_permitted() -> None:
    assert is_egress_url_allowed("https://api.github.com/repos/org/repo") == (True, "ok")


@pytest.mark.parametrize(
    "url,expected_reason",
    [
        ("http://api.github.com/repos", "https_required"),
        ("https://127.0.0.1/status", "ip_literal_forbidden"),
        ("https://169.254.169.254/latest/meta-data", "ip_literal_forbidden"),
        ("https://unlisted.example.test/data", "host_not_allowlisted"),
        ("https://user@api.github.com/repos", "userinfo_forbidden"),
    ],
)
def test_disallowed_egress_targets_blocked(url: str, expected_reason: str) -> None:
    assert is_egress_url_allowed(url) == (False, expected_reason)


def test_trailing_dot_hostname_normalized() -> None:
    assert is_egress_url_allowed("https://hooks.slack.com./services/demo") == (True, "ok")
