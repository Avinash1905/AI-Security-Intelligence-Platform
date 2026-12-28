"""Shared pytest fixtures for the AISIP test suite."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from aisip.core.config import reset_settings
from aisip.core.models import Alert, EventCategory, SecurityEvent, Severity


@pytest.fixture(autouse=True)
def _clean_global_settings() -> Iterator[None]:
    """Ensure global settings state never leaks across tests."""
    reset_settings()
    yield
    reset_settings()


@pytest.fixture
def sample_event() -> SecurityEvent:
    """Return a representative normalized authentication event."""
    return SecurityEvent(
        source="syslog",
        event_type="ssh.failed_login",
        category=EventCategory.AUTHENTICATION,
        severity=Severity.HIGH,
        message="Failed password for admin from 198.51.100.24 port 54322 ssh2",
        src_ip="198.51.100.24",
        src_port=54322,
        dst_ip="10.0.1.15",
        dst_port=22,
        protocol="tcp",
        user="admin",
        host="bastion-01",
        tags=["ssh", "auth"],
    )


@pytest.fixture
def sample_alert(sample_event: SecurityEvent) -> Alert:
    """Return a sample alert derived from ``sample_event``."""
    return Alert(
        rule_id="rule-ssh-bf",
        title="SSH brute-force burst detected",
        description="Multiple failed SSH authentication events observed.",
        severity=Severity.HIGH,
        risk_score=78.5,
        event_ids=[sample_event.event_id],
        mitre_techniques=["T1110.001"],
        tags=["ssh", "brute-force"],
    )


@pytest.fixture
def rfc5424_sample() -> str:
    return (
        '<165>1 2026-12-28T05:14:15.003Z host01.example.local sshd 1234 ID47 '
        '[auth@32473 user="alice" result="fail"] Failed password for alice'
    )


@pytest.fixture
def rfc3164_sample() -> str:
    return "<34>Dec 28 05:14:15 bastion-01 sshd[912]: Failed password for root from 198.51.100.24"


@pytest.fixture
def cef_sample() -> str:
    return (
        "Dec 28 05:14:15 fw-01 CEF:0|Acme|NetWall|2.1|1001|Blocked SSH|8|"
        "src=198.51.100.24 spt=42000 dst=10.0.1.15 dpt=22 proto=TCP act=block "
        "msg=Blocked repeated\\=SSH attempt"
    )


@pytest.fixture
def leef2_sample() -> str:
    return (
        "LEEF:2.0|IBM|QRadar|7.5|AUTH_FAIL|0x09|"
        "src=203.0.113.10\tdst=10.0.2.20\tdstPort=22\tusrName=bob\tsev=7\tmsg=Login denied"
    )
