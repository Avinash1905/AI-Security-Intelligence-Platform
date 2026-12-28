"""Unit tests for core config, exception hierarchy, models, and utilities."""

from __future__ import annotations

import pytest

from aisip.core.config import Environment, LogLevel, get_settings, load_settings, reset_settings
from aisip.core.exceptions import AISIPError
from aisip.core.models import (
    Alert,
    AlertStatus,
    Asset,
    AssetType,
    EventCategory,
    Incident,
    IncidentStatus,
    Indicator,
    SecurityEvent,
    Severity,
)
from aisip.core.utils import extract_ips, ip_in_cidrs, is_private_ip, is_public_ip, is_valid_ip


@pytest.mark.unit
def test_load_settings_from_env_mapping() -> None:
    settings = load_settings(env={"AISIP_ENV": "testing", "AISIP_LOG_LEVEL": "DEBUG"})
    reset_settings(settings)
    assert settings.environment == Environment.TESTING
    assert settings.telemetry.log_level == LogLevel.DEBUG
    assert get_settings() is settings


@pytest.mark.unit
def test_aisip_error_serialization_and_context() -> None:
    err = AISIPError("pipeline failure", code="PIPE_FAIL", retryable=True)
    err.with_context(stage="parse")
    payload = err.to_dict()
    assert payload["error_type"] == "AISIPError"
    assert payload["code"] == "PIPE_FAIL"
    assert payload["retryable"] is True
    assert payload["context"] == {"stage": "parse"}


@pytest.mark.unit
def test_severity_ordering() -> None:
    assert Severity.INFO < Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL
    assert Severity.CRITICAL >= Severity.HIGH


@pytest.mark.unit
def test_security_event_roundtrip_and_tags(sample_event: SecurityEvent) -> None:
    sample_event.add_tag("  Production ")
    sample_event.add_tag("production")
    assert sample_event.tags.count("production") == 1

    data = sample_event.to_dict(include_raw=False)
    restored = SecurityEvent.from_dict(data)
    assert restored.event_id == sample_event.event_id
    assert restored.category == EventCategory.AUTHENTICATION
    assert restored.severity == Severity.HIGH
    assert restored.src_ip == "198.51.100.24"


@pytest.mark.unit
def test_alert_incident_indicator_and_asset_models(sample_alert: Alert) -> None:
    sample_alert.transition(AlertStatus.TRIAGED)
    assert sample_alert.status == AlertStatus.TRIAGED

    indicator = Indicator(kind="ipv4", value="198.51.100.24", confidence=0.9)
    assert Indicator.from_dict(indicator.to_dict()) == indicator

    asset = Asset(asset_id="srv-1", hostname="bastion-01", asset_type=AssetType.SERVER, criticality=5)
    assert Asset.from_dict(asset.to_dict()).criticality == 5

    incident = Incident(title="SSH brute force incident", severity=Severity.HIGH)
    incident.attach_alert(sample_alert.alert_id)
    incident.transition(IncidentStatus.CONTAINED, actor="analyst")
    assert sample_alert.alert_id in incident.alert_ids
    assert incident.status == IncidentStatus.CONTAINED
    assert len(incident.timeline) == 2


@pytest.mark.unit
def test_ip_and_cidr_utilities() -> None:
    assert is_valid_ip("10.0.0.1")
    assert not is_valid_ip("999.0.0.1")
    assert is_private_ip("10.10.1.5")
    assert not is_public_ip("10.10.1.5")
    assert is_public_ip("8.8.8.8")
    assert ip_in_cidrs("10.2.3.4", ["10.0.0.0/8"])
    assert not ip_in_cidrs("192.0.2.1", ["10.0.0.0/8"])
    ips = extract_ips("src=10.0.0.1 dst=8.8.8.8 repeat=10.0.0.1", include_private=False)
    assert ips == ["8.8.8.8"]
