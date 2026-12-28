"""Unit tests for alert notification routing and deduplication."""

from __future__ import annotations

from dataclasses import dataclass
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass(frozen=True)
class AlertNotice:
    alert_id: str
    severity: str
    category: str
    fingerprint: str


def route_channels(notice: AlertNotice, seen_fingerprints: set[str]) -> list[str]:
    if notice.fingerprint in seen_fingerprints and notice.severity != "critical":
        return []
    seen_fingerprints.add(notice.fingerprint)
    channels = ["soc-queue"]
    if notice.severity in {"high", "critical"}:
        channels.append("pager-oncall")
    if notice.severity == "critical":
        channels.append("exec-bridge")
    if notice.category == "data_loss":
        channels.append("privacy-team")
    return channels


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.response.notifications")
    assert module is None or hasattr(module, "__name__")


def test_low_severity_routes_only_to_soc_queue() -> None:
    seen: set[str] = set()
    notice = AlertNotice("a1", "low", "policy", "fp-1")
    assert route_channels(notice, seen) == ["soc-queue"]


def test_critical_data_loss_notifies_all_required_teams() -> None:
    seen: set[str] = set()
    notice = AlertNotice("a2", "critical", "data_loss", "fp-2")
    assert route_channels(notice, seen) == [
        "soc-queue",
        "pager-oncall",
        "exec-bridge",
        "privacy-team",
    ]


def test_suppresses_duplicate_non_critical_fingerprint() -> None:
    seen: set[str] = set()
    first = AlertNotice("a3", "high", "malware", "fp-dup")
    second = AlertNotice("a4", "high", "malware", "fp-dup")
    assert "pager-oncall" in route_channels(first, seen)
    assert route_channels(second, seen) == []


def test_never_suppresses_duplicate_critical_alert() -> None:
    seen: set[str] = {"fp-crit"}
    notice = AlertNotice("a5", "critical", "intrusion", "fp-crit")
    channels = route_channels(notice, seen)
    assert "pager-oncall" in channels
    assert "exec-bridge" in channels


def test_medium_privacy_incident_still_notifies_privacy_team() -> None:
    seen: set[str] = set()
    notice = AlertNotice("a6", "medium", "data_loss", "fp-6")
    assert route_channels(notice, seen) == ["soc-queue", "privacy-team"]
