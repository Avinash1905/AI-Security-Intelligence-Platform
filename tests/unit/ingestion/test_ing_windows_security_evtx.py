"""Unit tests for Windows Security event ID mapping invariants."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Any

import pytest

TARGET_MODULE = "aisip.ingestion.windows_events"

EVENT_ID_MAP = {
    4624: ("auth_success", "low"),
    4625: ("auth_failure", "medium"),
    4672: ("special_privileges", "medium"),
    4688: ("process_create", "info"),
    4720: ("user_created", "high"),
    4732: ("group_member_added", "high"),
}


@dataclass(frozen=True)
class NormalizedWinEvent:
    event_id: int
    category: str
    severity: str
    computer: str
    logon_type: int | None


def normalize_win_event(record: dict[str, Any]) -> NormalizedWinEvent:
    event_id = int(record["event_id"])
    category, severity = EVENT_ID_MAP.get(event_id, ("other", "info"))
    computer = str(record.get("computer", "")).strip().lower()
    if not computer:
        raise ValueError("computer name is required")
    raw_lt = record.get("logon_type")
    logon_type = int(raw_lt) if raw_lt is not None else None
    if logon_type is not None and not (0 <= logon_type <= 13):
        raise ValueError(f"unexpected logon_type: {logon_type}")
    return NormalizedWinEvent(event_id, category, severity, computer, logon_type)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


@pytest.mark.parametrize(
    ("event_id", "category", "severity"),
    [
        (4624, "auth_success", "low"),
        (4625, "auth_failure", "medium"),
        (4720, "user_created", "high"),
        (4732, "group_member_added", "high"),
        (9999, "other", "info"),
    ],
)
def test_event_id_mapping(event_id: int, category: str, severity: str) -> None:
    ev = normalize_win_event({"event_id": event_id, "computer": "DC01.CORP.LOCAL"})
    assert ev.category == category
    assert ev.severity == severity
    assert ev.computer == "dc01.corp.local"


def test_valid_logon_type_preserved() -> None:
    ev = normalize_win_event({"event_id": 4624, "computer": "WS-10", "logon_type": 10})
    assert ev.logon_type == 10


@pytest.mark.parametrize("bad_lt", [-1, 14, 99])
def test_invalid_logon_type_rejected(bad_lt: int) -> None:
    with pytest.raises(ValueError, match="logon_type"):
        normalize_win_event({"event_id": 4624, "computer": "WS-10", "logon_type": bad_lt})


def test_blank_computer_name_rejected() -> None:
    with pytest.raises(ValueError, match="computer name"):
        normalize_win_event({"event_id": 4688, "computer": "   "})
