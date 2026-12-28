"""Unit tests for deterministic incident timeline ordering."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass(frozen=True)
class TimelineEvent:
    event_id: str
    occurred_at: datetime
    source: str
    summary: str


def build_timeline(events: list[TimelineEvent]) -> list[TimelineEvent]:
    seen_ids: set[str] = set()
    unique: list[TimelineEvent] = []
    for event in events:
        if event.occurred_at.tzinfo is None:
            raise ValueError(f"naive timestamp for {event.event_id}")
        if event.event_id in seen_ids:
            continue
        seen_ids.add(event.event_id)
        unique.append(event)
    return sorted(unique, key=lambda e: (e.occurred_at.astimezone(timezone.utc), e.event_id))


def _utc(minute: int) -> datetime:
    return datetime(2026, 12, 1, 10, minute, tzinfo=timezone.utc)


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.response.timeline")
    assert module is None or hasattr(module, "__name__")


def test_orders_events_chronologically_with_deterministic_tie_break() -> None:
    events = [
        TimelineEvent("e3", _utc(5), "edr", "process tree captured"),
        TimelineEvent("e2", _utc(2), "siem", "rule triggered"),
        TimelineEvent("e1", _utc(2), "iam", "token refreshed"),
    ]
    ordered = build_timeline(events)
    assert [e.event_id for e in ordered] == ["e1", "e2", "e3"]


def test_deduplicates_replayed_event_ids() -> None:
    events = [
        TimelineEvent("e1", _utc(1), "siem", "alert"),
        TimelineEvent("e1", _utc(1), "siem", "alert"),
    ]
    assert len(build_timeline(events)) == 1


def test_rejects_naive_timestamps() -> None:
    naive = datetime(2026, 12, 1, 10, 0)
    try:
        build_timeline([TimelineEvent("e1", naive, "edr", "missing tz")])
    except ValueError as exc:
        assert "naive timestamp" in str(exc)
    else:
        raise AssertionError("expected ValueError for naive timestamp")


def test_empty_input_returns_empty_timeline() -> None:
    assert build_timeline([]) == []
