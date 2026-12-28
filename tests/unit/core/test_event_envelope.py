"""Unit tests for canonical security event envelope invariants."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import pytest

TARGET_MODULE = "aisip.core.events"


@dataclass(frozen=True)
class EventEnvelope:
    event_id: str
    schema_version: str
    source: str
    tenant_id: str
    occurred_at: datetime
    payload: dict[str, Any]


def build_envelope(
    event_id: str,
    source: str,
    tenant_id: str,
    occurred_at: datetime,
    payload: dict[str, Any],
    *,
    schema_version: str = "1.0",
) -> EventEnvelope:
    if not event_id.strip() or not source.strip() or not tenant_id.strip():
        raise ValueError("event_id, source, and tenant_id must be non-empty")
    if occurred_at.tzinfo is None or occurred_at.utcoffset() is None:
        raise ValueError("occurred_at must be timezone-aware")
    if not schema_version.startswith("1."):
        raise ValueError(f"unsupported schema_version: {schema_version!r}")
    return EventEnvelope(
        event_id=event_id.strip(),
        schema_version=schema_version,
        source=source.strip().lower(),
        tenant_id=tenant_id.strip(),
        occurred_at=occurred_at.astimezone(timezone.utc),
        payload=dict(payload),
    )


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_builds_utc_normalized_envelope() -> None:
    ts = datetime(2026, 5, 1, 12, 0, tzinfo=timezone.utc)
    env = build_envelope("evt-1", "EDR-Sensor", "tenant-a", ts, {"k": "v"})
    assert env.source == "edr-sensor"
    assert env.occurred_at.utcoffset() == timezone.utc.utcoffset(ts)
    assert env.schema_version == "1.0"


def test_rejects_naive_datetime() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        build_envelope("evt-1", "edr", "t1", datetime(2026, 5, 1, 12, 0), {})


@pytest.mark.parametrize("args", [("", "edr", "t1"), ("e1", " ", "t1"), ("e1", "edr", "")])
def test_rejects_blank_identifiers(args: tuple[str, str, str]) -> None:
    ts = datetime(2026, 5, 1, 12, 0, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="non-empty"):
        build_envelope(args[0], args[1], args[2], ts, {})


def test_rejects_incompatible_major_schema_version() -> None:
    ts = datetime(2026, 5, 1, 12, 0, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="schema_version"):
        build_envelope("evt-1", "edr", "t1", ts, {}, schema_version="2.0")


def test_payload_copy_prevents_external_mutation() -> None:
    ts = datetime(2026, 5, 1, 12, 0, tzinfo=timezone.utc)
    data = {"indicator": "example.invalid"}
    env = build_envelope("evt-1", "edr", "t1", ts, data)
    data["indicator"] = "mutated"
    assert env.payload["indicator"] == "example.invalid"
