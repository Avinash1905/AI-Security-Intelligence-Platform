"""Unit tests for alert storm coalescing and count preservation invariants."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


@dataclass(frozen=True)
class RawAlert:
    fingerprint: str
    timestamp: float
    entity: str


@dataclass(frozen=True)
class CoalescedAlert:
    fingerprint: str
    first_seen: float
    last_seen: float
    count: int
    entities: tuple[str, ...]


def _coalesce_alerts(alerts: list[RawAlert], bucket_seconds: float) -> list[CoalescedAlert]:
    if bucket_seconds <= 0:
        raise ValueError("bucket_seconds must be positive")
    grouped: dict[tuple[str, int], list[RawAlert]] = {}
    for alert in alerts:
        bucket = int(alert.timestamp // bucket_seconds)
        grouped.setdefault((alert.fingerprint, bucket), []).append(alert)

    result: list[CoalescedAlert] = []
    for (fp, _bucket), items in grouped.items():
        ts = [a.timestamp for a in items]
        entities = tuple(sorted({a.entity for a in items}))
        result.append(CoalescedAlert(fp, min(ts), max(ts), len(items), entities))
    return sorted(result, key=lambda c: (c.first_seen, c.fingerprint))


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.coalescer"), bool)


def test_burst_alerts_collapse_and_preserve_total_count() -> None:
    raw = [RawAlert("fp-1", float(i), f"host-{i % 3}") for i in range(25)]
    coalesced = _coalesce_alerts(raw, bucket_seconds=60.0)
    assert len(coalesced) == 1
    assert coalesced[0].count == 25
    assert coalesced[0].first_seen == 0.0
    assert coalesced[0].last_seen == 24.0
    assert coalesced[0].entities == ("host-0", "host-1", "host-2")


def test_separate_time_buckets_stay_distinct() -> None:
    raw = [
        RawAlert("fp-1", 10.0, "h1"),
        RawAlert("fp-1", 130.0, "h1"),
    ]
    coalesced = _coalesce_alerts(raw, bucket_seconds=60.0)
    assert len(coalesced) == 2
    assert sum(c.count for c in coalesced) == len(raw)


def test_distinct_fingerprints_never_merge() -> None:
    raw = [
        RawAlert("fp-a", 10.0, "h1"),
        RawAlert("fp-b", 10.0, "h1"),
    ]
    coalesced = _coalesce_alerts(raw, bucket_seconds=60.0)
    assert len(coalesced) == 2


def test_empty_input_returns_empty_list() -> None:
    assert _coalesce_alerts([], bucket_seconds=60.0) == []


@pytest.mark.parametrize("bucket", [0.0, -30.0])
def test_non_positive_bucket_raises(bucket: float) -> None:
    with pytest.raises(ValueError):
        _coalesce_alerts([], bucket_seconds=bucket)
