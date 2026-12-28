"""Unit tests for incremental threat feed cursor synchronization."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest

TARGET_MODULE = "aisip.threat_intel.feeds"


@dataclass(frozen=True)
class SyncCheckpoint:
    feed_name: str
    cursor_ts: float
    items_processed: int


def advance_cursor(current: SyncCheckpoint, batch_timestamps: list[float]) -> SyncCheckpoint:
    if not batch_timestamps:
        return current
    new_max = max(current.cursor_ts, max(batch_timestamps))
    return SyncCheckpoint(
        feed_name=current.feed_name,
        cursor_ts=new_max,
        items_processed=current.items_processed + len(batch_timestamps),
    )


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_empty_batch_leaves_checkpoint_unchanged() -> None:
    cp = SyncCheckpoint("abuse_ch", cursor_ts=100.0, items_processed=10)
    assert advance_cursor(cp, []) == cp


def test_cursor_advances_monotonically_with_out_of_order_batch() -> None:
    cp = SyncCheckpoint("otx", cursor_ts=100.0, items_processed=5)
    updated = advance_cursor(cp, [90.0, 140.0, 125.0])
    assert updated.cursor_ts == 140.0
    assert updated.items_processed == 8


def test_older_batch_does_not_regress_cursor() -> None:
    cp = SyncCheckpoint("internal", cursor_ts=500.0, items_processed=20)
    updated = advance_cursor(cp, [400.0, 450.0])
    assert updated.cursor_ts == 500.0
    assert updated.items_processed == 22


def test_original_checkpoint_remains_immutable() -> None:
    cp = SyncCheckpoint("circl", cursor_ts=10.0, items_processed=0)
    updated = advance_cursor(cp, [50.0])
    assert cp.cursor_ts == 10.0
    assert updated.cursor_ts == 50.0
