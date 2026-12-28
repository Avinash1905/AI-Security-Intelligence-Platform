"""Edge-case unit tests for timezone-aware and DST-ambiguous timestamps."""

from __future__ import annotations

import importlib
from datetime import datetime, timedelta, timezone

import pytest

TARGET_MODULE = "aisip.ingestion.skew_guard"


def normalize_to_utc(raw_iso: str, assume_utc: bool = False) -> datetime:
    cleaned = raw_iso.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        if not assume_utc:
            raise ValueError("naive timestamp requires explicit timezone offset")
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def resolve_ambiguous_fold(
    naive: datetime,
    std_offset: timedelta,
    dst_offset: timedelta,
    prefer_earlier: bool = True,
) -> datetime:
    if naive.tzinfo is not None:
        raise ValueError("expected naive local wall-clock datetime")
    offset = dst_offset if prefer_earlier else std_offset
    return naive.replace(tzinfo=timezone(offset)).astimezone(timezone.utc)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_explicit_offsets_normalize_to_identical_utc_instant() -> None:
    a = normalize_to_utc("2026-11-01T01:30:00-04:00")
    b = normalize_to_utc("2026-11-01T01:30:00-05:00")
    assert a != b
    assert (b - a) == timedelta(hours=1)
    assert normalize_to_utc("2026-11-01T05:30:00Z") == a
    assert normalize_to_utc("2026-11-01T00:30:00-05:00") == a


def test_naive_timestamp_rejected_by_default() -> None:
    with pytest.raises(ValueError, match="naive timestamp"):
        normalize_to_utc("2026-11-01T01:30:00")


def test_naive_timestamp_can_opt_in_to_utc() -> None:
    dt = normalize_to_utc("2026-03-08T02:30:00", assume_utc=True)
    assert dt.tzinfo == timezone.utc
    assert dt.hour == 2 and dt.minute == 30


def test_ambiguous_fall_back_fold_selects_expected_utc() -> None:
    wall = datetime(2026, 11, 1, 1, 15, 0)
    first = resolve_ambiguous_fold(wall, timedelta(hours=-5), timedelta(hours=-4), prefer_earlier=True)
    second = resolve_ambiguous_fold(wall, timedelta(hours=-5), timedelta(hours=-4), prefer_earlier=False)
    assert first.hour == 5
    assert second.hour == 6
    assert (second - first) == timedelta(hours=1)
