"""Edge-case unit tests for principal ID length bounds and event clock skew."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib
import re

import pytest

PRINCIPAL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]$")


def is_valid_principal_id(raw: str) -> bool:
    """Validate bounded principal IDs rejecting whitespace, control chars, and extremes."""
    if raw != raw.strip():
        return False
    return bool(PRINCIPAL_ID_RE.match(raw))


def clamp_event_timestamp(
    event_ts: datetime,
    server_now: datetime,
    *,
    max_future_skew: timedelta = timedelta(seconds=60),
) -> tuple[datetime, bool]:
    """Clamp slightly future-dated client timestamps to prevent window evasion."""
    if event_ts.tzinfo is None or server_now.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware")
    event_utc = event_ts.astimezone(timezone.utc)
    now_utc = server_now.astimezone(timezone.utc)
    if event_utc > now_utc + max_future_skew:
        return now_utc, True
    return event_utc, False


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.principals")
    except ImportError:
        pytest.skip("aisip.identity.principals not installed in isolated run")
    assert mod is not None


@pytest.mark.parametrize(
    "pid,expected",
    [
        ("abc", True),
        ("a" * 64, True),
        ("ab", False),
        ("a" * 65, False),
        ("-leading", False),
        ("trailing-", False),
        ("user name", False),
        ("Upper", False),
        ("alice\n", False),
        ("", False),
    ],
)
def test_principal_id_boundary_lengths_and_chars(pid: str, expected: bool) -> None:
    assert is_valid_principal_id(pid) is expected


def test_future_skew_beyond_tolerance_is_clamped_to_server_now() -> None:
    now = datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)
    ts, clamped = clamp_event_timestamp(now + timedelta(minutes=10), now)
    assert clamped is True
    assert ts == now


def test_minor_future_skew_within_tolerance_is_preserved() -> None:
    now = datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)
    future = now + timedelta(seconds=45)
    ts, clamped = clamp_event_timestamp(future, now)
    assert clamped is False
    assert ts == future


def test_naive_timestamp_raises_value_error() -> None:
    now = datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="timezone-aware"):
        clamp_event_timestamp(datetime(2026, 11, 1, 12, 0), now)
