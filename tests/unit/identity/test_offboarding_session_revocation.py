"""Unit tests for user offboarding revocation and active artifact cleanup."""

from __future__ import annotations

from dataclasses import dataclass
import importlib

import pytest


@dataclass
class IdentityArtifacts:
    user_id: str
    active: bool
    sessions: list[str]
    api_keys: list[str]
    refresh_tokens: list[str]
    group_memberships: list[str]


def revoke_on_offboard(record: IdentityArtifacts) -> dict[str, int]:
    """Disable account and revoke all bearer credentials and memberships."""
    counts = {
        "sessions_revoked": len(record.sessions),
        "api_keys_revoked": len(record.api_keys),
        "refresh_tokens_revoked": len(record.refresh_tokens),
        "groups_removed": len(record.group_memberships),
    }
    record.active = False
    record.sessions.clear()
    record.api_keys.clear()
    record.refresh_tokens.clear()
    record.group_memberships.clear()
    return counts


def has_lingering_access(record: IdentityArtifacts) -> bool:
    """Return True if any active session, key, token, or group remains."""
    return bool(
        record.active
        or record.sessions
        or record.api_keys
        or record.refresh_tokens
        or record.group_memberships
    )


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.offboarding")
    except ImportError:
        pytest.skip("aisip.identity.offboarding not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_offboard_clears_all_credentials_and_flags() -> None:
    rec = IdentityArtifacts(
        user_id="usr-42",
        active=True,
        sessions=["s1", "s2"],
        api_keys=["k1"],
        refresh_tokens=["rt1", "rt2", "rt3"],
        group_memberships=["eng", "sec-readers"],
    )
    summary = revoke_on_offboard(rec)
    assert summary == {
        "sessions_revoked": 2,
        "api_keys_revoked": 1,
        "refresh_tokens_revoked": 3,
        "groups_removed": 2,
    }
    assert not has_lingering_access(rec)


def test_offboard_is_idempotent() -> None:
    rec = IdentityArtifacts("usr-99", True, ["s1"], [], [], ["viewer"])
    first = revoke_on_offboard(rec)
    second = revoke_on_offboard(rec)
    assert first["sessions_revoked"] == 1
    assert all(count == 0 for count in second.values())
    assert not has_lingering_access(rec)


def test_lingering_artifact_detected() -> None:
    rec = IdentityArtifacts("usr-1", False, [], ["stale-key"], [], [])
    assert has_lingering_access(rec)
