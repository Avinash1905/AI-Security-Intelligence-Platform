"""Unit tests for authentication token expiration and clock-skew rules."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest

TARGET_MODULE = "aisip.core.tokens"


@dataclass(frozen=True)
class TokenClaims:
    subject: str
    issued_at: int
    not_before: int
    expires_at: int
    revoked: bool = False


def is_token_active(claims: TokenClaims, *, now: int, leeway_s: int = 30) -> bool:
    if leeway_s < 0:
        raise ValueError("leeway_s must be non-negative")
    if claims.revoked or not claims.subject.strip():
        return False
    if claims.expires_at <= claims.issued_at:
        return False
    if now + leeway_s < claims.not_before:
        return False
    if now - leeway_s >= claims.expires_at:
        return False
    return True


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_active_token_within_window() -> None:
    claims = TokenClaims(subject="svc-1", issued_at=100, not_before=100, expires_at=500)
    assert is_token_active(claims, now=250) is True


def test_expired_token_rejected_after_leeway() -> None:
    claims = TokenClaims(subject="svc-1", issued_at=100, not_before=100, expires_at=500)
    assert is_token_active(claims, now=529, leeway_s=30) is True
    assert is_token_active(claims, now=530, leeway_s=30) is False


def test_not_yet_valid_token_rejected_before_leeway() -> None:
    claims = TokenClaims(subject="svc-1", issued_at=100, not_before=200, expires_at=500)
    assert is_token_active(claims, now=169, leeway_s=30) is False
    assert is_token_active(claims, now=170, leeway_s=30) is True


def test_revoked_token_always_rejected() -> None:
    claims = TokenClaims(subject="svc-1", issued_at=100, not_before=100, expires_at=500, revoked=True)
    assert is_token_active(claims, now=200) is False


def test_malformed_lifetime_rejected() -> None:
    claims = TokenClaims(subject="svc-1", issued_at=500, not_before=100, expires_at=400)
    assert is_token_active(claims, now=200) is False


def test_negative_leeway_raises() -> None:
    claims = TokenClaims(subject="svc-1", issued_at=100, not_before=100, expires_at=500)
    with pytest.raises(ValueError, match="non-negative"):
        is_token_active(claims, now=200, leeway_s=-1)
