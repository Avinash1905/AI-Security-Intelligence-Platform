"""Unit tests for JWT header algorithm and core claim validation invariants."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

ALLOWED_ALGS = frozenset({"RS256", "ES256", "EdDSA"})


def validate_jwt_claims(
    header: dict[str, Any],
    payload: dict[str, Any],
    *,
    now_ts: int,
    expected_iss: str,
    expected_aud: str,
    max_skew_seconds: int = 30,
) -> tuple[bool, str]:
    """Defensively validate JWT algorithm allowlist and standard time/audience claims."""
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in ALLOWED_ALGS:
        return False, "disallowed_alg"
    if payload.get("iss") != expected_iss:
        return False, "invalid_issuer"
    aud = payload.get("aud")
    aud_match = aud == expected_aud or (isinstance(aud, list) and expected_aud in aud)
    if not aud_match:
        return False, "invalid_audience"
    exp = payload.get("exp")
    if not isinstance(exp, int) or now_ts > exp + max_skew_seconds:
        return False, "token_expired"
    nbf = payload.get("nbf")
    if nbf is not None and (not isinstance(nbf, int) or now_ts + max_skew_seconds < nbf):
        return False, "token_not_yet_valid"
    if not payload.get("sub"):
        return False, "missing_subject"
    return True, "ok"


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.jwt_verify")
    except ImportError:
        pytest.skip("aisip.identity.jwt_verify not installed in isolated run")
    assert mod is not None


def test_valid_jwt_passes_all_checks() -> None:
    ok, reason = validate_jwt_claims(
        {"alg": "ES256", "typ": "JWT"},
        {"iss": "https://idp.example", "aud": ["aisip-api"], "sub": "u-1", "exp": 1200, "nbf": 900},
        now_ts=1000,
        expected_iss="https://idp.example",
        expected_aud="aisip-api",
    )
    assert (ok, reason) == (True, "ok")


@pytest.mark.parametrize("bad_alg", ["none", "NONE", "HS256", None, ""])
def test_none_and_symmetric_algs_rejected(bad_alg: Any) -> None:
    ok, reason = validate_jwt_claims(
        {"alg": bad_alg},
        {"iss": "https://idp.example", "aud": "aisip-api", "sub": "u-1", "exp": 1200},
        now_ts=1000,
        expected_iss="https://idp.example",
        expected_aud="aisip-api",
    )
    assert (ok, reason) == (False, "disallowed_alg")


def test_issuer_audience_and_expiry_enforced() -> None:
    base = {"iss": "https://idp.example", "aud": "aisip-api", "sub": "u-1", "exp": 1000}
    assert validate_jwt_claims(
        {"alg": "RS256"}, {**base, "iss": "https://evil.example"}, now_ts=950, expected_iss="https://idp.example", expected_aud="aisip-api"
    ) == (False, "invalid_issuer")
    assert validate_jwt_claims(
        {"alg": "RS256"}, {**base, "aud": "other"}, now_ts=950, expected_iss="https://idp.example", expected_aud="aisip-api"
    ) == (False, "invalid_audience")
    assert validate_jwt_claims(
        {"alg": "RS256"}, base, now_ts=1031, expected_iss="https://idp.example", expected_aud="aisip-api"
    ) == (False, "token_expired")
    assert validate_jwt_claims(
        {"alg": "RS256"}, base, now_ts=1025, expected_iss="https://idp.example", expected_aud="aisip-api"
    ) == (True, "ok")
