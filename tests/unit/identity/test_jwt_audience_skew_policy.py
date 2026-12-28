"""Unit tests for JWT algorithm, audience, and clock-skew policy checks."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

ALLOWED_ALGS = frozenset({"RS256", "ES256", "EdDSA"})


def validate_jwt_claims(
    header: dict[str, Any],
    payload: dict[str, Any],
    *,
    expected_iss: str,
    expected_aud: str,
    now_epoch: int,
    leeway_seconds: int = 30,
) -> tuple[bool, str]:
    """Validate token header algorithm and core time/audience claims."""
    alg = str(header.get("alg", ""))
    if alg not in ALLOWED_ALGS:
        return False, "disallowed_alg"
    if payload.get("iss") != expected_iss:
        return False, "invalid_issuer"
    aud = payload.get("aud")
    aud_match = aud == expected_aud or (isinstance(aud, list) and expected_aud in aud)
    if not aud_match:
        return False, "invalid_audience"
    exp = payload.get("exp")
    nbf = payload.get("nbf")
    if not isinstance(exp, int) or now_epoch >= exp + leeway_seconds:
        return False, "token_expired"
    if nbf is not None and (not isinstance(nbf, int) or now_epoch + leeway_seconds < nbf):
        return False, "token_not_yet_valid"
    return True, "ok"


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.jwt_policy")
    except ImportError:
        pytest.skip("aisip.identity.jwt_policy not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_valid_asymmetric_token_accepted() -> None:
    ok, reason = validate_jwt_claims(
        {"alg": "ES256"},
        {"iss": "https://idp.example.org", "aud": ["aisip-api"], "exp": 1000, "nbf": 900},
        expected_iss="https://idp.example.org",
        expected_aud="aisip-api",
        now_epoch=950,
    )
    assert (ok, reason) == (True, "ok")


@pytest.mark.parametrize("alg", ["none", "HS256", "RS1", ""])
def test_weak_or_symmetric_algorithms_rejected(alg: str) -> None:
    ok, reason = validate_jwt_claims(
        {"alg": alg},
        {"iss": "https://idp.example.org", "aud": "aisip-api", "exp": 2000},
        expected_iss="https://idp.example.org",
        expected_aud="aisip-api",
        now_epoch=1000,
    )
    assert (ok, reason) == (False, "disallowed_alg")


def test_clock_skew_leeway_boundary() -> None:
    payload = {"iss": "https://idp.example.org", "aud": "aisip-api", "exp": 1000, "nbf": 500}
    kwargs = {"expected_iss": "https://idp.example.org", "expected_aud": "aisip-api", "leeway_seconds": 30}
    assert validate_jwt_claims({"alg": "RS256"}, payload, now_epoch=1029, **kwargs) == (True, "ok")
    assert validate_jwt_claims({"alg": "RS256"}, payload, now_epoch=1030, **kwargs) == (False, "token_expired")
    assert validate_jwt_claims({"alg": "RS256"}, payload, now_epoch=469, **kwargs) == (False, "token_not_yet_valid")


def test_wrong_audience_and_issuer_rejected() -> None:
    base = {"iss": "https://idp.example.org", "aud": "other-api", "exp": 2000}
    assert validate_jwt_claims(
        {"alg": "EdDSA"}, base, expected_iss="https://idp.example.org", expected_aud="aisip-api", now_epoch=1000
    ) == (False, "invalid_audience")
    assert validate_jwt_claims(
        {"alg": "EdDSA"}, {**base, "aud": "aisip-api", "iss": "https://other.example"},
        expected_iss="https://idp.example.org", expected_aud="aisip-api", now_epoch=1000
    ) == (False, "invalid_issuer")
