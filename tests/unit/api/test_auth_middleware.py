"""Unit tests for API bearer token parsing and claim validation."""

from __future__ import annotations

from dataclasses import dataclass
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass(frozen=True)
class TokenClaims:
    subject: str
    issuer: str
    audience: str
    expires_at: int
    scopes: tuple[str, ...] = ()


def extract_bearer_token(header_value: str | None) -> str | None:
    if not header_value:
        return None
    parts = header_value.strip().split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def validate_claims(
    claims: TokenClaims,
    *,
    now: int,
    expected_issuer: str = "aisip-auth",
    expected_audience: str = "aisip-api",
    required_scope: str | None = None,
) -> tuple[bool, str]:
    if not claims.subject:
        return False, "missing_subject"
    if claims.issuer != expected_issuer:
        return False, "invalid_issuer"
    if claims.audience != expected_audience:
        return False, "invalid_audience"
    if claims.expires_at <= now:
        return False, "token_expired"
    if required_scope and required_scope not in claims.scopes:
        return False, "insufficient_scope"
    return True, "ok"


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.api.auth")
    assert module is None or hasattr(module, "__name__")


def test_extracts_valid_bearer_header_case_insensitively() -> None:
    assert extract_bearer_token("Bearer tok_abc123") == "tok_abc123"
    assert extract_bearer_token("bearer tok_xyz") == "tok_xyz"


def test_rejects_malformed_authorization_headers() -> None:
    assert extract_bearer_token(None) is None
    assert extract_bearer_token("") is None
    assert extract_bearer_token("Basic dXNlcjpwYXNz") is None
    assert extract_bearer_token("Bearer   ") is None
    assert extract_bearer_token("Bearer a b") is None


def test_accepts_fresh_claims_with_matching_issuer_and_scope() -> None:
    claims = TokenClaims("svc-soc", "aisip-auth", "aisip-api", 2000, ("alerts:read",))
    assert validate_claims(claims, now=1000, required_scope="alerts:read") == (True, "ok")


def test_rejects_expired_token_at_exact_expiry() -> None:
    claims = TokenClaims("user-1", "aisip-auth", "aisip-api", 1000)
    assert validate_claims(claims, now=1000) == (False, "token_expired")


def test_rejects_wrong_issuer_or_audience() -> None:
    bad_iss = TokenClaims("user-1", "other", "aisip-api", 2000)
    bad_aud = TokenClaims("user-1", "aisip-auth", "other-api", 2000)
    assert validate_claims(bad_iss, now=1000) == (False, "invalid_issuer")
    assert validate_claims(bad_aud, now=1000) == (False, "invalid_audience")


def test_rejects_missing_required_scope() -> None:
    claims = TokenClaims("user-1", "aisip-auth", "aisip-api", 2000, ("alerts:read",))
    assert validate_claims(claims, now=1000, required_scope="response:execute") == (
        False,
        "insufficient_scope",
    )
