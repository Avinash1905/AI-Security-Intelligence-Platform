"""Unit tests for session cookie attribute hardening policy."""

from __future__ import annotations

from dataclasses import dataclass
import importlib

import pytest


@dataclass(frozen=True)
class CookieSpec:
    name: str
    secure: bool
    http_only: bool
    same_site: str
    path: str = "/"
    domain: str | None = None


def check_session_cookie_policy(cookie: CookieSpec) -> list[str]:
    """Validate mandatory security flags on authentication session cookies."""
    issues: list[str] = []
    if not cookie.secure:
        issues.append("missing_secure")
    if not cookie.http_only:
        issues.append("missing_httponly")
    if cookie.same_site.lower() not in {"strict", "lax"}:
        issues.append("weak_samesite")
    if cookie.name.startswith("__Host-"):
        if cookie.domain is not None:
            issues.append("host_prefix_forbids_domain")
        if cookie.path != "/":
            issues.append("host_prefix_requires_root_path")
    return issues


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.appsec.cookies")
    except ImportError:
        pytest.skip("aisip.appsec.cookies not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_hardened_host_cookie_passes() -> None:
    cookie = CookieSpec(
        name="__Host-session",
        secure=True,
        http_only=True,
        same_site="Lax",
        path="/",
        domain=None,
    )
    assert check_session_cookie_policy(cookie) == []


def test_missing_flags_and_samesite_none_flagged() -> None:
    cookie = CookieSpec(
        name="sid",
        secure=False,
        http_only=False,
        same_site="None",
    )
    assert check_session_cookie_policy(cookie) == [
        "missing_secure",
        "missing_httponly",
        "weak_samesite",
    ]


def test_host_prefix_domain_and_path_constraints() -> None:
    cookie = CookieSpec(
        name="__Host-sid",
        secure=True,
        http_only=True,
        same_site="Strict",
        path="/app",
        domain="example.org",
    )
    issues = check_session_cookie_policy(cookie)
    assert "host_prefix_forbids_domain" in issues
    assert "host_prefix_requires_root_path" in issues


@pytest.mark.parametrize("same_site", ["Strict", "strict", "Lax", "lax"])
def test_samesite_case_insensitive_acceptance(same_site: str) -> None:
    cookie = CookieSpec("sid", True, True, same_site)
    assert check_session_cookie_policy(cookie) == []
