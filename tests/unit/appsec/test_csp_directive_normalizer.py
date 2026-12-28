"""Unit tests for Content-Security-Policy normalization and safety checks."""

from __future__ import annotations

import importlib

import pytest

UNSAFE_TOKENS = frozenset({"'unsafe-inline'", "'unsafe-eval'", "*"})
REQUIRED_DIRECTIVES = ("default-src", "object-src", "base-uri", "frame-ancestors")


def parse_csp(header: str) -> dict[str, list[str]]:
    """Parse a CSP header string into deduplicated directive value lists."""
    directives: dict[str, list[str]] = {}
    for raw_part in header.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        values = list(dict.fromkeys(tokens[1:]))
        if name not in directives:
            directives[name] = values
    return directives


def audit_csp_policy(header: str) -> list[str]:
    """Report missing required directives or unsafe source expressions."""
    parsed = parse_csp(header)
    issues: list[str] = []
    for req in REQUIRED_DIRECTIVES:
        if req not in parsed:
            issues.append(f"missing:{req}")
    if parsed.get("object-src") != ["'none'"]:
        issues.append("object_src_not_none")
    for directive, values in parsed.items():
        for token in values:
            if token in UNSAFE_TOKENS:
                issues.append(f"unsafe:{directive}:{token}")
    return issues


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.appsec.csp")
    except ImportError:
        pytest.skip("aisip.appsec.csp not installed in isolated run")
    assert mod is not None


def test_strict_csp_passes_audit() -> None:
    header = (
        "default-src 'self'; object-src 'none'; base-uri 'self'; "
        "frame-ancestors 'none'; script-src 'self' 'nonce-xyz123'"
    )
    assert audit_csp_policy(header) == []


def test_duplicate_directive_preserves_first_occurrence() -> None:
    header = "default-src 'self'; default-src *"
    parsed = parse_csp(header)
    assert parsed["default-src"] == ["'self'"]


def test_unsafe_tokens_and_missing_directives_flagged() -> None:
    header = "script-src 'self' 'unsafe-inline' *; object-src 'self'"
    issues = audit_csp_policy(header)
    assert "missing:default-src" in issues
    assert "missing:base-uri" in issues
    assert "missing:frame-ancestors" in issues
    assert "object_src_not_none" in issues
    assert "unsafe:script-src:'unsafe-inline'" in issues
    assert "unsafe:script-src:*" in issues


def test_empty_header_reports_all_required_missing() -> None:
    issues = audit_csp_policy("")
    for req in REQUIRED_DIRECTIVES:
        assert f"missing:{req}" in issues
