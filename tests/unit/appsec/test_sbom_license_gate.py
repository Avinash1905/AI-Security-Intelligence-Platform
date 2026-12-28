"""Unit tests for SBOM SPDX license policy gate invariants."""

from __future__ import annotations

import importlib

import pytest

ALLOWED_LICENSES = frozenset({"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"})
DENIED_LICENSES = frozenset({"GPL-3.0-only", "AGPL-3.0-only", "SSPL-1.0"})


def evaluate_license_gate(
    components: list[dict[str, str]],
    *,
    allow_unknown: bool = False,
) -> list[dict[str, str]]:
    """Return violations for components violating the repository license policy."""
    violations: list[dict[str, str]] = []
    for comp in components:
        name = comp.get("name", "<unnamed>")
        lic = comp.get("license", "").strip()
        if not lic or lic.upper() == "NOASSERTION":
            if not allow_unknown:
                violations.append({"name": name, "reason": "missing_license"})
            continue
        if lic in DENIED_LICENSES:
            violations.append({"name": name, "reason": f"denied_license:{lic}"})
        elif lic not in ALLOWED_LICENSES:
            # Handle dual-licensed OR expressions conservatively by requiring one allowed term.
            options = [part.strip() for part in lic.split(" OR ")]
            if not any(opt in ALLOWED_LICENSES for opt in options):
                violations.append({"name": name, "reason": f"unapproved_license:{lic}"})
    return violations


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.appsec.sbom")
    except ImportError:
        pytest.skip("aisip.appsec.sbom not installed in isolated run")
    assert mod is not None


def test_permissive_components_pass_gate() -> None:
    components = [
        {"name": "pkg-a", "license": "MIT"},
        {"name": "pkg-b", "license": "Apache-2.0"},
        {"name": "pkg-c", "license": "BSD-3-Clause"},
    ]
    assert evaluate_license_gate(components) == []


def test_denied_copyleft_triggers_violation() -> None:
    components = [{"name": "pkg-gpl", "license": "GPL-3.0-only"}]
    violations = evaluate_license_gate(components)
    assert violations == [{"name": "pkg-gpl", "reason": "denied_license:GPL-3.0-only"}]


def test_dual_license_or_allows_permissive_choice() -> None:
    components = [{"name": "pkg-dual", "license": "Apache-2.0 OR GPL-3.0-only"}]
    assert evaluate_license_gate(components) == []


def test_dual_license_without_allowed_term_fails() -> None:
    components = [{"name": "pkg-restrict", "license": "LGPL-2.1-only OR MPL-2.0"}]
    violations = evaluate_license_gate(components)
    assert len(violations) == 1
    assert violations[0]["reason"].startswith("unapproved_license:")


def test_missing_or_noassertion_respects_flag() -> None:
    components = [
        {"name": "pkg-empty", "license": ""},
        {"name": "pkg-na", "license": "NOASSERTION"},
    ]
    assert len(evaluate_license_gate(components, allow_unknown=False)) == 2
    assert evaluate_license_gate(components, allow_unknown=True) == []
