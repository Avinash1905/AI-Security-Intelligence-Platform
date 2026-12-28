"""Unit tests for dependency lockfile version and SHA-256 digest pinning."""

from __future__ import annotations

import importlib
import re

import pytest

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
EXACT_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[a-zA-Z0-9.\-]+)?$")


def check_pinning_entry(entry: dict[str, str]) -> list[str]:
    """Return pinning policy failures for a single dependency specification."""
    errors: list[str] = []
    name = entry.get("name", "").strip()
    version = entry.get("version", "").strip()
    digest = entry.get("sha256", "").strip()
    if not name:
        errors.append("missing_name")
    if not EXACT_VERSION_RE.match(version):
        errors.append("unpinned_version")
    if not HEX64_RE.match(digest):
        errors.append("invalid_sha256")
    return errors


def audit_lockfile(entries: list[dict[str, str]]) -> dict[str, list[str]]:
    """Audit all lockfile entries and report only non-compliant packages."""
    findings: dict[str, list[str]] = {}
    for entry in entries:
        errs = check_pinning_entry(entry)
        if errs:
            findings[entry.get("name", "<unknown>")] = errs
    return findings


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.appsec.dependencies")
    except ImportError:
        pytest.skip("aisip.appsec.dependencies not installed in isolated run")
    assert mod is not None


def test_exact_version_and_sha256_pass() -> None:
    entry = {
        "name": "pydantic",
        "version": "2.9.2",
        "sha256": "a" * 64,
    }
    assert check_pinning_entry(entry) == []


@pytest.mark.parametrize("version", [">=1.2.0", "^2.0.0", "1.2.*", "latest", ""])
def test_range_or_floating_versions_rejected(version: str) -> None:
    entry = {"name": "httpx", "version": version, "sha256": "b" * 64}
    assert "unpinned_version" in check_pinning_entry(entry)


@pytest.mark.parametrize("digest", ["", "abcd", "G" * 64, "c" * 63, "c" * 65])
def test_invalid_digest_formats_rejected(digest: str) -> None:
    entry = {"name": "uvicorn", "version": "0.32.0", "sha256": digest}
    assert "invalid_sha256" in check_pinning_entry(entry)


def test_audit_lockfile_summarizes_only_failures() -> None:
    lock = [
        {"name": "ok-pkg", "version": "1.0.0", "sha256": "0" * 64},
        {"name": "bad-pkg", "version": "~1.0.0", "sha256": "short"},
    ]
    report = audit_lockfile(lock)
    assert list(report.keys()) == ["bad-pkg"]
    assert set(report["bad-pkg"]) == {"unpinned_version", "invalid_sha256"}
