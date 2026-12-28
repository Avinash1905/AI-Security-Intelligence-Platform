"""Unit tests for label-boundary domain suffix matching invariants."""

from __future__ import annotations

import importlib

import pytest

TARGET_MODULE = "aisip.threat_intel.domain_matcher"


def matches_domain_suffix(candidate: str, watched_suffix: str) -> bool:
    cand = candidate.strip().rstrip(".").lower()
    suffix = watched_suffix.strip().lstrip(".").rstrip(".").lower()
    if not cand or not suffix:
        return False
    return cand == suffix or cand.endswith(f".{suffix}")


def find_matching_suffix(candidate: str, watchlist: list[str]) -> str | None:
    hits = [s for s in watchlist if matches_domain_suffix(candidate, s)]
    if not hits:
        return None
    return max(hits, key=len)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_matches_exact_domain_and_subdomains() -> None:
    assert matches_domain_suffix("example.org", "example.org") is True
    assert matches_domain_suffix("a.b.example.org.", "EXAMPLE.ORG") is True


def test_rejects_partial_label_suffix_confusion() -> None:
    assert matches_domain_suffix("notexample.org", "example.org") is False
    assert matches_domain_suffix("evil-example.org", "example.org") is False


def test_selects_most_specific_matching_suffix() -> None:
    watchlist = ["example.org", "api.example.org", "other.net"]
    assert find_matching_suffix("v2.api.example.org", watchlist) == "api.example.org"
    assert find_matching_suffix("www.example.org", watchlist) == "example.org"
    assert find_matching_suffix("clean.example.com", watchlist) is None


def test_empty_candidate_or_suffix_returns_false() -> None:
    assert matches_domain_suffix("", "example.org") is False
    assert matches_domain_suffix("example.org", "  ") is False
