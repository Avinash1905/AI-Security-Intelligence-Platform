"""Unit tests for package registry allowlist and namespace confusion guards."""

from __future__ import annotations

import importlib
from urllib.parse import urlparse

import pytest

TRUSTED_REGISTRIES = frozenset({"pypi.org", "files.pythonhosted.org", "packages.internal.example"})
INTERNAL_PREFIXES = ("aisip-", "internal-")


def validate_package_source(package_name: str, index_url: str) -> tuple[bool, str]:
    """Ensure private-namespace packages only resolve from internal registries."""
    parsed = urlparse(index_url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False, "https_required"
    host = parsed.hostname.lower().rstrip(".")
    if host not in TRUSTED_REGISTRIES:
        return False, "untrusted_registry"
    norm_name = package_name.strip().lower().replace("_", "-")
    if norm_name.startswith(INTERNAL_PREFIXES) and not host.endswith(".internal.example"):
        return False, "internal_namespace_on_public_registry"
    return True, "ok"


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.appsec.registry")
    except ImportError:
        pytest.skip("aisip.appsec.registry not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_public_package_from_pypi_allowed() -> None:
    assert validate_package_source("requests", "https://pypi.org/simple") == (True, "ok")


def test_internal_package_from_internal_registry_allowed() -> None:
    assert validate_package_source(
        "aisip_core", "https://packages.internal.example/simple"
    ) == (True, "ok")


def test_internal_package_on_public_registry_blocked() -> None:
    ok, reason = validate_package_source("aisip_auth", "https://pypi.org/simple")
    assert not ok
    assert reason == "internal_namespace_on_public_registry"


def test_http_and_unknown_hosts_rejected() -> None:
    assert validate_package_source("click", "http://pypi.org/simple") == (
        False,
        "https_required",
    )
    assert validate_package_source("click", "https://mirror.unknown.test/simple") == (
        False,
        "untrusted_registry",
    )


def test_trailing_dot_and_underscore_normalization() -> None:
    ok, reason = validate_package_source("INTERNAL_utils", "https://pypi.org./simple")
    assert not ok
    assert reason == "internal_namespace_on_public_registry"
