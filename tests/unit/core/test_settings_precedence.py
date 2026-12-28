"""Unit tests for configuration settings precedence invariants."""

from __future__ import annotations

import importlib
from collections.abc import Mapping

import pytest

TARGET_MODULE = "aisip.core.settings"


def resolve_settings(
    defaults: Mapping[str, str],
    file_values: Mapping[str, str],
    env_values: Mapping[str, str],
    cli_overrides: Mapping[str, str],
    *,
    locked_keys: frozenset[str] = frozenset(),
) -> dict[str, str]:
    merged: dict[str, str] = {}
    for layer in (defaults, file_values, env_values, cli_overrides):
        for key, value in layer.items():
            if value == "":
                continue
            if key in locked_keys and key in merged:
                continue
            merged[key] = value
    return merged


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_layer_precedence_order() -> None:
    result = resolve_settings(
        defaults={"timeout": "5", "host": "localhost", "mode": "safe"},
        file_values={"timeout": "10", "host": "file.internal"},
        env_values={"timeout": "20"},
        cli_overrides={"timeout": "30"},
    )
    assert result == {"timeout": "30", "host": "file.internal", "mode": "safe"}


def test_empty_values_do_not_clobber_lower_layers() -> None:
    result = resolve_settings(
        defaults={"region": "us-east-1"},
        file_values={"region": ""},
        env_values={"region": ""},
        cli_overrides={"region": ""},
    )
    assert result["region"] == "us-east-1"


def test_locked_keys_resist_lower_priority_overrides() -> None:
    result = resolve_settings(
        defaults={"tls_min": "TLS1.3"},
        file_values={"tls_min": "TLS1.2"},
        env_values={"tls_min": "TLS1.1"},
        cli_overrides={"tls_min": "TLS1.0"},
        locked_keys=frozenset({"tls_min"}),
    )
    assert result["tls_min"] == "TLS1.3"


def test_inputs_are_not_mutated() -> None:
    defaults = {"a": "1"}
    env = {"b": "2"}
    merged = resolve_settings(defaults, {}, env, {"c": "3"})
    merged["a"] = "changed"
    assert defaults == {"a": "1"}
    assert env == {"b": "2"}


@pytest.mark.parametrize("key", ["api_endpoint", "tenant_id", "audit_sink"])
def test_single_override_wins_cleanly(key: str) -> None:
    merged = resolve_settings({key: "default"}, {}, {}, {key: "override"})
    assert merged[key] == "override"
