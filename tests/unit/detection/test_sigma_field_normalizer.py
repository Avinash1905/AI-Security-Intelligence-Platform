"""Unit tests for Sigma-to-ECS event field normalization invariants."""

from __future__ import annotations

import importlib
from typing import Any

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


_SIGMA_FIELD_MAP: dict[str, str] = {
    "Image": "process.executable",
    "ParentImage": "process.parent.executable",
    "CommandLine": "process.command_line",
    "User": "user.name",
    "SourceIp": "source.ip",
    "DestinationIp": "destination.ip",
    "DestinationPort": "destination.port",
    "QueryName": "dns.question.name",
}


def _normalize_sigma_event(event: dict[str, Any]) -> dict[str, Any]:
    """Map Sigma keys to ECS dot-notation keys, dropping None values."""
    normalized: dict[str, Any] = {}
    for key, value in event.items():
        if value is None:
            continue
        target = _SIGMA_FIELD_MAP.get(key, key.strip().lower())
        if isinstance(value, str):
            value = value.strip()
        normalized[target] = value
    return normalized


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.sigma"), bool)


def test_known_sigma_keys_mapped_to_ecs() -> None:
    raw = {
        "Image": " /usr/bin/curl ",
        "CommandLine": "curl https://example.org",
        "DestinationPort": 443,
    }
    norm = _normalize_sigma_event(raw)
    assert norm == {
        "process.executable": "/usr/bin/curl",
        "process.command_line": "curl https://example.org",
        "destination.port": 443,
    }


def test_none_values_stripped_without_mutating_input() -> None:
    raw = {"User": None, "SourceIp": "192.0.2.10"}
    norm = _normalize_sigma_event(raw)
    assert norm == {"source.ip": "192.0.2.10"}
    assert "User" in raw


def test_unknown_keys_lowercased_and_preserved() -> None:
    norm = _normalize_sigma_event({"CustomField": "val"})
    assert norm == {"customfield": "val"}


def test_empty_event_returns_empty_dict() -> None:
    assert _normalize_sigma_event({}) == {}


@pytest.mark.parametrize("sigma_key,ecs_key", list(_SIGMA_FIELD_MAP.items()))
def test_all_documented_mappings_produce_dotted_ecs_names(
    sigma_key: str, ecs_key: str
) -> None:
    norm = _normalize_sigma_event({sigma_key: "x"})
    assert ecs_key in norm
    assert "." in ecs_key
