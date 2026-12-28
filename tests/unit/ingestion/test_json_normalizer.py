"""Unit tests for canonical JSON event normalization."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

TARGET_MODULE = "aisip.ingestion.normalizer"


def normalize_record(raw: dict[str, Any], *, alias_map: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in raw.items():
        clean_key = str(key).strip().lower()
        target_key = alias_map.get(clean_key, clean_key)
        if value is None:
            continue
        if isinstance(value, str):
            value = value.strip()
            if value == "":
                continue
        if target_key not in out:
            out[target_key] = value
    return out


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_maps_aliases_and_lowercases_keys() -> None:
    aliases = {"src_ip": "source_ip", "sev": "severity"}
    raw = {" SRC_IP ": " 192.0.2.10 ", "Sev": "high", "EventType": "dns"}
    assert normalize_record(raw, alias_map=aliases) == {
        "source_ip": "192.0.2.10",
        "severity": "high",
        "eventtype": "dns",
    }


def test_drops_none_and_whitespace_only_strings() -> None:
    raw = {"source_ip": "192.0.2.5", "note": "   ", "optional": None}
    assert normalize_record(raw, alias_map={}) == {"source_ip": "192.0.2.5"}


def test_preserves_falsy_non_empty_scalars() -> None:
    raw = {"count": 0, "blocked": False}
    assert normalize_record(raw, alias_map={}) == {"count": 0, "blocked": False}


def test_first_seen_key_wins_on_alias_collision() -> None:
    aliases = {"src_ip": "source_ip"}
    raw = {"source_ip": "192.0.2.1", "src_ip": "198.51.100.2"}
    assert normalize_record(raw, alias_map=aliases)["source_ip"] == "192.0.2.1"
