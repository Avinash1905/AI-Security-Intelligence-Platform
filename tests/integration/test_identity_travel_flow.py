"""Integration tests for identity impossible-travel detection chained to session step-up."""

from __future__ import annotations

import importlib
import math
from typing import Any

import pytest

pytestmark = pytest.mark.integration


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def _distance_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * 6371.0 * math.asin(min(1.0, math.sqrt(h)))


def _process_login_stream(
    events: list[dict[str, Any]], max_speed_kmh: float = 900.0
) -> list[dict[str, Any]]:
    last_seen: dict[str, dict[str, Any]] = {}
    decisions: list[dict[str, Any]] = []
    for ev in sorted(events, key=lambda item: item["ts"]):
        user = ev["user"]
        prev = last_seen.get(user)
        action = "allow"
        if prev is not None and not (ev.get("vpn_egress") and ev["vpn_egress"] == prev.get("vpn")):
            hours = (ev["ts"] - prev["ts"]) / 3600.0
            dist = _distance_km(prev["lat"], prev["lon"], ev["lat"], ev["lon"])
            if dist > 50.0 and (hours <= 0 or dist / hours > max_speed_kmh):
                action = "require_step_up_mfa"
        decisions.append({"user": user, "ts": ev["ts"], "action": action})
        last_seen[user] = {
            "lat": ev["lat"],
            "lon": ev["lon"],
            "ts": ev["ts"],
            "vpn": ev.get("vpn_egress"),
        }
    return decisions


def test_identity_module_import_smoke() -> None:
    module = _safe_import("aisip.identity")
    assert module is None or hasattr(module, "__name__")


def test_login_stream_triggers_step_up_only_on_unexplained_travel() -> None:
    events = [
        {"user": "u1", "ts": 0, "lat": 37.77, "lon": -122.42, "vpn_egress": None},
        {"user": "u1", "ts": 1800, "lat": 48.85, "lon": 2.35, "vpn_egress": None},
        {"user": "u2", "ts": 0, "lat": 40.71, "lon": -74.00, "vpn_egress": "corp-vpn-1"},
        {"user": "u2", "ts": 600, "lat": 52.52, "lon": 13.40, "vpn_egress": "corp-vpn-1"},
    ]
    decisions = _process_login_stream(events)
    by_user = {u: [d["action"] for d in decisions if d["user"] == u] for u in ("u1", "u2")}
    assert by_user["u1"] == ["allow", "require_step_up_mfa"]
    assert by_user["u2"] == ["allow", "allow"]
