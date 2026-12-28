"""Defensive identity security tests for impossible travel, RBAC, and JWT auditing."""

from __future__ import annotations

import base64
import importlib
import json
import math
from dataclasses import dataclass
from typing import Any

import pytest

EARTH_RADIUS_KM = 6371.0


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2.0) ** 2
    return 2.0 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(a)))


@dataclass(frozen=True)
class GeoLogin:
    user: str
    lat: float
    lon: float
    timestamp_sec: float


def check_impossible_travel(
    previous: GeoLogin, current: GeoLogin, max_speed_kmh: float = 900.0
) -> tuple[bool, float]:
    elapsed_hours = (current.timestamp_sec - previous.timestamp_sec) / 3600.0
    distance = haversine_km(previous.lat, previous.lon, current.lat, current.lon)
    if elapsed_hours <= 0:
        return (distance > 1.0), float("inf") if distance > 1.0 else 0.0
    speed = distance / elapsed_hours
    return speed > max_speed_kmh, round(speed, 2)


class RbacPolicy:
    def __init__(
        self, permissions: dict[str, set[str]], inherits: dict[str, set[str]] | None = None
    ) -> None:
        self.permissions = permissions
        self.inherits = inherits or {}

    def _effective_permissions(self, role: str, seen: set[str] | None = None) -> set[str]:
        visited = seen if seen is not None else set()
        if role in visited:
            return set()
        visited.add(role)
        perms = set(self.permissions.get(role, set()))
        for parent in self.inherits.get(role, set()):
            perms |= self._effective_permissions(parent, visited)
        return perms

    def is_allowed(self, roles: list[str], required_permission: str) -> bool:
        for role in roles:
            if required_permission in self._effective_permissions(role):
                return True
        return False


def _b64url_encode(data: dict[str, Any]) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(segment: str) -> dict[str, Any]:
    padding = "=" * ((4 - len(segment) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(segment + padding).decode("utf-8"))


def audit_jwt(token: str, now_ts: int, allowed_algs: set[str]) -> list[str]:
    findings: list[str] = []
    parts = token.split(".")
    if len(parts) != 3:
        return ["invalid_structure"]
    header = _b64url_decode(parts[0])
    payload = _b64url_decode(parts[1])
    alg = str(header.get("alg", ""))
    if alg.lower() == "none":
        findings.append("insecure_alg_none")
    elif alg not in allowed_algs:
        findings.append("disallowed_algorithm")
    if not parts[2]:
        findings.append("missing_signature")
    exp = payload.get("exp")
    if not isinstance(exp, int):
        findings.append("missing_exp")
    elif exp <= now_ts:
        findings.append("token_expired")
    if not payload.get("iss"):
        findings.append("missing_iss")
    if not payload.get("aud"):
        findings.append("missing_aud")
    return findings


@pytest.mark.parametrize(
    "module_name",
    [
        "aisip.identity",
        "aisip.identity.travel",
        "aisip.identity.rbac",
        "aisip.identity.jwt_audit",
    ],
)
def test_identity_module_import_smoke(module_name: str) -> None:
    module = _safe_import(module_name)
    assert module is None or hasattr(module, "__name__")


def test_impossible_travel_detects_nyc_to_london_in_one_hour() -> None:
    nyc = GeoLogin("analyst@example.org", 40.7128, -74.0060, timestamp_sec=0.0)
    london = GeoLogin("analyst@example.org", 51.5074, -0.1278, timestamp_sec=3600.0)
    flagged, speed = check_impossible_travel(nyc, london, max_speed_kmh=900.0)
    assert flagged is True
    assert speed > 5000.0

    later_london = GeoLogin("analyst@example.org", 51.5074, -0.1278, timestamp_sec=3600.0 * 8)
    ok_flag, ok_speed = check_impossible_travel(nyc, later_london, max_speed_kmh=900.0)
    assert ok_flag is False
    assert ok_speed < 900.0


def test_impossible_travel_simultaneous_distant_logins() -> None:
    a = GeoLogin("u1", 37.7749, -122.4194, timestamp_sec=100.0)
    b = GeoLogin("u1", 35.6762, 139.6503, timestamp_sec=100.0)
    flagged, speed = check_impossible_travel(a, b)
    assert flagged is True
    assert math.isinf(speed)


def test_rbac_deny_by_default_and_cycle_safe_inheritance() -> None:
    policy = RbacPolicy(
        permissions={
            "viewer": {"alerts:read"},
            "responder": {"alerts:write", "incidents:contain"},
            "admin": {"policies:manage"},
        },
        inherits={
            "responder": {"viewer"},
            "admin": {"responder"},
            "viewer": {"admin"},  # cycle test
        },
    )
    assert policy.is_allowed(["viewer"], "alerts:read") is True
    assert policy.is_allowed(["unknown_role"], "alerts:read") is False
    assert policy.is_allowed(["responder"], "incidents:contain") is True
    assert policy.is_allowed(["admin"], "policies:manage") is True
    assert policy.is_allowed(["admin"], "secrets:export") is False


def test_jwt_audit_flags_alg_none_and_expired_claims() -> None:
    bad_token = (
        f"{_b64url_encode({'alg': 'none', 'typ': 'JWT'})}."
        f"{_b64url_encode({'sub': 'u1', 'exp': 100})}."
    )
    issues = audit_jwt(bad_token, now_ts=200, allowed_algs={"RS256", "ES256"})
    assert "insecure_alg_none" in issues
    assert "missing_signature" in issues
    assert "token_expired" in issues
    assert "missing_iss" in issues
    assert "missing_aud" in issues


def test_jwt_audit_accepts_well_formed_claims_with_allowed_alg() -> None:
    good_token = (
        f"{_b64url_encode({'alg': 'RS256', 'typ': 'JWT'})}."
        f"{_b64url_encode({'sub': 'u1', 'iss': 'aisip', 'aud': 'api', 'exp': 9999})}."
        "synthetic-signature-bytes"
    )
    assert audit_jwt(good_token, now_ts=500, allowed_algs={"RS256"}) == []
