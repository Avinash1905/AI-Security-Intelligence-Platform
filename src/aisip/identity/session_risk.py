"""Defensive session anomaly and hijacking signal scorer."""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class RiskAction(str, Enum):
    """Recommended defensive enforcement action for an evaluated session."""

    ALLOW = "allow"
    MONITOR = "monitor"
    STEP_UP_MFA = "step_up_mfa"
    REVOKE_SESSION = "revoke_session"


@dataclass(frozen=True, slots=True)
class SessionSnapshot:
    """Point-in-time session telemetry attributes for comparison."""

    session_id: str
    user_id: str
    observed_at: datetime
    ip_address: str
    country_code: str
    asn: int | None
    user_agent: str
    device_fingerprint: str
    latitude: float | None = None
    longitude: float | None = None
    mfa_verified: bool = False
    is_privileged: bool = False


@dataclass(frozen=True, slots=True)
class RiskSignal:
    """Individual weighted signal contributing to a session risk score."""

    name: str
    points: float
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize signal to a dictionary."""
        return {"name": self.name, "points": round(self.points, 2), "reason": self.reason}


@dataclass(frozen=True, slots=True)
class SessionRiskAssessment:
    """Composite risk assessment comparing current and prior session state."""

    session_id: str
    user_id: str
    score: float
    action: RiskAction
    signals: tuple[RiskSignal, ...]
    travel_speed_kmh: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize assessment to a JSON-compatible dictionary."""
        return {
            "session_id": self.session_id,
            "user_id": self.user_id,
            "score": round(self.score, 2),
            "action": self.action.value,
            "travel_speed_kmh": round(self.travel_speed_kmh, 1) if self.travel_speed_kmh is not None else None,
            "signals": [s.to_dict() for s in self.signals],
        }


def _to_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute great-circle distance in kilometers between two coordinates."""
    radius = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2.0) ** 2
    return 2.0 * radius * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))


def _ua_family(user_agent: str) -> str:
    lowered = user_agent.lower()
    for token in ("edg/", "chrome/", "firefox/", "safari/", "curl/", "python-requests"):
        if token in lowered:
            return token.rstrip("/")
    return lowered.split(" ", 1)[0][:24] if lowered else "unknown"


class SessionRiskScorer:
    """Score mid-session drift indicators to recommend step-up or revocation."""

    def __init__(
        self,
        *,
        impossible_speed_kmh: float = 900.0,
        min_travel_distance_km: float = 250.0,
        revoke_threshold: float = 75.0,
        step_up_threshold: float = 45.0,
        monitor_threshold: float = 20.0,
    ) -> None:
        self.impossible_speed_kmh = impossible_speed_kmh
        self.min_travel_distance_km = min_travel_distance_km
        self.revoke_threshold = revoke_threshold
        self.step_up_threshold = step_up_threshold
        self.monitor_threshold = monitor_threshold

    def _recommended_action(self, score: float) -> RiskAction:
        if score >= self.revoke_threshold:
            return RiskAction.REVOKE_SESSION
        if score >= self.step_up_threshold:
            return RiskAction.STEP_UP_MFA
        if score >= self.monitor_threshold:
            return RiskAction.MONITOR
        return RiskAction.ALLOW

    def evaluate(
        self,
        previous: SessionSnapshot,
        current: SessionSnapshot,
        *,
        known_risky_asns: set[int] | None = None,
    ) -> SessionRiskAssessment:
        """Compare consecutive snapshots of the same session and score anomaly signals."""
        signals: list[RiskSignal] = []
        travel_speed: float | None = None

        if previous.ip_address != current.ip_address:
            signals.append(
                RiskSignal("ip_change", 15.0, f"IP changed from {previous.ip_address} to {current.ip_address}")
            )

        if previous.asn != current.asn and (previous.asn is not None or current.asn is not None):
            signals.append(
                RiskSignal("asn_change", 18.0, f"ASN changed from {previous.asn} to {current.asn}")
            )

        if previous.country_code.upper() != current.country_code.upper():
            signals.append(
                RiskSignal(
                    "country_change",
                    20.0,
                    f"Country shifted from {previous.country_code.upper()} to {current.country_code.upper()}",
                )
            )

        if previous.device_fingerprint != current.device_fingerprint:
            signals.append(
                RiskSignal("device_fingerprint_drift", 25.0, "Device fingerprint changed within active session")
            )

        prev_ua = _ua_family(previous.user_agent)
        curr_ua = _ua_family(current.user_agent)
        if prev_ua != curr_ua:
            signals.append(
                RiskSignal("user_agent_shift", 16.0, f"Client family shifted from {prev_ua} to {curr_ua}")
            )

        if (
            previous.latitude is not None
            and previous.longitude is not None
            and current.latitude is not None
            and current.longitude is not None
        ):
            distance = haversine_km(previous.latitude, previous.longitude, current.latitude, current.longitude)
            elapsed_hours = abs((_to_utc(current.observed_at) - _to_utc(previous.observed_at)).total_seconds()) / 3600.0
            if elapsed_hours > 0.0 and distance >= self.min_travel_distance_km:
                travel_speed = distance / elapsed_hours
                if travel_speed > self.impossible_speed_kmh:
                    signals.append(
                        RiskSignal(
                            "impossible_travel",
                            35.0,
                            f"Implied travel speed {travel_speed:.0f} km/h over {distance:.0f} km",
                        )
                    )

        if known_risky_asns and current.asn in known_risky_asns:
            signals.append(
                RiskSignal("risky_asn", 20.0, f"Current ASN {current.asn} is marked elevated risk")
            )

        raw_score = sum(sig.points for sig in signals)
        if current.is_privileged and raw_score > 0.0:
            signals.append(RiskSignal("privileged_session_multiplier", raw_score * 0.2, "Privileged session context"))
            raw_score *= 1.2
        if current.mfa_verified and raw_score > 0.0:
            signals.append(RiskSignal("recent_mfa_credit", -10.0, "Session recently satisfied MFA challenge"))
            raw_score -= 10.0

        final_score = max(0.0, min(100.0, raw_score))
        return SessionRiskAssessment(
            session_id=current.session_id,
            user_id=current.user_id,
            score=final_score,
            action=self._recommended_action(final_score),
            signals=tuple(signals),
            travel_speed_kmh=travel_speed,
        )
