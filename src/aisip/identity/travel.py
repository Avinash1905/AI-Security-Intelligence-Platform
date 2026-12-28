"""Geo-velocity impossible-travel login detector for defensive monitoring."""

from __future__ import annotations

import ipaddress
import math
from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable, Sequence

from aisip.identity.base import AuthEvent, IdentityAuditResult, RiskSignal, ensure_utc

_EARTH_RADIUS_KM = 6371.0088


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute great-circle distance in kilometers between two coordinate pairs."""
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)
    a = (
        math.sin(d_phi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2.0) ** 2
    )
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))
    return _EARTH_RADIUS_KM * c


@dataclass(frozen=True)
class TravelAnomaly:
    """Pair of authentication events exhibiting implausible travel velocity."""

    principal_id: str
    previous_event: AuthEvent
    current_event: AuthEvent
    distance_km: float
    elapsed_hours: float
    speed_kmh: float
    cross_country: bool


class ImpossibleTravelDetector:
    """Identify consecutive successful logins exceeding plausible travel speeds."""

    analyzer_name = "impossible-travel-detector"

    def __init__(
        self,
        max_speed_kmh: float = 900.0,
        min_distance_km: float = 250.0,
        max_lookback_hours: float = 72.0,
        trusted_cidrs: Sequence[str] = (),
        ignore_same_ip: bool = True,
    ) -> None:
        self.max_speed_kmh = max_speed_kmh
        self.min_distance_km = min_distance_km
        self.max_lookback_hours = max_lookback_hours
        self.trusted_networks = [ipaddress.ip_network(cidr, strict=False) for cidr in trusted_cidrs]
        self.ignore_same_ip = ignore_same_ip

    def _is_trusted_ip(self, raw_ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            return False
        return any(addr in net for net in self.trusted_networks)

    def _has_coords(self, event: AuthEvent) -> bool:
        return event.latitude is not None and event.longitude is not None

    def _compute_score(self, anomaly: TravelAnomaly) -> float:
        base = 50.0
        ratio = anomaly.speed_kmh / max(1.0, self.max_speed_kmh)
        speed_bonus = min(30.0, max(0.0, (ratio - 1.0) * 15.0))
        country_bonus = 10.0 if anomaly.cross_country else 0.0
        mfa_discount = -10.0 if anomaly.current_event.mfa_used else 5.0
        return max(30.0, min(100.0, base + speed_bonus + country_bonus + mfa_discount))

    def detect_anomalies(self, events: Iterable[AuthEvent]) -> list[TravelAnomaly]:
        """Evaluate authentication events grouped per principal in chronological order."""
        grouped: dict[str, list[AuthEvent]] = defaultdict(list)
        for event in events:
            if not event.succeeded or not self._has_coords(event):
                continue
            if self._is_trusted_ip(event.source_ip):
                continue
            grouped[event.principal_id].append(event)

        anomalies: list[TravelAnomaly] = []
        for principal_id, user_events in grouped.items():
            ordered = sorted(user_events, key=lambda e: ensure_utc(e.timestamp))
            for prev, curr in zip(ordered, ordered[1:]):
                if self.ignore_same_ip and prev.source_ip == curr.source_ip:
                    continue
                if prev.device_id and curr.device_id and prev.device_id == curr.device_id:
                    # Same bound device may reflect roaming VPN egress.
                    continue
                distance = haversine_km(
                    float(prev.latitude),  # type: ignore[arg-type]
                    float(prev.longitude),  # type: ignore[arg-type]
                    float(curr.latitude),  # type: ignore[arg-type]
                    float(curr.longitude),  # type: ignore[arg-type]
                )
                if distance < self.min_distance_km:
                    continue
                elapsed_seconds = (ensure_utc(curr.timestamp) - ensure_utc(prev.timestamp)).total_seconds()
                elapsed_hours = elapsed_seconds / 3600.0
                if elapsed_hours > self.max_lookback_hours:
                    continue
                effective_hours = max(elapsed_hours, 1.0 / 60.0)
                speed = distance / effective_hours
                if speed <= self.max_speed_kmh:
                    continue
                cross_country = bool(prev.country and curr.country and prev.country.upper() != curr.country.upper())
                anomalies.append(
                    TravelAnomaly(
                        principal_id=principal_id,
                        previous_event=prev,
                        current_event=curr,
                        distance_km=round(distance, 2),
                        elapsed_hours=round(elapsed_hours, 3),
                        speed_kmh=round(speed, 1),
                        cross_country=cross_country,
                    )
                )
        return anomalies

    def analyze(self, events: Iterable[AuthEvent]) -> IdentityAuditResult:
        """Return an IdentityAuditResult containing RiskSignal entries for anomalies."""
        event_list = list(events)
        result = IdentityAuditResult(analyzer=self.analyzer_name, inspected_count=len(event_list))
        for anomaly in self.detect_anomalies(event_list):
            score = self._compute_score(anomaly)
            summary = (
                f"Implausible travel of {anomaly.distance_km:.0f} km in "
                f"{anomaly.elapsed_hours:.2f} h ({anomaly.speed_kmh:.0f} km/h)."
            )
            result.signals.append(
                RiskSignal(
                    signal_id=f"ID-TRAVEL-{anomaly.current_event.event_id}",
                    category="impossible_travel",
                    principal_id=anomaly.principal_id,
                    score=score,
                    summary=summary,
                    timestamp=ensure_utc(anomaly.current_event.timestamp),
                    evidence={
                        "previous_ip": anomaly.previous_event.source_ip,
                        "current_ip": anomaly.current_event.source_ip,
                        "previous_country": anomaly.previous_event.country,
                        "current_country": anomaly.current_event.country,
                        "distance_km": anomaly.distance_km,
                        "elapsed_hours": anomaly.elapsed_hours,
                        "speed_kmh": anomaly.speed_kmh,
                        "cross_country": anomaly.cross_country,
                        "mfa_used": anomaly.current_event.mfa_used,
                    },
                    remediation="Verify travel with the user, inspect active sessions, and require MFA re-authentication.",
                )
            )
        return result
