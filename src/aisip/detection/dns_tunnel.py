"""Defensive DNS tunneling and high-entropy subdomain detector."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
import math
from typing import Sequence

from aisip.detection.base import (
    DetectionContext,
    SecurityEvent,
    Severity,
    Signal,
    make_signal_id,
)

_DNS_EVENT_TYPES = frozenset({"dns", "dns_query", "resolver"})
_TUNNEL_QTYPES = frozenset({"TXT", "NULL", "CNAME", "MX"})


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_base_domain(fqdn: str) -> tuple[str, str]:
    """Split a domain name into (subdomain_prefix, base_domain)."""
    cleaned = fqdn.strip(".").lower()
    parts = [p for p in cleaned.split(".") if p]
    if len(parts) <= 2:
        return "", cleaned
    return ".".join(parts[:-2]), ".".join(parts[-2:])


@dataclass(frozen=True, slots=True)
class DnsTunnelConfig:
    """Detection thresholds for suspicious DNS query patterns."""

    entropy_threshold: float = 3.6
    max_label_length: int = 38
    min_unique_subdomains: int = 10
    min_queries: int = 12
    allowlisted_domains: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class _DnsObservation:
    event_id: str
    src_ip: str
    subdomain: str
    base_domain: str
    qtype: str
    entropy: float
    longest_label: int
    timestamp: object


class DnsTunnelDetector:
    """Analyzes DNS query telemetry for encoding and tunneling anomalies."""

    name = "dns_tunnel_detector"

    def __init__(self, config: DnsTunnelConfig | None = None) -> None:
        self.config = config or DnsTunnelConfig()

    def evaluate(
        self,
        events: Sequence[SecurityEvent],
        context: DetectionContext | None = None,
    ) -> list[Signal]:
        grouped: dict[tuple[str, str], list[_DnsObservation]] = defaultdict(list)
        for event in events:
            obs = self._parse_event(event)
            if obs is not None:
                grouped[(obs.src_ip, obs.base_domain)].append(obs)

        signals: list[Signal] = []
        for (src_ip, base_domain), observations in grouped.items():
            signal = self._score_group(src_ip, base_domain, observations)
            if signal is not None:
                signals.append(signal)
        return signals

    def _parse_event(self, event: SecurityEvent) -> _DnsObservation | None:
        if event.event_type.lower() not in _DNS_EVENT_TYPES:
            return None
        query = str(
            event.attributes.get("query")
            or event.attributes.get("domain")
            or event.attributes.get("qname")
            or ""
        ).strip()
        if not query:
            return None
        subdomain, base_domain = extract_base_domain(query)
        if not base_domain or base_domain in self.config.allowlisted_domains:
            return None
        if not subdomain:
            return None
        labels = subdomain.split(".")
        compact = subdomain.replace(".", "")
        qtype = str(event.attributes.get("qtype", "A")).upper()
        return _DnsObservation(
            event_id=event.event_id,
            src_ip=event.src_ip or event.entity or "unknown",
            subdomain=subdomain,
            base_domain=base_domain,
            qtype=qtype,
            entropy=shannon_entropy(compact),
            longest_label=max(len(label) for label in labels),
            timestamp=event.timestamp,
        )

    def _score_group(
        self,
        src_ip: str,
        base_domain: str,
        observations: Sequence[_DnsObservation],
    ) -> Signal | None:
        if len(observations) < self.config.min_queries:
            return None
        unique_subs = {obs.subdomain for obs in observations}
        avg_entropy = sum(obs.entropy for obs in observations) / len(observations)
        max_label = max(obs.longest_label for obs in observations)
        tunnel_qtype_ratio = (
            sum(1 for obs in observations if obs.qtype in _TUNNEL_QTYPES) / len(observations)
        )

        indicators = 0
        if avg_entropy >= self.config.entropy_threshold:
            indicators += 1
        if max_label >= self.config.max_label_length:
            indicators += 1
        if len(unique_subs) >= self.config.min_unique_subdomains:
            indicators += 1
        if tunnel_qtype_ratio >= 0.4:
            indicators += 1

        if indicators < 2:
            return None

        severity = Severity.HIGH if indicators >= 3 else Severity.MEDIUM
        confidence = min(0.95, 0.45 + 0.12 * indicators)
        latest = max(observations, key=lambda o: o.timestamp)
        return Signal(
            signal_id=make_signal_id(self.name, f"{src_ip}:{base_domain}:{latest.event_id}"),
            detector=self.name,
            title="Potential DNS tunneling activity",
            summary=(
                f"Host {src_ip} issued {len(observations)} queries to {base_domain} "
                f"with avg entropy {avg_entropy:.2f} and {len(unique_subs)} unique subdomains."
            ),
            severity=severity,
            confidence=confidence,
            timestamp=latest.timestamp,  # type: ignore[arg-type]
            category="dns_anomaly",
            tactic="exfiltration",
            entity=src_ip,
            event_ids=tuple(obs.event_id for obs in observations[-20:]),
            tags=("dns_tunnel", "high_entropy"),
            evidence={
                "src_ip": src_ip,
                "base_domain": base_domain,
                "query_count": len(observations),
                "unique_subdomains": len(unique_subs),
                "avg_entropy": round(avg_entropy, 3),
                "max_label_length": max_label,
                "tunnel_qtype_ratio": round(tunnel_qtype_ratio, 3),
            },
        )
