"""CIDR and domain-suffix indicator of compromise (IOC) matcher."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable


IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class IocKind(str, Enum):
    """Supported indicator types for matching."""

    CIDR = "cidr"
    DOMAIN_EXACT = "domain_exact"
    DOMAIN_SUFFIX = "domain_suffix"


class Severity(str, Enum):
    """Severity rating assigned to a matched indicator."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class IocIndicator:
    """Indicator entry stored in the matcher index."""

    value: str
    kind: IocKind
    severity: Severity
    source: str
    confidence: float = 0.8
    tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize indicator metadata to a dictionary."""
        return {
            "value": self.value,
            "kind": self.kind.value,
            "severity": self.severity.value,
            "source": self.source,
            "confidence": round(self.confidence, 3),
            "tags": list(self.tags),
        }


@dataclass(frozen=True, slots=True)
class IocMatch:
    """Match record produced when an observable hits an indexed indicator."""

    observable: str
    indicator: IocIndicator
    match_reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize match details to a dictionary."""
        return {
            "observable": self.observable,
            "indicator": self.indicator.to_dict(),
            "match_reason": self.match_reason,
        }


@dataclass(slots=True)
class _DomainTrieNode:
    children: dict[str, _DomainTrieNode] = field(default_factory=dict)
    exact_entries: list[IocIndicator] = field(default_factory=list)
    suffix_entries: list[IocIndicator] = field(default_factory=list)


def _normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def _clamp_confidence(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


class IocMatcher:
    """In-memory matcher for IPv4/IPv6 CIDR blocks and exact/suffix domains."""

    def __init__(self) -> None:
        self._v4_networks: list[tuple[ipaddress.IPv4Network, IocIndicator]] = []
        self._v6_networks: list[tuple[ipaddress.IPv6Network, IocIndicator]] = []
        self._domain_root = _DomainTrieNode()
        self._allowlist_domains: set[str] = set()
        self._allowlist_networks: list[IPNetwork] = []

    def add_cidr(
        self,
        cidr: str,
        *,
        severity: Severity = Severity.MEDIUM,
        source: str = "feed",
        confidence: float = 0.8,
        tags: Iterable[str] = (),
    ) -> IocIndicator:
        """Index an IPv4 or IPv6 address/CIDR indicator."""
        network: IPNetwork = ipaddress.ip_network(cidr.strip(), strict=False)
        indicator = IocIndicator(
            value=str(network),
            kind=IocKind.CIDR,
            severity=severity,
            source=source,
            confidence=_clamp_confidence(confidence),
            tags=tuple(sorted(set(tags))),
        )
        if isinstance(network, ipaddress.IPv4Network):
            self._v4_networks.append((network, indicator))
            self._v4_networks.sort(key=lambda item: item[0].prefixlen, reverse=True)
        else:
            self._v6_networks.append((network, indicator))
            self._v6_networks.sort(key=lambda item: item[0].prefixlen, reverse=True)
        return indicator

    def add_domain(
        self,
        domain: str,
        *,
        suffix_match: bool = True,
        severity: Severity = Severity.MEDIUM,
        source: str = "feed",
        confidence: float = 0.8,
        tags: Iterable[str] = (),
    ) -> IocIndicator:
        """Index an exact or suffix-matching domain indicator."""
        normalized = _normalize_domain(domain.lstrip("*."))
        if not normalized:
            raise ValueError("Domain indicator cannot be empty")
        kind = IocKind.DOMAIN_SUFFIX if suffix_match else IocKind.DOMAIN_EXACT
        indicator = IocIndicator(
            value=normalized,
            kind=kind,
            severity=severity,
            source=source,
            confidence=_clamp_confidence(confidence),
            tags=tuple(sorted(set(tags))),
        )
        node = self._domain_root
        for label in reversed(normalized.split(".")):
            node = node.children.setdefault(label, _DomainTrieNode())
        if suffix_match:
            node.suffix_entries.append(indicator)
        else:
            node.exact_entries.append(indicator)
        return indicator

    def allow_domain(self, domain: str) -> None:
        """Suppress matches for a domain and its subdomains."""
        normalized = _normalize_domain(domain)
        if normalized:
            self._allowlist_domains.add(normalized)

    def allow_cidr(self, cidr: str) -> None:
        """Suppress matches for any IP address contained within the CIDR block."""
        self._allowlist_networks.append(ipaddress.ip_network(cidr.strip(), strict=False))

    def _is_domain_allowed(self, normalized: str) -> bool:
        parts = normalized.split(".")
        for idx in range(len(parts)):
            candidate = ".".join(parts[idx:])
            if candidate in self._allowlist_domains:
                return True
        return False

    def _is_ip_allowed(self, addr: IPAddress) -> bool:
        return any(addr.version == net.version and addr in net for net in self._allowlist_networks)

    def match_ip(self, raw_ip: str) -> list[IocMatch]:
        """Return all CIDR indicator matches for the given IP address."""
        addr: IPAddress = ipaddress.ip_address(raw_ip.strip())
        if self._is_ip_allowed(addr):
            return []
        entries = self._v4_networks if addr.version == 4 else self._v6_networks
        matches: list[IocMatch] = []
        for network, indicator in entries:
            if addr in network:
                reason = "exact_ip_match" if network.prefixlen == network.max_prefixlen else f"cidr_match:{network}"
                matches.append(IocMatch(observable=str(addr), indicator=indicator, match_reason=reason))
        return matches

    def match_domain(self, raw_domain: str) -> list[IocMatch]:
        """Return all exact and suffix indicator matches for a domain name."""
        normalized = _normalize_domain(raw_domain)
        if not normalized or self._is_domain_allowed(normalized):
            return []
        labels = list(reversed(normalized.split(".")))
        node = self._domain_root
        matches: list[IocMatch] = []
        for idx, label in enumerate(labels):
            child = node.children.get(label)
            if child is None:
                break
            node = child
            is_leaf = idx == len(labels) - 1
            for indicator in node.suffix_entries:
                reason = "exact_domain_match" if is_leaf else f"domain_suffix:{indicator.value}"
                matches.append(IocMatch(observable=normalized, indicator=indicator, match_reason=reason))
            if is_leaf:
                for indicator in node.exact_entries:
                    matches.append(IocMatch(observable=normalized, indicator=indicator, match_reason="exact_domain_match"))
        return matches

    def match_observable(self, observable: str) -> list[IocMatch]:
        """Auto-detect whether an observable is an IP address or domain and match it."""
        cleaned = observable.strip()
        try:
            ipaddress.ip_address(cleaned)
        except ValueError:
            return self.match_domain(cleaned)
        return self.match_ip(cleaned)
