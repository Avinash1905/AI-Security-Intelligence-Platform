"""Log enrichment pipeline with an offline CIDR-based geo and ASN resolver."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence


IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True, slots=True)
class GeoAsnInfo:
    """Resolved geographic and autonomous system metadata for an IP address."""

    ip: str
    is_private: bool
    is_global: bool
    country_code: str
    region: str
    asn: int | None
    organization: str
    network_zone: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize metadata to a JSON-compatible dictionary."""
        return {
            "ip": self.ip,
            "is_private": self.is_private,
            "is_global": self.is_global,
            "country_code": self.country_code,
            "region": self.region,
            "asn": self.asn,
            "organization": self.organization,
            "network_zone": self.network_zone,
        }


@dataclass(frozen=True, slots=True)
class PrefixMapping:
    """Static CIDR prefix entry used by the offline geo/ASN resolver."""

    network: IPNetwork
    country_code: str
    region: str
    asn: int
    organization: str
    network_zone: str = "external"

    @classmethod
    def from_cidr(
        cls,
        cidr: str,
        *,
        country_code: str,
        region: str,
        asn: int,
        organization: str,
        network_zone: str = "external",
    ) -> PrefixMapping:
        """Construct a PrefixMapping from a CIDR string."""
        return cls(
            network=ipaddress.ip_network(cidr, strict=False),
            country_code=country_code.upper(),
            region=region,
            asn=asn,
            organization=organization,
            network_zone=network_zone,
        )


@dataclass(slots=True)
class EnrichedLogEvent:
    """Original event dictionary augmented with enrichment context and tags."""

    payload: dict[str, Any]
    source_geo: GeoAsnInfo | None = None
    dest_geo: GeoAsnInfo | None = None
    asset_tier: str = "standard"
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a flattened dictionary containing original fields and enrichment."""
        enriched = dict(self.payload)
        enriched["enrichment"] = {
            "source_geo": self.source_geo.to_dict() if self.source_geo else None,
            "dest_geo": self.dest_geo.to_dict() if self.dest_geo else None,
            "asset_tier": self.asset_tier,
            "tags": sorted(set(self.tags)),
        }
        return enriched


DEFAULT_PREFIX_MAPPINGS: tuple[PrefixMapping, ...] = (
    PrefixMapping.from_cidr(
        "198.51.100.0/24",
        country_code="US",
        region="us-east",
        asn=64512,
        organization="Example Cloud Ingress",
        network_zone="cloud",
    ),
    PrefixMapping.from_cidr(
        "203.0.113.0/24",
        country_code="DE",
        region="eu-central",
        asn=64513,
        organization="Example Transit Provider",
        network_zone="external",
    ),
    PrefixMapping.from_cidr(
        "192.0.2.0/24",
        country_code="JP",
        region="ap-northeast",
        asn=64514,
        organization="Example Research Network",
        network_zone="external",
    ),
)


class GeoAsnResolver:
    """Offline longest-prefix-match geo and ASN resolver for deterministic testing."""

    def __init__(self, mappings: Sequence[PrefixMapping] | None = None) -> None:
        source = mappings if mappings is not None else DEFAULT_PREFIX_MAPPINGS
        self._mappings: list[PrefixMapping] = sorted(
            source,
            key=lambda entry: entry.network.prefixlen,
            reverse=True,
        )
        self._cache: dict[str, GeoAsnInfo] = {}

    def lookup(self, raw_ip: str) -> GeoAsnInfo:
        """Resolve geo/ASN metadata for an IPv4 or IPv6 address."""
        cleaned = raw_ip.strip()
        if cleaned in self._cache:
            return self._cache[cleaned]

        addr: IPAddress = ipaddress.ip_address(cleaned)
        if addr.is_loopback:
            info = GeoAsnInfo(str(addr), True, False, "ZZ", "loopback", None, "Loopback", "loopback")
        elif addr.is_private or addr.is_link_local:
            info = GeoAsnInfo(str(addr), True, False, "ZZ", "internal", None, "Private RFC Network", "internal")
        else:
            info = self._match_public(addr)

        self._cache[cleaned] = info
        return info

    def _match_public(self, addr: IPAddress) -> GeoAsnInfo:
        for mapping in self._mappings:
            if addr.version == mapping.network.version and addr in mapping.network:
                return GeoAsnInfo(
                    ip=str(addr),
                    is_private=False,
                    is_global=addr.is_global,
                    country_code=mapping.country_code,
                    region=mapping.region,
                    asn=mapping.asn,
                    organization=mapping.organization,
                    network_zone=mapping.network_zone,
                )
        return GeoAsnInfo(str(addr), False, addr.is_global, "XX", "unknown", None, "Unmapped External", "external")


class LogEnricher:
    """Enrich raw event dictionaries with geo/ASN context, asset tier, and tags."""

    def __init__(
        self,
        *,
        resolver: GeoAsnResolver | None = None,
        asset_tiers: Mapping[str, str] | None = None,
        source_ip_field: str = "source_ip",
        dest_ip_field: str = "dest_ip",
        host_field: str = "host",
    ) -> None:
        self.resolver = resolver or GeoAsnResolver()
        self.asset_tiers = {k.lower(): v for k, v in (asset_tiers or {}).items()}
        self.source_ip_field = source_ip_field
        self.dest_ip_field = dest_ip_field
        self.host_field = host_field

    def _safe_lookup(self, value: Any) -> GeoAsnInfo | None:
        if not value:
            return None
        try:
            return self.resolver.lookup(str(value))
        except ValueError:
            return None

    def enrich(self, event: Mapping[str, Any]) -> EnrichedLogEvent:
        """Return an enriched copy of the supplied event mapping."""
        source_geo = self._safe_lookup(event.get(self.source_ip_field))
        dest_geo = self._safe_lookup(event.get(self.dest_ip_field))
        host = str(event.get(self.host_field, "")).strip().lower()
        asset_tier = self.asset_tiers.get(host, "standard")

        tags: list[str] = []
        if source_geo:
            tags.append(f"src_zone:{source_geo.network_zone}")
            if not source_geo.is_private:
                tags.append("external_source")
        if dest_geo:
            tags.append(f"dst_zone:{dest_geo.network_zone}")
            if source_geo and source_geo.is_private and not dest_geo.is_private:
                tags.append("outbound_egress")
        if asset_tier == "critical":
            tags.append("critical_asset")

        return EnrichedLogEvent(
            payload=dict(event),
            source_geo=source_geo,
            dest_geo=dest_geo,
            asset_tier=asset_tier,
            tags=tags,
        )

    def enrich_batch(self, events: Iterable[Mapping[str, Any]]) -> list[EnrichedLogEvent]:
        """Enrich a sequence of event mappings in order."""
        return [self.enrich(event) for event in events]
