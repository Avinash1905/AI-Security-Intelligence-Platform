"""STIX 2.1-like indicator bundle encoder and decoder (pure stdlib)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from typing import Any, Mapping, Sequence
import uuid

from aisip.threat_intel.base import IOC, IOCType, TLPLevel, ThreatLevel

_PATTERN_MAP: dict[IOCType, tuple[str, str]] = {
    IOCType.IPV4: ("ipv4-addr", "value"),
    IOCType.IPV6: ("ipv6-addr", "value"),
    IOCType.CIDR: ("ipv4-addr", "value"),
    IOCType.DOMAIN: ("domain-name", "value"),
    IOCType.URL: ("url", "value"),
    IOCType.EMAIL: ("email-addr", "value"),
    IOCType.MD5: ("file", "hashes.MD5"),
    IOCType.SHA1: ("file", "hashes.'SHA-1'"),
    IOCType.SHA256: ("file", "hashes.'SHA-256'"),
}

_REVERSE_PATTERN_MAP: dict[tuple[str, str], IOCType] = {
    ("ipv4-addr", "value"): IOCType.IPV4,
    ("ipv6-addr", "value"): IOCType.IPV6,
    ("domain-name", "value"): IOCType.DOMAIN,
    ("url", "value"): IOCType.URL,
    ("email-addr", "value"): IOCType.EMAIL,
    ("file", "hashes.MD5"): IOCType.MD5,
    ("file", "hashes.'SHA-1'"): IOCType.SHA1,
    ("file", "hashes.'SHA-256'"): IOCType.SHA256,
}

_TLP_REFS: dict[TLPLevel, str] = {
    TLPLevel.CLEAR: "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    TLPLevel.GREEN: "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    TLPLevel.AMBER: "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    TLPLevel.RED: "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}
_REF_TO_TLP: dict[str, TLPLevel] = {v: k for k, v in _TLP_REFS.items()}

_PATTERN_RE = re.compile(
    r"^\[\s*([a-z0-9\-]+):([A-Za-z0-9_.\-']+)\s*=\s*'((?:\\'|[^'])*)'\s*\]$"
)


class StixCodecError(ValueError):
    """Raised when a STIX-like indicator or bundle fails validation."""


def _escape_stix_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _unescape_stix_value(value: str) -> str:
    return value.replace("\\'", "'").replace("\\\\", "\\")


def _format_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_ts(raw: str) -> datetime:
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    return datetime.fromisoformat(raw)


def _deterministic_uuid(seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"aisip:{seed}"))


def build_pattern(ioc: IOC) -> str:
    """Build a STIX-like single-predicate indicator pattern for an IOC."""
    obj_type, field_path = _PATTERN_MAP[ioc.ioc_type]
    escaped = _escape_stix_value(ioc.value)
    return f"[{obj_type}:{field_path} = '{escaped}']"


def parse_pattern(pattern: str) -> tuple[IOCType, str]:
    """Parse a simple STIX-like indicator pattern back into (IOCType, value)."""
    match = _PATTERN_RE.match(pattern.strip())
    if not match:
        raise StixCodecError(f"unsupported indicator pattern: {pattern}")
    obj_type, field_path, raw_val = match.groups()
    key = (obj_type, field_path)
    if key not in _REVERSE_PATTERN_MAP:
        raise StixCodecError(f"unsupported STIX observable mapping: {obj_type}:{field_path}")
    ioc_type = _REVERSE_PATTERN_MAP[key]
    value = _unescape_stix_value(raw_val)
    if ioc_type is IOCType.IPV4 and "/" in value:
        ioc_type = IOCType.CIDR
    return ioc_type, value


class StixBundleCodec:
    """Converts between IOC objects and STIX 2.1-like JSON bundles."""

    def encode_indicator(self, ioc: IOC) -> dict[str, Any]:
        """Serialize a single IOC as a STIX-like indicator object."""
        stix_id = f"indicator--{_deterministic_uuid(ioc.ioc_id)}"
        obj: dict[str, Any] = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": stix_id,
            "created": _format_ts(ioc.first_seen),
            "modified": _format_ts(ioc.last_seen),
            "name": f"{ioc.ioc_type.value}: {ioc.value}",
            "description": ioc.description or f"Indicator for {ioc.ioc_type.value}",
            "pattern": build_pattern(ioc),
            "pattern_type": "stix",
            "valid_from": _format_ts(ioc.first_seen),
            "confidence": int(round(ioc.confidence * 100)),
            "labels": sorted(set(ioc.tags) | {ioc.threat_level.value}),
            "object_marking_refs": [_TLP_REFS[ioc.tlp]],
            "x_aisip_sources": list(ioc.sources),
            "x_aisip_threat_level": ioc.threat_level.value,
        }
        if ioc.expires_at is not None:
            obj["valid_until"] = _format_ts(ioc.expires_at)
        return obj

    def decode_indicator(self, obj: Mapping[str, Any]) -> IOC:
        """Parse a STIX-like indicator mapping back into an IOC."""
        if obj.get("type") != "indicator":
            raise StixCodecError(f"expected type 'indicator', got {obj.get('type')!r}")
        pattern = obj.get("pattern")
        if not isinstance(pattern, str):
            raise StixCodecError("indicator missing string 'pattern'")
        ioc_type, value = parse_pattern(pattern)

        raw_conf = obj.get("confidence", 50)
        confidence = max(0.0, min(1.0, float(raw_conf) / 100.0))

        tlp = TLPLevel.AMBER
        for ref in obj.get("object_marking_refs", ()):
            if ref in _REF_TO_TLP:
                tlp = _REF_TO_TLP[ref]
                break

        level_raw = str(obj.get("x_aisip_threat_level", ThreatLevel.MEDIUM.value))
        try:
            threat_level = ThreatLevel(level_raw)
        except ValueError:
            threat_level = ThreatLevel.MEDIUM

        first_seen = _parse_ts(str(obj.get("valid_from") or obj.get("created")))
        last_seen = _parse_ts(str(obj.get("modified") or obj.get("valid_from") or obj.get("created")))
        expires_at = _parse_ts(str(obj["valid_until"])) if obj.get("valid_until") else None
        labels = tuple(str(x) for x in obj.get("labels", ()))
        sources = tuple(str(x) for x in obj.get("x_aisip_sources", ()))
        return IOC(
            ioc_type=ioc_type,
            value=value,
            confidence=confidence,
            threat_level=threat_level,
            tlp=tlp,
            sources=sources,
            tags=labels,
            first_seen=first_seen,
            last_seen=last_seen,
            expires_at=expires_at,
            description=str(obj.get("description", "")),
        )

    def encode_bundle(self, iocs: Sequence[IOC], *, bundle_id: str | None = None) -> dict[str, Any]:
        """Wrap multiple IOCs into a STIX-like bundle dictionary."""
        objects = [self.encode_indicator(ioc) for ioc in iocs]
        seed = bundle_id or ",".join(ioc.ioc_id for ioc in iocs)
        return {
            "type": "bundle",
            "id": f"bundle--{_deterministic_uuid(seed)}",
            "objects": objects,
        }

    def decode_bundle(self, bundle: Mapping[str, Any]) -> list[IOC]:
        """Decode all indicator objects from a STIX-like bundle."""
        if bundle.get("type") != "bundle":
            raise StixCodecError("input object is not a STIX-like bundle")
        objects = bundle.get("objects")
        if not isinstance(objects, list):
            raise StixCodecError("bundle missing 'objects' list")
        return [
            self.decode_indicator(item)
            for item in objects
            if isinstance(item, Mapping) and item.get("type") == "indicator"
        ]

    def dumps(self, iocs: Sequence[IOC], *, indent: int = 2) -> str:
        """Encode IOCs directly to a JSON bundle string."""
        return json.dumps(self.encode_bundle(iocs), indent=indent, sort_keys=True)

    def loads(self, payload: str) -> list[IOC]:
        """Decode IOCs directly from a JSON bundle string."""
        parsed = json.loads(payload)
        if not isinstance(parsed, Mapping):
            raise StixCodecError("JSON payload must decode to an object")
        return self.decode_bundle(parsed)
