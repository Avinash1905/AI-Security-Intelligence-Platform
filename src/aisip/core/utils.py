"""IP, CIDR, cryptographic hash, timestamp, and collection helper utilities."""

from __future__ import annotations

import hashlib
import ipaddress
import math
import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_HEX_PATTERN = re.compile(r"^[0-9a-fA-F]+$")
_HASH_LENGTH_MAP: dict[int, str] = {
    32: "md5",
    40: "sha1",
    64: "sha256",
    96: "sha384",
    128: "sha512",
}
_IPV4_EXTRACT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_TIMESTAMP_FORMATS: tuple[str, ...] = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S.%f%z",
    "%Y-%m-%d %H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%b %d %H:%M:%S %Y",
    "%b %d %H:%M:%S",
    "%d/%b/%Y:%H:%M:%S %z",
)


def parse_ip(value: str | None) -> IPAddress | None:
    """Parse an IPv4 or IPv6 address, returning ``None`` if invalid."""
    if not value:
        return None
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def is_valid_ip(value: str | None) -> bool:
    """Return ``True`` when ``value`` is a syntactically valid IPv4 or IPv6 address."""
    return parse_ip(value) is not None


def is_private_ip(value: str | IPAddress) -> bool:
    """Return ``True`` for RFC 1918, loopback, link-local, or reserved private addresses."""
    addr = parse_ip(value) if isinstance(value, str) else value
    if addr is None:
        return False
    return bool(addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast)


def is_public_ip(value: str | IPAddress) -> bool:
    """Return ``True`` when ``value`` represents a globally routable IP address."""
    addr = parse_ip(value) if isinstance(value, str) else value
    if addr is None:
        return False
    return bool(addr.is_global and not addr.is_multicast and not addr.is_reserved)


def parse_cidr(value: str) -> IPNetwork:
    """Parse a CIDR subnet string using non-strict host bit normalization."""
    return ipaddress.ip_network(value.strip(), strict=False)


def ip_in_cidrs(ip_value: str | IPAddress, cidrs: Iterable[str | IPNetwork]) -> bool:
    """Return ``True`` if ``ip_value`` falls within any of the supplied CIDR networks."""
    addr = parse_ip(ip_value) if isinstance(ip_value, str) else ip_value
    if addr is None:
        return False
    for cidr in cidrs:
        network = parse_cidr(cidr) if isinstance(cidr, str) else cidr
        if addr.version == network.version and addr in network:
            return True
    return False


def extract_ips(text: str, *, include_private: bool = True) -> list[str]:
    """Extract unique valid IPv4 addresses appearing in free-form log text."""
    seen: set[str] = set()
    results: list[str] = []
    for match in _IPV4_EXTRACT_RE.findall(text):
        addr = parse_ip(match)
        if addr is None:
            continue
        if not include_private and not is_public_ip(addr):
            continue
        normalized = str(addr)
        if normalized not in seen:
            seen.add(normalized)
            results.append(normalized)
    return results


def compute_hash(data: str | bytes, algorithm: str = "sha256") -> str:
    """Compute lowercase hexadecimal digest using the chosen stdlib algorithm."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    hasher = hashlib.new(algorithm)
    hasher.update(raw)
    return hasher.hexdigest()


def identify_hash(value: str | None) -> str | None:
    """Identify common cryptographic digest types by hex length (md5/sha1/sha256/sha384/sha512)."""
    if not value:
        return None
    cleaned = value.strip()
    if not _HEX_PATTERN.match(cleaned):
        return None
    return _HASH_LENGTH_MAP.get(len(cleaned))


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character for anomaly heuristics."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def format_iso8601(dt: datetime) -> str:
    """Format a datetime as UTC ISO-8601 ending with ``Z``."""
    aware = dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    return aware.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_timestamp(
    value: str | int | float | datetime,
    *,
    default_year: int | None = None,
) -> datetime:
    """Parse ISO-8601, epoch seconds/milliseconds, or common log timestamps into UTC."""
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        epoch = float(value)
        if abs(epoch) > 1e11:
            epoch /= 1000.0
        return datetime.fromtimestamp(epoch, tz=timezone.utc)

    raw = value.strip()
    if not raw:
        raise ValueError("Timestamp string must not be empty")

    if raw.replace(".", "", 1).isdigit():
        return parse_timestamp(float(raw))

    iso_candidate = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        parsed = datetime.fromisoformat(iso_candidate)
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    for fmt in _TIMESTAMP_FORMATS:
        try:
            parsed = datetime.strptime(raw, fmt)
        except ValueError:
            continue
        if fmt == "%b %d %H:%M:%S":
            year = default_year if default_year is not None else utc_now().year
            parsed = parsed.replace(year=year)
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)

    raise ValueError(f"Unrecognized timestamp format: {value!r}")


def sanitize_string(value: str, *, max_length: int = 4096) -> str:
    """Strip unsafe ASCII control characters and enforce a maximum length."""
    cleaned = _CONTROL_CHARS_RE.sub("", value)
    if len(cleaned) > max_length:
        return cleaned[:max_length]
    return cleaned


def flatten_dict(
    data: Mapping[str, Any],
    *,
    prefix: str = "",
    separator: str = ".",
) -> dict[str, Any]:
    """Flatten nested dictionaries into single-level dotted-key mappings."""
    flat: dict[str, Any] = {}
    for key, value in data.items():
        full_key = f"{prefix}{separator}{key}" if prefix else str(key)
        if isinstance(value, Mapping) and value:
            flat.update(flatten_dict(value, prefix=full_key, separator=separator))
        else:
            flat[full_key] = value
    return flat


def deep_merge(base: Mapping[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively merge ``override`` into a shallow copy of ``base``."""
    merged = dict(base)
    for key, value in override.items():
        if key in merged and isinstance(merged[key], Mapping) and isinstance(value, Mapping):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


__all__ = [
    "IPAddress",
    "IPNetwork",
    "compute_hash",
    "deep_merge",
    "extract_ips",
    "flatten_dict",
    "format_iso8601",
    "identify_hash",
    "ip_in_cidrs",
    "is_private_ip",
    "is_public_ip",
    "is_valid_ip",
    "parse_cidr",
    "parse_ip",
    "parse_timestamp",
    "sanitize_string",
    "shannon_entropy",
    "utc_now",
]
