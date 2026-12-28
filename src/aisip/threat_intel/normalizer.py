"""IOC defang/refang helpers and canonical value normalization."""

from __future__ import annotations

from dataclasses import replace
import ipaddress
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from aisip.threat_intel.base import IOC, IOCType

_REFANG_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bhxxps\b", re.IGNORECASE), "https"),
    (re.compile(r"\bhxxp\b", re.IGNORECASE), "http"),
    (re.compile(r"\bfxp\b", re.IGNORECASE), "ftp"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[:\]|\(:\)|\[colon\]", re.IGNORECASE), ":"),
    (re.compile(r"\[@\]|\(@\)|\[at\]|\(at\)", re.IGNORECASE), "@"),
    (re.compile(r"\[:\/\/\]"), "://"),
    (re.compile(r"\s*\[/\]\s*"), "/"),
)

_DEFAULT_PORTS = {"http": 80, "https": 443}
_TRACKING_PARAMS = frozenset({"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content"})


def refang(text: str) -> str:
    """Restore defanged indicators back to canonical syntax."""
    result = text
    for pattern, replacement in _REFANG_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def defang(text: str) -> str:
    """Safely neutralize URLs, domains, IPs, and emails for sharing."""
    result = text
    result = re.sub(r"\bhttps://", "hxxps://", result, flags=re.IGNORECASE)
    result = re.sub(r"\bhttp://", "hxxp://", result, flags=re.IGNORECASE)
    result = result.replace("://", "[://]")
    result = result.replace("@", "[@]")
    result = result.replace(".", "[.]")
    return result


def canonicalize_ip(value: str) -> str:
    """Normalize IPv4/IPv6 string representation."""
    cleaned = refang(value).strip()
    return str(ipaddress.ip_address(cleaned))


def canonicalize_cidr(value: str) -> str:
    """Normalize CIDR network block using strict=False."""
    cleaned = refang(value).strip()
    return str(ipaddress.ip_network(cleaned, strict=False))


def canonicalize_domain(value: str) -> str:
    """Normalize domain name to lowercase without trailing dots."""
    cleaned = refang(value).strip().lower().strip(".")
    if not cleaned:
        raise ValueError("domain must not be empty")
    if ".." in cleaned or " " in cleaned:
        raise ValueError(f"invalid domain: {value}")
    try:
        return cleaned.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid internationalized domain: {value}") from exc


def canonicalize_url(value: str, *, strip_tracking: bool = True, drop_fragment: bool = True) -> str:
    """Normalize scheme, hostname, default port, and query ordering of a URL."""
    cleaned = refang(value).strip()
    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if not scheme or not parts.hostname:
        raise ValueError(f"invalid URL: {value}")

    host = canonicalize_domain(parts.hostname)
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"

    netloc = host
    if parts.port is not None and parts.port != _DEFAULT_PORTS.get(scheme):
        netloc = f"{host}:{parts.port}"
    if parts.username:
        userinfo = parts.username
        if parts.password:
            userinfo = f"{userinfo}:{parts.password}"
        netloc = f"{userinfo}@{netloc}"

    path = parts.path or "/"
    path = re.sub(r"/{2,}", "/", path)

    query_pairs = parse_qsl(parts.query, keep_blank_values=True)
    if strip_tracking:
        query_pairs = [(k, v) for k, v in query_pairs if k.lower() not in _TRACKING_PARAMS]
    query_pairs.sort()
    query = urlencode(query_pairs, doseq=True)

    fragment = "" if drop_fragment else parts.fragment
    return urlunsplit((scheme, netloc, path, query, fragment))


def canonicalize_email(value: str) -> str:
    """Normalize email address local part casing and domain."""
    cleaned = refang(value).strip()
    if "@" not in cleaned:
        raise ValueError(f"invalid email: {value}")
    local, domain = cleaned.rsplit("@", 1)
    if not local:
        raise ValueError(f"invalid email: {value}")
    return f"{local.lower()}@{canonicalize_domain(domain)}"


def canonicalize_hash(value: str, ioc_type: IOCType) -> str:
    """Validate hex digest length and lowercase it."""
    expected_len = {IOCType.MD5: 32, IOCType.SHA1: 40, IOCType.SHA256: 64}[ioc_type]
    cleaned = value.strip().lower()
    if len(cleaned) != expected_len or not re.fullmatch(r"[0-9a-f]+", cleaned):
        raise ValueError(f"invalid {ioc_type.value} hash: {value}")
    return cleaned


class IOCNormalizer:
    """Normalizes typed IOC instances to canonical forms."""

    def normalize_value(self, ioc_type: IOCType, value: str) -> str:
        """Normalize a raw value according to its IOCType."""
        if ioc_type in (IOCType.IPV4, IOCType.IPV6):
            return canonicalize_ip(value)
        if ioc_type is IOCType.CIDR:
            return canonicalize_cidr(value)
        if ioc_type is IOCType.DOMAIN:
            return canonicalize_domain(value)
        if ioc_type is IOCType.URL:
            return canonicalize_url(value)
        if ioc_type is IOCType.EMAIL:
            return canonicalize_email(value)
        if ioc_type in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256):
            return canonicalize_hash(value, ioc_type)
        raise ValueError(f"unsupported IOC type: {ioc_type}")

    def normalize(self, ioc: IOC) -> IOC:
        """Return a copy of the IOC with its value canonicalized."""
        return replace(ioc, value=self.normalize_value(ioc.ioc_type, ioc.value))
