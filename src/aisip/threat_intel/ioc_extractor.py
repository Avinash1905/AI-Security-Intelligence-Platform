"""Extractor for IP, domain, URL, email, and file-hash IOCs from text."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
from typing import Iterable

from aisip.threat_intel.base import IOC, IOCType

_URL_RE = re.compile(r"\bhttps?://[^\s<>'\"\)\]]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}\b")
_SHA256_RE = re.compile(r"\b[A-Fa-f0-9]{64}\b")
_SHA1_RE = re.compile(r"\b[A-Fa-f0-9]{40}\b")
_MD5_RE = re.compile(r"\b[A-Fa-f0-9]{32}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b"
)

_IGNORED_EXTENSIONS = frozenset(
    {"png", "jpg", "jpeg", "gif", "svg", "css", "js", "py", "json", "yaml", "yml", "md", "txt"}
)


@dataclass(frozen=True, slots=True)
class ExtractionOptions:
    """Filtering options applied during IOC extraction."""

    include_private_ips: bool = False
    include_emails: bool = True
    ignore_domains: frozenset[str] = frozenset({"example.com", "example.org", "example.net"})
    source: str = "text_extractor"
    default_confidence: float = 0.5


class IOCExtractor:
    """Extracts and validates structured IOC objects from arbitrary text."""

    def __init__(self, options: ExtractionOptions | None = None) -> None:
        self.options = options or ExtractionOptions()

    def extract_values(self, text: str) -> dict[IOCType, list[str]]:
        """Extract deduplicated indicator strings grouped by IOCType."""
        if not text:
            return {}

        results: dict[IOCType, set[str]] = {ioc_type: set() for ioc_type in IOCType}
        occupied_spans: list[tuple[int, int]] = []

        for match in _URL_RE.finditer(text):
            cleaned = match.group(0).rstrip(".,;:!?")
            results[IOCType.URL].add(cleaned)
            occupied_spans.append(match.span())

        if self.options.include_emails:
            for match in _EMAIL_RE.finditer(text):
                if not self._inside_spans(match.span(), occupied_spans):
                    results[IOCType.EMAIL].add(match.group(0).lower())
                    occupied_spans.append(match.span())

        for match in _IPV4_RE.finditer(text):
            candidate = match.group(0)
            if self._valid_ip(candidate, version=4):
                results[IOCType.IPV4].add(candidate)

        for match in _IPV6_RE.finditer(text):
            candidate = match.group(0)
            if self._valid_ip(candidate, version=6):
                normalized = str(ipaddress.IPv6Address(candidate))
                results[IOCType.IPV6].add(normalized)

        self._extract_hashes(text, results)

        for match in _DOMAIN_RE.finditer(text):
            if self._inside_spans(match.span(), occupied_spans):
                continue
            domain = match.group(0).lower().strip(".")
            if self._is_probable_domain(domain):
                results[IOCType.DOMAIN].add(domain)

        return {k: sorted(v) for k, v in results.items() if v}

    def extract(self, text: str, *, tags: Iterable[str] = ()) -> list[IOC]:
        """Extract validated IOC dataclass instances from text."""
        grouped = self.extract_values(text)
        tag_tuple = tuple(tags)
        iocs: list[IOC] = []
        for ioc_type, values in grouped.items():
            for value in values:
                iocs.append(
                    IOC(
                        ioc_type=ioc_type,
                        value=value,
                        confidence=self.options.default_confidence,
                        sources=(self.options.source,),
                        tags=tag_tuple,
                    )
                )
        return iocs

    def _valid_ip(self, candidate: str, *, version: int) -> bool:
        try:
            addr = ipaddress.ip_address(candidate)
        except ValueError:
            return False
        if addr.version != version:
            return False
        if not self.options.include_private_ips and (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        ):
            return False
        return True

    def _extract_hashes(self, text: str, results: dict[IOCType, set[str]]) -> None:
        hash_spans: list[tuple[int, int]] = []
        for match in _SHA256_RE.finditer(text):
            results[IOCType.SHA256].add(match.group(0).lower())
            hash_spans.append(match.span())
        for match in _SHA1_RE.finditer(text):
            if not self._inside_spans(match.span(), hash_spans):
                results[IOCType.SHA1].add(match.group(0).lower())
                hash_spans.append(match.span())
        for match in _MD5_RE.finditer(text):
            if not self._inside_spans(match.span(), hash_spans):
                results[IOCType.MD5].add(match.group(0).lower())

    def _is_probable_domain(self, domain: str) -> bool:
        if domain in self.options.ignore_domains:
            return False
        parts = domain.split(".")
        if len(parts) < 2:
            return False
        tld = parts[-1]
        if tld in _IGNORED_EXTENSIONS:
            return False
        if any(p.isdigit() for p in [tld]):
            return False
        try:
            ipaddress.ip_address(domain)
            return False
        except ValueError:
            return True

    @staticmethod
    def _inside_spans(span: tuple[int, int], occupied: list[tuple[int, int]]) -> bool:
        start, end = span
        return any(s <= start and end <= e for s, e in occupied)
