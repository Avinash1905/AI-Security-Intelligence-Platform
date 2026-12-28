"""DNS and HTTP proxy log parsers for the AISIP ingestion pipeline."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import urlsplit


@dataclass(frozen=True, slots=True)
class DnsQueryEvent:
    """Normalized DNS query log record."""

    timestamp: datetime
    client_ip: str
    query_name: str
    registrable_domain: str
    record_type: str
    response_code: str
    answers: tuple[str, ...]
    label_entropy: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize the DNS query event to a dictionary."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "client_ip": self.client_ip,
            "query_name": self.query_name,
            "registrable_domain": self.registrable_domain,
            "record_type": self.record_type,
            "response_code": self.response_code,
            "answers": list(self.answers),
            "label_entropy": round(self.label_entropy, 4),
        }


@dataclass(frozen=True, slots=True)
class ProxyAccessEvent:
    """Normalized HTTP/HTTPS proxy access log record."""

    timestamp: datetime
    client_ip: str
    method: str
    scheme: str
    host: str
    port: int
    path: str
    status_code: int
    bytes_sent: int
    bytes_received: int
    action: str
    user_agent: str
    username: str | None = None

    @property
    def is_blocked(self) -> bool:
        """Return True when the proxy denied or blocked the request."""
        return self.action.upper() in {"BLOCK", "BLOCKED", "DENY", "DENIED"}

    def to_dict(self) -> dict[str, Any]:
        """Serialize the proxy event to a dictionary."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "client_ip": self.client_ip,
            "method": self.method,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "path": self.path,
            "status_code": self.status_code,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "action": self.action,
            "user_agent": self.user_agent,
            "username": self.username,
        }


_DNS_LINE_RE = re.compile(
    r"^(?P<ts>\S+)\s+(?P<client>\S+)\s+query\s+(?P<qtype>[A-Z0-9]+)\s+"
    r"(?P<qname>\S+)\s+rcode=(?P<rcode>[A-Z]+)(?:\s+ans=(?P<ans>\S+))?$"
)

_PROXY_LINE_RE = re.compile(
    r'^(?P<ts>\S+)\s+(?P<client>\S+)\s+(?P<user>\S+)\s+(?P<action>\S+)\s+'
    r'(?P<method>[A-Z]+)\s+(?P<url>\S+)\s+(?P<status>\d{3})\s+'
    r'(?P<sent>\d+)\s+(?P<recv>\d+)\s+"(?P<ua>[^"]*)"$'
)


def _parse_ts(raw: str) -> datetime:
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = f"{cleaned[:-1]}+00:00"
    dt = datetime.fromisoformat(cleaned)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _validate_ip(raw: str) -> str:
    return str(ipaddress.ip_address(raw.strip()))


def normalize_domain(domain: str) -> str:
    """Lowercase and strip trailing root dots from a domain name."""
    return domain.strip().lower().rstrip(".")


def extract_registrable_domain(domain: str) -> str:
    """Return the last two labels of a normalized domain name."""
    normalized = normalize_domain(domain)
    parts = [p for p in normalized.split(".") if p]
    if len(parts) <= 2:
        return normalized
    return ".".join(parts[-2:])


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character for a string."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def parse_dns_line(line: str) -> DnsQueryEvent:
    """Parse a space-delimited DNS query log line."""
    match = _DNS_LINE_RE.match(line.strip())
    if not match:
        raise ValueError(f"Invalid DNS log line: {line!r}")

    qname = normalize_domain(match.group("qname"))
    leftmost_label = qname.split(".", 1)[0]
    raw_answers = match.group("ans")
    answers = tuple(a for a in raw_answers.split(",") if a and a != "-") if raw_answers else ()

    return DnsQueryEvent(
        timestamp=_parse_ts(match.group("ts")),
        client_ip=_validate_ip(match.group("client")),
        query_name=qname,
        registrable_domain=extract_registrable_domain(qname),
        record_type=match.group("qtype").upper(),
        response_code=match.group("rcode").upper(),
        answers=answers,
        label_entropy=shannon_entropy(leftmost_label),
    )


def parse_proxy_line(line: str) -> ProxyAccessEvent:
    """Parse a structured HTTP proxy access log line."""
    match = _PROXY_LINE_RE.match(line.strip())
    if not match:
        raise ValueError(f"Invalid HTTP proxy log line: {line!r}")

    method = match.group("method").upper()
    raw_url = match.group("url")
    if method == "CONNECT" and "://" not in raw_url:
        host_part, _, port_part = raw_url.partition(":")
        scheme = "https"
        host = normalize_domain(host_part)
        port = int(port_part) if port_part.isdigit() else 443
        path = "/"
    else:
        parsed = urlsplit(raw_url if "://" in raw_url else f"http://{raw_url}")
        scheme = parsed.scheme.lower() or "http"
        host = normalize_domain(parsed.hostname or "")
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"

    if not host:
        raise ValueError(f"Unable to extract host from URL: {raw_url!r}")

    raw_user = match.group("user")
    username = None if raw_user in {"-", ""} else raw_user

    return ProxyAccessEvent(
        timestamp=_parse_ts(match.group("ts")),
        client_ip=_validate_ip(match.group("client")),
        method=method,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        status_code=int(match.group("status")),
        bytes_sent=int(match.group("sent")),
        bytes_received=int(match.group("recv")),
        action=match.group("action").upper(),
        user_agent=match.group("ua"),
        username=username,
    )


def find_high_entropy_queries(
    events: Iterable[DnsQueryEvent],
    *,
    threshold: float = 3.6,
    min_label_length: int = 12,
) -> list[DnsQueryEvent]:
    """Filter DNS queries whose leftmost label exceeds the entropy threshold."""
    flagged: list[DnsQueryEvent] = []
    for event in events:
        leftmost = event.query_name.split(".", 1)[0]
        if len(leftmost) >= min_label_length and event.label_entropy >= threshold:
            flagged.append(event)
    return flagged


def summarize_egress_by_host(events: Iterable[ProxyAccessEvent]) -> dict[str, int]:
    """Aggregate total outbound bytes sent grouped by destination host."""
    totals: dict[str, int] = {}
    for event in events:
        totals[event.host] = totals.get(event.host, 0) + event.bytes_sent
    return dict(sorted(totals.items(), key=lambda item: item[1], reverse=True))
