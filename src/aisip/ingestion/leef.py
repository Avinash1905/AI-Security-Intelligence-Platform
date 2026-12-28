"""Log Event Extended Format (LEEF 1.0 and 2.0) parser and normalizer."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from aisip.core.exceptions import ParseError
from aisip.core.models import EventCategory, SecurityEvent, Severity
from aisip.core.utils import parse_timestamp, utc_now
from aisip.ingestion.base import BaseParser


@dataclass(frozen=True)
class LEEFMessage:
    """Parsed LEEF header and attribute key-value pairs."""

    version: str
    vendor: str
    product: str
    product_version: str
    event_id: str
    delimiter: str
    attributes: dict[str, str] = field(default_factory=dict)
    preamble: str = ""


def decode_leef_delimiter(token: str) -> str:
    """Decode a LEEF 2.0 delimiter specification (literal character or ``0xNN`` hex)."""
    cleaned = token.strip()
    if not cleaned:
        return "\t"
    if cleaned.lower().startswith("0x"):
        try:
            code_point = int(cleaned, 16)
        except ValueError as exc:
            raise ParseError(
                f"Invalid hex LEEF delimiter: {token!r}",
                format_name="leef",
                cause=exc,
            ) from exc
        if not 1 <= code_point <= 0x10FFFF:
            raise ParseError(f"Out-of-range LEEF delimiter code point: {code_point}", format_name="leef")
        return chr(code_point)
    return cleaned


def _map_severity(attrs: dict[str, str]) -> Severity:
    raw = (attrs.get("sev") or attrs.get("severity") or "").strip().lower()
    if not raw:
        return Severity.INFO
    if raw.isdigit():
        num = int(raw)
        if num <= 2:
            return Severity.INFO
        if num <= 4:
            return Severity.LOW
        if num <= 6:
            return Severity.MEDIUM
        if num <= 8:
            return Severity.HIGH
        return Severity.CRITICAL
    mapping = {
        "info": Severity.INFO,
        "informational": Severity.INFO,
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "med": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
        "crit": Severity.CRITICAL,
    }
    return mapping.get(raw, Severity.INFO)


def _safe_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _parse_event_time(attrs: dict[str, str]) -> datetime:
    dev_time = attrs.get("devTime")
    if not dev_time:
        return utc_now()
    try:
        return parse_timestamp(dev_time)
    except ValueError:
        return utc_now()


def parse_leef_attributes(payload: str, delimiter: str) -> dict[str, str]:
    """Split LEEF key=value attribute pairs using the resolved delimiter."""
    if not payload.strip():
        return {}
    attrs: dict[str, str] = {}
    for pair in payload.split(delimiter):
        segment = pair.strip()
        if not segment or "=" not in segment:
            continue
        key, value = segment.split("=", 1)
        key = key.strip()
        if key:
            attrs[key] = value
    return attrs


def _infer_category(msg: LEEFMessage) -> EventCategory:
    combined = f"{msg.product} {msg.event_id} {msg.attributes.get('cat', '')}".lower()
    if any(tok in combined for tok in ("auth", "login", "logon", "ssh", "pam")):
        return EventCategory.AUTHENTICATION
    if any(tok in combined for tok in ("dns", "resolve")):
        return EventCategory.DNS
    if any(tok in combined for tok in ("http", "web", "proxy", "waf")):
        return EventCategory.HTTP
    if any(tok in combined for tok in ("malware", "edr", "virus")):
        return EventCategory.MALWARE
    if any(tok in combined for tok in ("firewall", "fw", "acl", "net", "deny", "permit")):
        return EventCategory.NETWORK
    return EventCategory.OTHER


class LEEFParser(BaseParser):
    """Parser for IBM QRadar LEEF 1.0 and 2.0 formatted security logs."""

    format_name = "leef"

    def can_parse(self, raw: str) -> bool:
        return "LEEF:" in raw

    def parse_message(self, raw: str) -> LEEFMessage:
        line = self._ensure_non_empty(raw)
        pos = line.find("LEEF:")
        if pos == -1:
            raise ParseError("Missing 'LEEF:' header marker", format_name=self.format_name, raw_preview=line)

        preamble = line[:pos].strip()
        rest = line[pos + 5 :]
        parts = rest.split("|", 5)
        if len(parts) < 6:
            raise ParseError(
                f"Expected at least 5 header delimiters in LEEF record, found {len(parts) - 1}",
                format_name=self.format_name,
                raw_preview=line,
            )

        version, vendor, product, product_version, event_id, tail = parts
        delimiter = "\t"
        attr_body = tail

        if version.startswith("2."):
            if "|" not in tail:
                raise ParseError(
                    "LEEF 2.0 record missing delimiter header field",
                    format_name=self.format_name,
                    raw_preview=line,
                )
            delim_token, attr_body = tail.split("|", 1)
            delimiter = decode_leef_delimiter(delim_token)
        elif not version.startswith("1."):
            raise ParseError(
                f"Unsupported LEEF version: {version!r}",
                format_name=self.format_name,
                raw_preview=line,
            )

        attributes = parse_leef_attributes(attr_body, delimiter)
        return LEEFMessage(
            version=version,
            vendor=vendor,
            product=product,
            product_version=product_version,
            event_id=event_id,
            delimiter=delimiter,
            attributes=attributes,
            preamble=preamble,
        )

    def parse(self, raw: str, *, source: str | None = None) -> SecurityEvent:
        msg = self.parse_message(raw)
        attrs = msg.attributes
        metadata: dict[str, Any] = {
            "leef_version": msg.version,
            "vendor": msg.vendor,
            "product": msg.product,
            "product_version": msg.product_version,
            "event_id": msg.event_id,
            "attributes": dict(attrs),
        }
        if msg.preamble:
            metadata["preamble"] = msg.preamble

        return SecurityEvent(
            source=self._effective_source(source or msg.product or "leef"),
            event_type=msg.event_id or "leef.event",
            timestamp=_parse_event_time(attrs),
            category=_infer_category(msg),
            severity=_map_severity(attrs),
            message=attrs.get("msg") or attrs.get("eventDescription") or msg.event_id,
            src_ip=attrs.get("src"),
            src_port=_safe_int(attrs.get("srcPort")),
            dst_ip=attrs.get("dst"),
            dst_port=_safe_int(attrs.get("dstPort")),
            protocol=attrs.get("proto"),
            user=attrs.get("usrName") or attrs.get("identSrc"),
            host=attrs.get("identHostName") or attrs.get("srcHostname") or attrs.get("dstHostname"),
            action=attrs.get("action"),
            outcome=attrs.get("outcome") or attrs.get("status"),
            tags=["leef", f"leef_{msg.version.replace('.', '_')}"],
            metadata=metadata,
            raw=raw if self.include_raw else None,
        )


__all__ = [
    "LEEFMessage",
    "LEEFParser",
    "decode_leef_delimiter",
    "parse_leef_attributes",
]
