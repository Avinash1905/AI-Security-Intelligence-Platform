"""Common Event Format (CEF) parser and normalizer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from aisip.core.exceptions import ParseError
from aisip.core.models import EventCategory, SecurityEvent, Severity
from aisip.core.utils import parse_timestamp, utc_now
from aisip.ingestion.base import BaseParser

CEF_SEVERITY_LABELS: dict[str, Severity] = {
    "unknown": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "very-high": Severity.CRITICAL,
}

_EXT_KEY_RE = re.compile(r"(?:^|\s)([A-Za-z][A-Za-z0-9._\-]*)=")


@dataclass(frozen=True)
class CEFMessage:
    """Parsed CEF header fields and key-value extension dictionary."""

    version: int
    device_vendor: str
    device_product: str
    device_version: str
    signature_id: str
    name: str
    raw_severity: str
    severity: Severity
    extensions: dict[str, str] = field(default_factory=dict)
    preamble: str = ""


def map_cef_severity(raw: str) -> Severity:
    """Map CEF 0-10 numeric or textual severity labels to ``Severity``."""
    cleaned = raw.strip().lower()
    if cleaned in CEF_SEVERITY_LABELS:
        return CEF_SEVERITY_LABELS[cleaned]
    if cleaned.isdigit():
        score = int(cleaned)
        if score <= 1:
            return Severity.INFO
        if score <= 3:
            return Severity.LOW
        if score <= 6:
            return Severity.MEDIUM
        if score <= 8:
            return Severity.HIGH
        return Severity.CRITICAL
    return Severity.INFO


def _split_cef_header(body: str) -> list[str]:
    """Split the 7 pipe-delimited CEF header fields plus trailing extension string."""
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    idx = 0
    length = len(body)

    while idx < length and len(fields) < 7:
        ch = body[idx]
        if escaped:
            current.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == "|":
            fields.append("".join(current))
            current = []
        else:
            current.append(ch)
        idx += 1

    if len(fields) < 7:
        raise ParseError(
            f"Expected 7 CEF header delimiters, found {len(fields)}",
            format_name="cef",
            raw_preview=body,
        )
    fields.append(body[idx:])
    return fields


def _unescape_ext_value(value: str) -> str:
    out: list[str] = []
    i = 0
    n = len(value)
    while i < n:
        ch = value[i]
        if ch == "\\" and i + 1 < n:
            nxt = value[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "t":
                out.append("\t")
            else:
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_cef_extensions(ext_str: str) -> dict[str, str]:
    """Parse CEF space-separated ``key=value`` extension pairs with escaping."""
    text = ext_str.strip()
    if not text:
        return {}

    matches = list(_EXT_KEY_RE.finditer(text))
    if not matches:
        return {}

    extensions: dict[str, str] = {}
    for idx, match in enumerate(matches):
        key = match.group(1)
        val_start = match.end()
        val_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        raw_val = text[val_start:val_end].rstrip()
        extensions[key] = _unescape_ext_value(raw_val)
    return extensions


def _safe_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _extract_timestamp(extensions: dict[str, str]) -> datetime:
    for key in ("rt", "end", "start", "deviceCustomDate1"):
        val = extensions.get(key)
        if val:
            try:
                return parse_timestamp(val)
            except ValueError:
                continue
    return utc_now()


def _infer_category(msg: CEFMessage) -> EventCategory:
    combined = f"{msg.device_product} {msg.name} {msg.extensions.get('cat', '')}".lower()
    if any(tok in combined for tok in ("login", "logon", "auth", "ssh", "password", "kerberos")):
        return EventCategory.AUTHENTICATION
    if any(tok in combined for tok in ("dns", "query")):
        return EventCategory.DNS
    if any(tok in combined for tok in ("http", "proxy", "web", "waf")):
        return EventCategory.HTTP
    if any(tok in combined for tok in ("malware", "trojan", "virus", "ransom")):
        return EventCategory.MALWARE
    if any(tok in combined for tok in ("firewall", "packet", "tcp", "udp", "block", "allow", "drop")):
        return EventCategory.NETWORK
    if any(tok in combined for tok in ("process", "exec", "command")):
        return EventCategory.PROCESS
    return EventCategory.OTHER


class CEFParser(BaseParser):
    """Parser converting CEF records (with optional syslog prefix) into ``SecurityEvent``."""

    format_name = "cef"

    def can_parse(self, raw: str) -> bool:
        return "CEF:" in raw

    def parse_message(self, raw: str) -> CEFMessage:
        line = self._ensure_non_empty(raw)
        cef_pos = line.find("CEF:")
        if cef_pos == -1:
            raise ParseError("Missing 'CEF:' header marker", format_name=self.format_name, raw_preview=line)

        preamble = line[:cef_pos].strip()
        parts = _split_cef_header(line[cef_pos + 4 :])
        version_str, vendor, product, dev_ver, sig_id, name, sev_str, ext_str = parts

        if not version_str.isdigit():
            raise ParseError(
                f"Invalid CEF version: {version_str!r}",
                format_name=self.format_name,
                raw_preview=line,
            )

        return CEFMessage(
            version=int(version_str),
            device_vendor=vendor,
            device_product=product,
            device_version=dev_ver,
            signature_id=sig_id,
            name=name,
            raw_severity=sev_str,
            severity=map_cef_severity(sev_str),
            extensions=parse_cef_extensions(ext_str),
            preamble=preamble,
        )

    def parse(self, raw: str, *, source: str | None = None) -> SecurityEvent:
        msg = self.parse_message(raw)
        ext = msg.extensions
        metadata: dict[str, Any] = {
            "cef_version": msg.version,
            "device_vendor": msg.device_vendor,
            "device_product": msg.device_product,
            "device_version": msg.device_version,
            "signature_id": msg.signature_id,
            "cef_severity": msg.raw_severity,
            "extensions": dict(ext),
        }
        if msg.preamble:
            metadata["preamble"] = msg.preamble

        return SecurityEvent(
            source=self._effective_source(source or msg.device_product or "cef"),
            event_type=msg.signature_id or "cef.event",
            timestamp=_extract_timestamp(ext),
            category=_infer_category(msg),
            severity=msg.severity,
            message=ext.get("msg") or msg.name,
            src_ip=ext.get("src"),
            src_port=_safe_int(ext.get("spt")),
            dst_ip=ext.get("dst"),
            dst_port=_safe_int(ext.get("dpt")),
            protocol=ext.get("proto"),
            user=ext.get("duser") or ext.get("suser"),
            host=ext.get("dhost") or ext.get("dvchost") or ext.get("shost"),
            action=ext.get("act"),
            outcome=ext.get("outcome"),
            tags=["cef", msg.device_vendor.lower().replace(" ", "_")],
            metadata=metadata,
            raw=raw if self.include_raw else None,
        )


__all__ = [
    "CEF_SEVERITY_LABELS",
    "CEFMessage",
    "CEFParser",
    "map_cef_severity",
    "parse_cef_extensions",
]
