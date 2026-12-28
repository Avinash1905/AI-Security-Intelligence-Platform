"""RFC 3164 and RFC 5424 syslog parser and event normalizer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from aisip.core.exceptions import ParseError
from aisip.core.models import EventCategory, SecurityEvent, Severity
from aisip.core.utils import parse_timestamp, utc_now
from aisip.ingestion.base import BaseParser

FACILITY_NAMES: dict[int, str] = {
    0: "kern",
    1: "user",
    2: "mail",
    3: "daemon",
    4: "auth",
    5: "syslog",
    6: "lpr",
    7: "news",
    8: "uucp",
    9: "cron",
    10: "authpriv",
    11: "ftp",
    12: "ntp",
    13: "audit",
    14: "alert",
    15: "clock",
    16: "local0",
    17: "local1",
    18: "local2",
    19: "local3",
    20: "local4",
    21: "local5",
    22: "local6",
    23: "local7",
}

SYSLOG_SEVERITY_MAP: dict[int, Severity] = {
    0: Severity.CRITICAL,  # emerg
    1: Severity.CRITICAL,  # alert
    2: Severity.CRITICAL,  # crit
    3: Severity.HIGH,      # err
    4: Severity.MEDIUM,    # warning
    5: Severity.LOW,       # notice
    6: Severity.INFO,      # info
    7: Severity.INFO,      # debug
}

_RFC5424_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<version>[1-9]\d{0,2}) "
    r"(?P<timestamp>-|\S+) "
    r"(?P<hostname>-|\S+) "
    r"(?P<app>-|\S+) "
    r"(?P<procid>-|\S+) "
    r"(?P<msgid>-|\S+) "
    r"(?P<rest>.*)$"
)

_RFC3164_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?"
    r"(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<tag>[A-Za-z0-9._/\-]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)

_SD_PARAM_RE = re.compile(r'([A-Za-z0-9_.@\-]+)="((?:\\.|[^"\\])*)"')


@dataclass(frozen=True)
class SyslogMessage:
    """Intermediate representation of a parsed RFC 3164 or RFC 5424 message."""

    rfc: str
    facility: int
    facility_name: str
    severity_code: int
    severity: Severity
    timestamp: datetime
    hostname: str | None
    app_name: str | None
    proc_id: str | None
    msg_id: str | None
    structured_data: dict[str, dict[str, str]] = field(default_factory=dict)
    message: str = ""
    version: int | None = None


def _decode_pri(pri_str: str | None) -> tuple[int, int]:
    if pri_str is None:
        return 1, 6  # user.info default
    pri = int(pri_str)
    if not 0 <= pri <= 191:
        raise ParseError(f"Invalid syslog PRI value: {pri}", format_name="syslog")
    return pri // 8, pri % 8


def _nil(value: str | None) -> str | None:
    if value is None or value == "-":
        return None
    return value


def _unescape_sd_value(value: str) -> str:
    return value.replace(r"\"", '"').replace(r"\]", "]").replace(r"\\", "\\")


def parse_structured_data(text: str) -> tuple[dict[str, dict[str, str]], str]:
    """Parse RFC 5424 structured data block, returning ``(sd_dict, message)``."""
    stripped = text.lstrip()
    if stripped.startswith("-"):
        remainder = stripped[1:]
        return {}, remainder[1:] if remainder.startswith(" ") else remainder

    sd: dict[str, dict[str, str]] = {}
    pos = 0
    length = len(stripped)

    while pos < length and stripped[pos] == "[":
        pos += 1
        end_idx = pos
        in_quotes = False
        while end_idx < length:
            ch = stripped[end_idx]
            if ch == "\\" and in_quotes and end_idx + 1 < length:
                end_idx += 2
                continue
            if ch == '"':
                in_quotes = not in_quotes
            elif ch == "]" and not in_quotes:
                break
            end_idx += 1
        if end_idx >= length or stripped[end_idx] != "]":
            raise ParseError("Unterminated RFC 5424 structured data element", format_name="syslog")

        block = stripped[pos:end_idx]
        if " " in block:
            sd_id, params_str = block.split(" ", 1)
        else:
            sd_id, params_str = block, ""
        params = {k: _unescape_sd_value(v) for k, v in _SD_PARAM_RE.findall(params_str)}
        sd[sd_id] = params
        pos = end_idx + 1

    message = stripped[pos:]
    if message.startswith(" "):
        message = message[1:]
    if message.startswith("\ufeff"):
        message = message[1:]
    return sd, message


def _category_for_facility(facility_name: str, app_name: str | None) -> EventCategory:
    app = (app_name or "").lower()
    if facility_name in {"auth", "authpriv"} or app in {"sshd", "sudo", "su", "pam", "login"}:
        return EventCategory.AUTHENTICATION
    if facility_name == "audit" or "audit" in app:
        return EventCategory.POLICY
    if app in {"named", "dnsmasq", "unbound", "coredns"}:
        return EventCategory.DNS
    if app in {"nginx", "apache2", "httpd", "haproxy", "squid"}:
        return EventCategory.HTTP
    if app in {"iptables", "nftables", "ufw", "firewalld"}:
        return EventCategory.NETWORK
    return EventCategory.SYSTEM


class SyslogParser(BaseParser):
    """Parser handling both RFC 5424 and RFC 3164 syslog wire formats."""

    format_name = "syslog"

    def __init__(
        self,
        *,
        default_source: str = "syslog",
        default_year: int | None = None,
        include_raw: bool = True,
    ) -> None:
        super().__init__(default_source=default_source, include_raw=include_raw)
        self.default_year = default_year

    def can_parse(self, raw: str) -> bool:
        line = raw.strip()
        return bool(_RFC5424_RE.match(line) or _RFC3164_RE.match(line))

    def parse_message(self, raw: str) -> SyslogMessage:
        line = self._ensure_non_empty(raw)
        match_5424 = _RFC5424_RE.match(line)
        if match_5424:
            facility, sev_code = _decode_pri(match_5424.group("pri"))
            ts_raw = _nil(match_5424.group("timestamp"))
            timestamp = parse_timestamp(ts_raw) if ts_raw else utc_now()
            sd, body = parse_structured_data(match_5424.group("rest"))
            return SyslogMessage(
                rfc="5424",
                facility=facility,
                facility_name=FACILITY_NAMES.get(facility, f"facility_{facility}"),
                severity_code=sev_code,
                severity=SYSLOG_SEVERITY_MAP.get(sev_code, Severity.INFO),
                timestamp=timestamp,
                hostname=_nil(match_5424.group("hostname")),
                app_name=_nil(match_5424.group("app")),
                proc_id=_nil(match_5424.group("procid")),
                msg_id=_nil(match_5424.group("msgid")),
                structured_data=sd,
                message=body,
                version=int(match_5424.group("version")),
            )

        match_3164 = _RFC3164_RE.match(line)
        if match_3164:
            facility, sev_code = _decode_pri(match_3164.group("pri"))
            ts_raw = re.sub(r"\s+", " ", match_3164.group("timestamp"))
            timestamp = parse_timestamp(ts_raw, default_year=self.default_year)
            return SyslogMessage(
                rfc="3164",
                facility=facility,
                facility_name=FACILITY_NAMES.get(facility, f"facility_{facility}"),
                severity_code=sev_code,
                severity=SYSLOG_SEVERITY_MAP.get(sev_code, Severity.INFO),
                timestamp=timestamp,
                hostname=match_3164.group("hostname"),
                app_name=match_3164.group("tag"),
                proc_id=match_3164.group("pid"),
                msg_id=None,
                message=match_3164.group("message"),
            )

        raise ParseError(
            "Line does not match RFC 5424 or RFC 3164 syslog format",
            format_name=self.format_name,
            raw_preview=line,
        )

    def parse(self, raw: str, *, source: str | None = None) -> SecurityEvent:
        msg = self.parse_message(raw)
        category = _category_for_facility(msg.facility_name, msg.app_name)
        metadata: dict[str, Any] = {
            "syslog_rfc": msg.rfc,
            "facility": msg.facility,
            "facility_name": msg.facility_name,
            "syslog_severity_code": msg.severity_code,
        }
        if msg.app_name:
            metadata["app_name"] = msg.app_name
        if msg.proc_id:
            metadata["proc_id"] = msg.proc_id
        if msg.msg_id:
            metadata["msg_id"] = msg.msg_id
        if msg.structured_data:
            metadata["structured_data"] = msg.structured_data

        return SecurityEvent(
            source=self._effective_source(source),
            event_type=msg.msg_id or f"syslog.{msg.facility_name}",
            timestamp=msg.timestamp,
            category=category,
            severity=msg.severity,
            message=msg.message,
            host=msg.hostname,
            tags=["syslog", f"rfc{msg.rfc}", msg.facility_name],
            metadata=metadata,
            raw=raw if self.include_raw else None,
        )


__all__ = [
    "FACILITY_NAMES",
    "SYSLOG_SEVERITY_MAP",
    "SyslogMessage",
    "SyslogParser",
    "parse_structured_data",
]
