"""Authentication log parser for SSH syslog and Windows logon records."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Mapping


class AuthSource(str, Enum):
    """Supported authentication log sources."""

    SSH = "ssh"
    WINDOWS = "windows"


class AuthOutcome(str, Enum):
    """Normalized outcome of an authentication attempt."""

    SUCCESS = "success"
    FAILURE = "failure"
    LOCKOUT = "lockout"
    LOGOFF = "logoff"


@dataclass(frozen=True, slots=True)
class AuthEvent:
    """Normalized authentication event across SSH and Windows sources."""

    source: AuthSource
    timestamp: datetime
    outcome: AuthOutcome
    username: str
    source_ip: str | None
    host: str
    auth_method: str
    reason: str
    event_code: str | None = None
    source_port: int | None = None
    is_privileged: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize the event into a JSON-compatible dictionary."""
        return {
            "source": self.source.value,
            "timestamp": self.timestamp.isoformat(),
            "outcome": self.outcome.value,
            "username": self.username,
            "source_ip": self.source_ip,
            "host": self.host,
            "auth_method": self.auth_method,
            "reason": self.reason,
            "event_code": self.event_code,
            "source_port": self.source_port,
            "is_privileged": self.is_privileged,
        }


@dataclass(frozen=True, slots=True)
class FailureSummary:
    """Aggregated authentication failure metrics for defensive triage."""

    total_events: int
    total_failures: int
    unique_source_ips: int
    top_targeted_users: tuple[tuple[str, int], ...]
    top_source_ips: tuple[tuple[str, int], ...]


_SYSLOG_SSH_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<message>.+)$"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)
_SSH_FAILED_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)
_SSH_INVALID_RE = re.compile(
    r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)

_PRIVILEGED_USERS = frozenset({"root", "administrator", "admin", "system"})

_WINDOWS_OUTCOMES: dict[str, tuple[AuthOutcome, str]] = {
    "4624": (AuthOutcome.SUCCESS, "logon_succeeded"),
    "4625": (AuthOutcome.FAILURE, "logon_failed"),
    "4634": (AuthOutcome.LOGOFF, "logoff"),
    "4740": (AuthOutcome.LOCKOUT, "account_locked"),
}


def _normalize_ip(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.strip()
    if cleaned in {"-", "::", ""}:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def _parse_syslog_time(month: str, day: str, clock: str, reference_year: int) -> datetime:
    parsed = datetime.strptime(f"{reference_year} {month} {day} {clock}", "%Y %b %d %H:%M:%S")
    return parsed.replace(tzinfo=timezone.utc)


def _parse_iso_time(raw: str) -> datetime:
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = f"{cleaned[:-1]}+00:00"
    dt = datetime.fromisoformat(cleaned)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def parse_ssh_line(line: str, *, reference_year: int | None = None) -> AuthEvent | None:
    """Parse a single syslog sshd line into a normalized AuthEvent."""
    match = _SYSLOG_SSH_RE.match(line.strip())
    if not match:
        return None

    year = reference_year if reference_year is not None else datetime.now(timezone.utc).year
    timestamp = _parse_syslog_time(match.group("month"), match.group("day"), match.group("time"), year)
    host = match.group("host")
    message = match.group("message")

    accepted = _SSH_ACCEPTED_RE.search(message)
    if accepted:
        user = accepted.group("user")
        return AuthEvent(
            source=AuthSource.SSH,
            timestamp=timestamp,
            outcome=AuthOutcome.SUCCESS,
            username=user,
            source_ip=_normalize_ip(accepted.group("ip")),
            host=host,
            auth_method=accepted.group("method"),
            reason="ssh_accepted",
            source_port=int(accepted.group("port")),
            is_privileged=user.lower() in _PRIVILEGED_USERS,
        )

    failed = _SSH_FAILED_RE.search(message)
    if failed:
        user = failed.group("user")
        reason = "invalid_user" if "invalid user" in message else "auth_rejected"
        return AuthEvent(
            source=AuthSource.SSH,
            timestamp=timestamp,
            outcome=AuthOutcome.FAILURE,
            username=user,
            source_ip=_normalize_ip(failed.group("ip")),
            host=host,
            auth_method=failed.group("method"),
            reason=reason,
            source_port=int(failed.group("port")),
            is_privileged=user.lower() in _PRIVILEGED_USERS,
        )

    invalid = _SSH_INVALID_RE.search(message)
    if invalid:
        user = invalid.group("user")
        return AuthEvent(
            source=AuthSource.SSH,
            timestamp=timestamp,
            outcome=AuthOutcome.FAILURE,
            username=user,
            source_ip=_normalize_ip(invalid.group("ip")),
            host=host,
            auth_method="unknown",
            reason="invalid_user",
            source_port=int(invalid.group("port")),
            is_privileged=user.lower() in _PRIVILEGED_USERS,
        )
    return None


def parse_windows_record(record: Mapping[str, Any]) -> AuthEvent:
    """Parse a structured Windows authentication record into an AuthEvent."""
    event_code = str(record.get("EventID", record.get("event_id", ""))).strip()
    if event_code not in _WINDOWS_OUTCOMES:
        raise ValueError(f"Unsupported Windows authentication EventID: {event_code or '<empty>'}")

    raw_ts = record.get("TimeCreated") or record.get("timestamp")
    if not raw_ts:
        raise ValueError("Missing TimeCreated/timestamp field")

    outcome, default_reason = _WINDOWS_OUTCOMES[event_code]
    username = str(record.get("TargetUserName") or record.get("username") or "unknown").strip()
    host = str(record.get("Computer") or record.get("host") or "unknown").strip()
    auth_method = str(record.get("LogonType") or record.get("auth_method") or "unknown").strip()
    reason = str(record.get("FailureReason") or record.get("Status") or default_reason).strip()
    raw_port = record.get("IpPort") or record.get("source_port")
    port = int(raw_port) if raw_port is not None and str(raw_port).isdigit() else None

    return AuthEvent(
        source=AuthSource.WINDOWS,
        timestamp=_parse_iso_time(str(raw_ts)),
        outcome=outcome,
        username=username,
        source_ip=_normalize_ip(str(record.get("IpAddress") or record.get("source_ip") or "")),
        host=host,
        auth_method=auth_method,
        reason=reason,
        event_code=event_code,
        source_port=port,
        is_privileged=username.lower() in _PRIVILEGED_USERS,
    )


def summarize_failures(events: Iterable[AuthEvent], *, top_n: int = 5) -> FailureSummary:
    """Summarize authentication failure volume by user and source IP."""
    user_counts: Counter[str] = Counter()
    ip_counts: Counter[str] = Counter()
    total = 0
    failures = 0
    for event in events:
        total += 1
        if event.outcome in {AuthOutcome.FAILURE, AuthOutcome.LOCKOUT}:
            failures += 1
            user_counts[event.username] += 1
            if event.source_ip:
                ip_counts[event.source_ip] += 1
    return FailureSummary(
        total_events=total,
        total_failures=failures,
        unique_source_ips=len(ip_counts),
        top_targeted_users=tuple(user_counts.most_common(max(1, top_n))),
        top_source_ips=tuple(ip_counts.most_common(max(1, top_n))),
    )
