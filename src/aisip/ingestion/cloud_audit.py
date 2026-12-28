"""CloudTrail-style cloud audit log parser for the AISIP ingestion pipeline."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping, Sequence


class PrincipalKind(str, Enum):
    """Normalized cloud identity principal categories."""

    ROOT = "root"
    IAM_USER = "iam_user"
    ASSUMED_ROLE = "assumed_role"
    FEDERATED = "federated"
    SERVICE = "service"
    UNKNOWN = "unknown"


class AuditOutcome(str, Enum):
    """Normalized outcome for a cloud API audit record."""

    SUCCESS = "success"
    DENIED = "denied"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class CloudPrincipal:
    """Normalized identity derived from a cloud audit userIdentity object."""

    kind: PrincipalKind
    account_id: str
    identifier: str
    arn: str
    mfa_authenticated: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize the principal to a JSON-compatible dictionary."""
        return {
            "kind": self.kind.value,
            "account_id": self.account_id,
            "identifier": self.identifier,
            "arn": self.arn,
            "mfa_authenticated": self.mfa_authenticated,
        }


@dataclass(frozen=True, slots=True)
class CloudAuditEvent:
    """Normalized representation of a single CloudTrail-style audit event."""

    event_id: str
    event_time: datetime
    event_source: str
    event_name: str
    region: str
    source_ip: str
    user_agent: str
    principal: CloudPrincipal
    outcome: AuditOutcome
    error_code: str | None = None
    error_message: str | None = None
    read_only: bool = True
    resources: tuple[str, ...] = ()
    request_keys: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the event to a JSON-compatible dictionary."""
        return {
            "event_id": self.event_id,
            "event_time": self.event_time.isoformat(),
            "event_source": self.event_source,
            "event_name": self.event_name,
            "region": self.region,
            "source_ip": self.source_ip,
            "user_agent": self.user_agent,
            "principal": self.principal.to_dict(),
            "outcome": self.outcome.value,
            "error_code": self.error_code,
            "error_message": self.error_message,
            "read_only": self.read_only,
            "resources": list(self.resources),
            "request_keys": list(self.request_keys),
        }


@dataclass(slots=True)
class ParseBatchResult:
    """Result container returned when parsing a batch of cloud audit records."""

    events: list[CloudAuditEvent] = field(default_factory=list)
    errors: list[tuple[int, str]] = field(default_factory=list)

    @property
    def success_count(self) -> int:
        """Return the number of successfully parsed events."""
        return len(self.events)

    @property
    def failure_count(self) -> int:
        """Return the number of records that failed validation."""
        return len(self.errors)

    def summarize_by_outcome(self) -> dict[str, int]:
        """Count parsed events grouped by normalized audit outcome."""
        counts: dict[str, int] = {outcome.value: 0 for outcome in AuditOutcome}
        for event in self.events:
            counts[event.outcome.value] += 1
        return counts


_DENIED_ERROR_CODES = frozenset(
    {
        "AccessDenied",
        "Client.UnauthorizedOperation",
        "UnauthorizedAccess",
        "Forbidden",
        "ExpiredToken",
        "InvalidClientTokenId",
    }
)

_PRINCIPAL_MAP: dict[str, PrincipalKind] = {
    "Root": PrincipalKind.ROOT,
    "IAMUser": PrincipalKind.IAM_USER,
    "AssumedRole": PrincipalKind.ASSUMED_ROLE,
    "FederatedUser": PrincipalKind.FEDERATED,
    "AWSService": PrincipalKind.SERVICE,
}


def parse_iso_timestamp(raw: str) -> datetime:
    """Parse an ISO-8601 timestamp string and normalize it to UTC."""
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = f"{cleaned[:-1]}+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _extract_principal(identity: Mapping[str, Any]) -> CloudPrincipal:
    raw_type = str(identity.get("type", "")).strip()
    kind = _PRINCIPAL_MAP.get(raw_type, PrincipalKind.UNKNOWN)
    account_id = str(identity.get("accountId", "")).strip()
    arn = str(identity.get("arn", "")).strip()
    identifier = str(
        identity.get("userName")
        or identity.get("principalId")
        or identity.get("invokedBy")
        or arn
        or "unknown"
    ).strip()
    session_ctx = identity.get("sessionContext")
    mfa = False
    if isinstance(session_ctx, Mapping):
        attrs = session_ctx.get("attributes")
        if isinstance(attrs, Mapping):
            mfa = str(attrs.get("mfaAuthenticated", "")).lower() == "true"
    return CloudPrincipal(
        kind=kind,
        account_id=account_id,
        identifier=identifier,
        arn=arn,
        mfa_authenticated=mfa,
    )


def _classify_outcome(error_code: str | None) -> AuditOutcome:
    if not error_code:
        return AuditOutcome.SUCCESS
    if error_code in _DENIED_ERROR_CODES or "AccessDenied" in error_code:
        return AuditOutcome.DENIED
    return AuditOutcome.ERROR


def _extract_resources(raw_resources: Any) -> tuple[str, ...]:
    if not isinstance(raw_resources, Sequence) or isinstance(raw_resources, (str, bytes)):
        return ()
    extracted: list[str] = []
    for item in raw_resources:
        if isinstance(item, Mapping):
            arn = item.get("ARN") or item.get("arn") or item.get("name")
            if arn:
                extracted.append(str(arn))
    return tuple(extracted)


def parse_cloud_audit_record(record: Mapping[str, Any]) -> CloudAuditEvent:
    """Validate and normalize a single CloudTrail-style JSON record."""
    if not isinstance(record, Mapping):
        raise ValueError("Audit record must be a mapping")

    event_time_raw = record.get("eventTime")
    event_name = str(record.get("eventName", "")).strip()
    event_source = str(record.get("eventSource", "")).strip()
    if not event_time_raw or not event_name or not event_source:
        raise ValueError("Missing required fields: eventTime, eventName, or eventSource")

    event_time = parse_iso_timestamp(str(event_time_raw))
    event_id = str(record.get("eventID") or record.get("requestID") or f"{event_source}:{event_name}:{event_time.timestamp()}")
    region = str(record.get("awsRegion", "global")).strip() or "global"
    source_ip = str(record.get("sourceIPAddress", "")).strip()
    user_agent = str(record.get("userAgent", "")).strip()

    raw_identity = record.get("userIdentity")
    principal = _extract_principal(raw_identity if isinstance(raw_identity, Mapping) else {})

    raw_error_code = record.get("errorCode")
    error_code = str(raw_error_code).strip() if raw_error_code else None
    raw_error_msg = record.get("errorMessage")
    error_message = str(raw_error_msg).strip() if raw_error_msg else None

    read_only_raw = record.get("readOnly")
    read_only = bool(read_only_raw) if isinstance(read_only_raw, bool) else event_name.startswith(("Get", "List", "Describe", "Head"))

    request_params = record.get("requestParameters")
    request_keys = tuple(sorted(str(k) for k in request_params.keys())) if isinstance(request_params, Mapping) else ()

    return CloudAuditEvent(
        event_id=event_id,
        event_time=event_time,
        event_source=event_source,
        event_name=event_name,
        region=region,
        source_ip=source_ip,
        user_agent=user_agent,
        principal=principal,
        outcome=_classify_outcome(error_code),
        error_code=error_code,
        error_message=error_message,
        read_only=read_only,
        resources=_extract_resources(record.get("resources")),
        request_keys=request_keys,
    )


def parse_cloud_audit_payload(payload: str | bytes | Mapping[str, Any]) -> ParseBatchResult:
    """Parse a JSON envelope containing a Records list or a single audit record."""
    if isinstance(payload, (str, bytes)):
        decoded = json.loads(payload)
    else:
        decoded = payload

    if not isinstance(decoded, Mapping):
        raise ValueError("Cloud audit payload must be a JSON object")

    raw_records = decoded.get("Records")
    records: Sequence[Any] = raw_records if isinstance(raw_records, list) else [decoded]

    result = ParseBatchResult()
    for idx, record in enumerate(records):
        try:
            result.events.append(parse_cloud_audit_record(record))
        except (ValueError, TypeError) as exc:
            result.errors.append((idx, str(exc)))
    return result
