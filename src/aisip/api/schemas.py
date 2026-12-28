"""API request/response schemas with pure-Python Pydantic fallbacks."""

from __future__ import annotations

import copy
from enum import Enum
from typing import Any, Dict, List, Optional, Type, TypeVar

try:
    from pydantic import BaseModel, ConfigDict, Field

    HAS_PYDANTIC = True
except ImportError:  # pragma: no cover - exercised in minimal envs
    HAS_PYDANTIC = False
    _T = TypeVar("_T", bound="BaseModel")

    class _FieldInfo:
        def __init__(
            self,
            default: Any = ...,
            default_factory: Any = None,
            description: str = "",
            ge: Any = None,
            le: Any = None,
            min_length: Optional[int] = None,
            max_length: Optional[int] = None,
        ) -> None:
            self.default = default
            self.default_factory = default_factory
            self.description = description
            self.ge = ge
            self.le = le
            self.min_length = min_length
            self.max_length = max_length

    def Field(  # type: ignore[misc]
        default: Any = ...,
        *,
        default_factory: Any = None,
        description: str = "",
        ge: Any = None,
        le: Any = None,
        min_length: Optional[int] = None,
        max_length: Optional[int] = None,
        **_extra: Any,
    ) -> Any:
        return _FieldInfo(
            default=default,
            default_factory=default_factory,
            description=description,
            ge=ge,
            le=le,
            min_length=min_length,
            max_length=max_length,
        )

    def ConfigDict(**kwargs: Any) -> Dict[str, Any]:  # type: ignore[misc]
        return dict(kwargs)

    class BaseModel:  # type: ignore[no-redef]
        """Minimal Pydantic-compatible fallback model for dependency-free runs."""

        model_config: Dict[str, Any] = {}

        def __init__(self, **data: Any) -> None:
            annotations: Dict[str, Any] = {}
            for cls in reversed(type(self).__mro__):
                annotations.update(getattr(cls, "__annotations__", {}))
            for field_name in annotations:
                default = getattr(type(self), field_name, ...)
                if field_name in data:
                    value = data[field_name]
                elif isinstance(default, _FieldInfo):
                    if default.default_factory is not None:
                        value = default.default_factory()
                    elif default.default is not ...:
                        value = copy.deepcopy(default.default)
                    else:
                        raise ValueError(f"Missing required field: {field_name}")
                elif default is not ...:
                    value = copy.deepcopy(default)
                else:
                    raise ValueError(f"Missing required field: {field_name}")
                if isinstance(default, _FieldInfo) and value is not None:
                    if default.ge is not None and value < default.ge:
                        raise ValueError(f"{field_name} must be >= {default.ge}")
                    if default.le is not None and value > default.le:
                        raise ValueError(f"{field_name} must be <= {default.le}")
                    if default.min_length is not None and len(value) < default.min_length:
                        raise ValueError(f"{field_name} length must be >= {default.min_length}")
                    if default.max_length is not None and len(value) > default.max_length:
                        raise ValueError(f"{field_name} length must be <= {default.max_length}")
                setattr(self, field_name, value)

        def model_dump(self, exclude_none: bool = False) -> Dict[str, Any]:
            result: Dict[str, Any] = {}
            for key, value in self.__dict__.items():
                if exclude_none and value is None:
                    continue
                result[key] = self._serialize(value)
            return result

        @classmethod
        def _serialize(cls, value: Any) -> Any:
            if isinstance(value, BaseModel):
                return value.model_dump()
            if isinstance(value, Enum):
                return value.value
            if isinstance(value, list):
                return [cls._serialize(v) for v in value]
            if isinstance(value, dict):
                return {k: cls._serialize(v) for k, v in value.items()}
            return value

        @classmethod
        def model_validate(cls: Type[_T], data: Dict[str, Any]) -> _T:
            return cls(**data)

        def __repr__(self) -> str:
            fields = ", ".join(f"{k}={v!r}" for k, v in self.__dict__.items())
            return f"{type(self).__name__}({fields})"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class IOCType(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    EMAIL = "email"


class FindingStatus(str, Enum):
    OPEN = "open"
    TRIAGED = "triaged"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    ACCEPTED_RISK = "accepted_risk"


class ControlStatus(str, Enum):
    COMPLIANT = "compliant"
    PARTIAL = "partial"
    NON_COMPLIANT = "non_compliant"
    NOT_APPLICABLE = "not_applicable"


class AlertCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    description: str = Field(default="", max_length=2000)
    severity: str = Field(default=Severity.MEDIUM.value)
    source: str = Field(default="manual", max_length=64)
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    mitre_technique: Optional[str] = None
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    tags: List[str] = Field(default_factory=list)


class AlertUpdate(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    description: Optional[str] = None
    tags: Optional[List[str]] = None
    mitre_technique: Optional[str] = None


class AlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    title: str
    description: str = ""
    severity: str
    status: str
    source: str
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    mitre_technique: Optional[str] = None
    confidence: float = 0.75
    tags: List[str] = Field(default_factory=list)
    created_at: str
    updated_at: str


class AlertListResponse(BaseModel):
    items: List[AlertResponse]
    total: int
    limit: int = 50
    offset: int = 0


class DetectionRuleCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    pattern: str = Field(..., min_length=1, max_length=500)
    severity: str = Field(default=Severity.MEDIUM.value)
    mitre_technique: Optional[str] = None
    description: str = Field(default="", max_length=1000)
    enabled: bool = True


class DetectionRuleResponse(BaseModel):
    id: str
    name: str
    pattern: str
    severity: str
    mitre_technique: Optional[str] = None
    description: str = ""
    enabled: bool = True


class EventIngestRequest(BaseModel):
    events: List[str] = Field(..., min_length=1, max_length=500)
    source: str = Field(default="syslog", max_length=64)
    format: str = Field(default="auto", description="auto, syslog, cef, leef, or json")


class EventIngestResponse(BaseModel):
    ingested: int
    parsed: int
    alerts_created: int
    alert_ids: List[str] = Field(default_factory=list)


class IOCCreate(BaseModel):
    ioc_type: str = Field(..., description="ipv4, ipv6, domain, url, md5, sha1, sha256, email")
    value: str = Field(..., min_length=2, max_length=500)
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    severity: str = Field(default=Severity.MEDIUM.value)
    source: str = Field(default="analyst", max_length=64)
    tags: List[str] = Field(default_factory=list)
    description: str = Field(default="", max_length=1000)


class IOCResponse(BaseModel):
    id: str
    ioc_type: str
    value: str
    confidence: float
    severity: str
    source: str
    tags: List[str] = Field(default_factory=list)
    description: str = ""
    first_seen: str
    last_seen: str


class IOCLookupResponse(BaseModel):
    query: str
    matched: bool
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    matches: List[IOCResponse] = Field(default_factory=list)


class AppSecFindingCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    scanner: str = Field(default="sast", max_length=64)
    severity: str = Field(default=Severity.MEDIUM.value)
    file_path: str = Field(..., min_length=1, max_length=500)
    line: Optional[int] = Field(default=None, ge=1)
    cwe: Optional[str] = None
    cvss_score: float = Field(default=5.0, ge=0.0, le=10.0)
    remediation: str = Field(default="", max_length=2000)


class AppSecFindingUpdate(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    remediation: Optional[str] = None


class AppSecFindingResponse(BaseModel):
    id: str
    title: str
    scanner: str
    severity: str
    status: str
    file_path: str
    line: Optional[int] = None
    cwe: Optional[str] = None
    cvss_score: float
    remediation: str = ""
    created_at: str


class ComplianceControlUpdate(BaseModel):
    status: str
    evidence: Optional[str] = None


class ComplianceControlResponse(BaseModel):
    control_id: str
    framework: str
    title: str
    status: str
    evidence: str = ""
    updated_at: str


class ComplianceFrameworkScorecard(BaseModel):
    framework: str
    total_controls: int
    compliant: int
    partial: int
    non_compliant: int
    score_percent: float
    controls: List[ComplianceControlResponse] = Field(default_factory=list)


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    uptime_seconds: float


class ErrorResponse(BaseModel):
    error: str
    detail: str


class EvalMetricsResponse(BaseModel):
    precision: float
    recall: float
    f1: float
    accuracy: float
    false_positive_rate: float
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int


__all__ = [
    "HAS_PYDANTIC",
    "BaseModel",
    "ConfigDict",
    "Field",
    "Severity",
    "AlertStatus",
    "IOCType",
    "FindingStatus",
    "ControlStatus",
    "AlertCreate",
    "AlertUpdate",
    "AlertResponse",
    "AlertListResponse",
    "DetectionRuleCreate",
    "DetectionRuleResponse",
    "EventIngestRequest",
    "EventIngestResponse",
    "IOCCreate",
    "IOCResponse",
    "IOCLookupResponse",
    "AppSecFindingCreate",
    "AppSecFindingUpdate",
    "AppSecFindingResponse",
    "ComplianceControlUpdate",
    "ComplianceControlResponse",
    "ComplianceFrameworkScorecard",
    "HealthResponse",
    "ErrorResponse",
    "EvalMetricsResponse",
]
