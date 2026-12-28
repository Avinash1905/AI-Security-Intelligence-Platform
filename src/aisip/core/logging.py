"""Structured JSON/text logging with correlation IDs and secret redaction."""

from __future__ import annotations

import contextlib
import contextvars
import json
import logging
import re
import sys
import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, TextIO

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_PATTERN = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|authorization|bearer|credential|private[_-]?key|signing[_-]?key)",
    re.IGNORECASE,
)
_INLINE_SECRET_PATTERN = re.compile(
    r"((?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{8,}|"
    r"((?:password|secret|token|api[_-]?key)\s*[:=]\s*['\"]?)([^\s'\",;}{]+)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CorrelationContext:
    """Request or pipeline correlation identifiers propagated across log records."""

    correlation_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    trace_id: str | None = None
    span_id: str | None = None
    tenant_id: str | None = None
    component: str | None = None
    extra: dict[str, str] = field(default_factory=dict)

    def as_dict(self) -> dict[str, str]:
        """Return only populated correlation fields as a flat string map."""
        out: dict[str, str] = {"correlation_id": self.correlation_id}
        if self.trace_id:
            out["trace_id"] = self.trace_id
        if self.span_id:
            out["span_id"] = self.span_id
        if self.tenant_id:
            out["tenant_id"] = self.tenant_id
        if self.component:
            out["component"] = self.component
        out.update(self.extra)
        return out


_CORRELATION_VAR: contextvars.ContextVar[CorrelationContext | None] = contextvars.ContextVar(
    "aisip_correlation_context",
    default=None,
)


def get_correlation_context() -> CorrelationContext | None:
    """Return the active ``CorrelationContext`` for the current execution context."""
    return _CORRELATION_VAR.get()


def ensure_correlation_id() -> str:
    """Return the active correlation ID, generating an ephemeral one if unset."""
    ctx = _CORRELATION_VAR.get()
    return ctx.correlation_id if ctx is not None else uuid.uuid4().hex


@contextlib.contextmanager
def correlation_scope(
    correlation_id: str | None = None,
    *,
    trace_id: str | None = None,
    span_id: str | None = None,
    tenant_id: str | None = None,
    component: str | None = None,
    **extra: str,
) -> Iterator[CorrelationContext]:
    """Bind correlation metadata for the duration of a ``with`` block."""
    parent = _CORRELATION_VAR.get()
    merged_extra = dict(parent.extra) if parent else {}
    merged_extra.update({k: str(v) for k, v in extra.items()})
    ctx = CorrelationContext(
        correlation_id=correlation_id or (parent.correlation_id if parent else uuid.uuid4().hex),
        trace_id=trace_id or (parent.trace_id if parent else None),
        span_id=span_id or (parent.span_id if parent else None),
        tenant_id=tenant_id or (parent.tenant_id if parent else None),
        component=component or (parent.component if parent else None),
        extra=merged_extra,
    )
    token = _CORRELATION_VAR.set(ctx)
    try:
        yield ctx
    finally:
        _CORRELATION_VAR.reset(token)


def redact_string(text: str) -> str:
    """Mask inline credential patterns inside free-form log strings."""

    def _replace(match: re.Match[str]) -> str:
        if match.group(1):
            return f"{match.group(1)}{REDACTED}"
        return f"{match.group(2)}{REDACTED}"

    return _INLINE_SECRET_PATTERN.sub(_replace, text)


def redact_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively redact sensitive keys and inline secrets from a mapping."""
    result: dict[str, Any] = {}
    for key, value in data.items():
        if _SENSITIVE_KEY_PATTERN.search(str(key)):
            result[str(key)] = REDACTED
        elif isinstance(value, Mapping):
            result[str(key)] = redact_mapping(value)
        elif isinstance(value, list):
            result[str(key)] = [
                redact_mapping(item) if isinstance(item, Mapping) else (
                    redact_string(item) if isinstance(item, str) else item
                )
                for item in value
            ]
        elif isinstance(value, str):
            result[str(key)] = redact_string(value)
        else:
            result[str(key)] = value
    return result


class CorrelationFilter(logging.Filter):
    """Attach active correlation identifiers to every emitted ``LogRecord``."""

    def filter(self, record: logging.LogRecord) -> bool:
        ctx = _CORRELATION_VAR.get()
        record.correlation = ctx.as_dict() if ctx is not None else {}
        return True


class RedactingFilter(logging.Filter):
    """Sanitize sensitive secrets from log messages and structured ``fields``."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_string(record.msg)
        fields = getattr(record, "fields", None)
        if isinstance(fields, Mapping):
            record.fields = redact_mapping(fields)
        return True


def _utc_iso(created: float) -> str:
    return datetime.fromtimestamp(created, tz=timezone.utc).isoformat().replace("+00:00", "Z")


class JsonFormatter(logging.Formatter):
    """Format log records as single-line structured JSON objects."""

    def __init__(self, *, service_name: str = "aisip") -> None:
        super().__init__()
        self.service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": _utc_iso(record.created),
            "level": record.levelname,
            "service": self.service_name,
            "logger": record.name,
            "message": record.getMessage(),
        }
        correlation = getattr(record, "correlation", None)
        if isinstance(correlation, dict) and correlation:
            payload.update(correlation)
        fields = getattr(record, "fields", None)
        if isinstance(fields, Mapping) and fields:
            payload["fields"] = dict(fields)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, ensure_ascii=False)


class TextFormatter(logging.Formatter):
    """Format log records as compact human-readable key-value lines."""

    def __init__(self, *, service_name: str = "aisip") -> None:
        super().__init__()
        self.service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        parts = [
            _utc_iso(record.created),
            f"[{record.levelname}]",
            f"{self.service_name}:{record.name}",
            record.getMessage(),
        ]
        correlation = getattr(record, "correlation", None)
        if isinstance(correlation, dict):
            cid = correlation.get("correlation_id")
            if cid:
                parts.append(f"cid={cid[:12]}")
        fields = getattr(record, "fields", None)
        if isinstance(fields, Mapping) and fields:
            kv = " ".join(f"{k}={v!r}" for k, v in sorted(fields.items()))
            parts.append(kv)
        line = " ".join(parts)
        if record.exc_info:
            line = f"{line}\n{self.formatException(record.exc_info)}"
        return line


def configure_logging(
    *,
    level: str | int = "INFO",
    json_output: bool = True,
    redact_secrets: bool = True,
    service_name: str = "aisip",
    stream: TextIO | None = None,
    logger_name: str = "aisip",
) -> logging.Logger:
    """Configure and return the root AISIP logger with structured formatting."""
    logger = logging.getLogger(logger_name)
    logger.setLevel(level)
    logger.propagate = False

    for handler in list(logger.handlers):
        logger.removeHandler(handler)

    handler = logging.StreamHandler(stream if stream is not None else sys.stderr)
    handler.setLevel(level)
    handler.setFormatter(
        JsonFormatter(service_name=service_name)
        if json_output
        else TextFormatter(service_name=service_name)
    )
    handler.addFilter(CorrelationFilter())
    if redact_secrets:
        handler.addFilter(RedactingFilter())
    logger.addHandler(handler)
    return logger


def get_logger(name: str) -> logging.Logger:
    """Return a child logger scoped under the ``aisip`` namespace."""
    if name == "aisip" or name.startswith("aisip."):
        return logging.getLogger(name)
    return logging.getLogger(f"aisip.{name}")


def log_event(
    logger: logging.Logger,
    level: int,
    message: str,
    **fields: Any,
) -> None:
    """Emit a log message accompanied by structured key-value ``fields``."""
    logger.log(level, message, extra={"fields": fields})


__all__ = [
    "REDACTED",
    "CorrelationContext",
    "CorrelationFilter",
    "JsonFormatter",
    "RedactingFilter",
    "TextFormatter",
    "configure_logging",
    "correlation_scope",
    "ensure_correlation_id",
    "get_correlation_context",
    "get_logger",
    "log_event",
    "redact_mapping",
    "redact_string",
]
