"""Structured JSONL log parser and streaming ingester with dotted-path mapping."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aisip.core.exceptions import ParseError
from aisip.core.models import EventCategory, SecurityEvent, Severity
from aisip.core.utils import parse_timestamp, utc_now
from aisip.ingestion.base import BaseParser, IngestionErrorRecord, IngestionResult

_SEVERITY_ALIASES: dict[str, Severity] = {
    "debug": Severity.INFO,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "notice": Severity.LOW,
    "low": Severity.LOW,
    "warn": Severity.MEDIUM,
    "warning": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "err": Severity.HIGH,
    "error": Severity.HIGH,
    "high": Severity.HIGH,
    "crit": Severity.CRITICAL,
    "critical": Severity.CRITICAL,
    "alert": Severity.CRITICAL,
    "emerg": Severity.CRITICAL,
}


def get_nested(data: Mapping[str, Any], path: str, default: Any = None) -> Any:
    """Resolve a dotted field path against a nested mapping."""
    current: Any = data
    for part in path.split("."):
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        else:
            return default
    return current


def _first_present(data: Mapping[str, Any], paths: tuple[str, ...]) -> Any:
    for path in paths:
        val = get_nested(data, path)
        if val is not None and val != "":
            return val
    return None


@dataclass(frozen=True)
class JSONLConfig:
    """Field-mapping configuration for heterogeneous JSONL log streams."""

    timestamp_fields: tuple[str, ...] = ("timestamp", "@timestamp", "ts", "time", "eventTime")
    event_type_fields: tuple[str, ...] = ("event_type", "type", "event.action", "eventName")
    severity_fields: tuple[str, ...] = ("severity", "level", "log.level", "priority")
    category_fields: tuple[str, ...] = ("category", "event.category", "eventCategory")
    message_fields: tuple[str, ...] = ("message", "msg", "log", "description")
    src_ip_fields: tuple[str, ...] = ("src_ip", "source.ip", "sourceIPAddress", "client_ip")
    src_port_fields: tuple[str, ...] = ("src_port", "source.port", "client_port")
    dst_ip_fields: tuple[str, ...] = ("dst_ip", "destination.ip", "dest_ip", "server_ip")
    dst_port_fields: tuple[str, ...] = ("dst_port", "destination.port", "dest_port", "server_port")
    protocol_fields: tuple[str, ...] = ("protocol", "network.transport", "proto")
    user_fields: tuple[str, ...] = ("user", "user.name", "username", "actor")
    host_fields: tuple[str, ...] = ("host", "host.name", "hostname")
    action_fields: tuple[str, ...] = ("action", "event.action")
    outcome_fields: tuple[str, ...] = ("outcome", "event.outcome", "result", "status")
    required_fields: tuple[str, ...] = field(default_factory=tuple)
    default_event_type: str = "jsonl.event"
    default_category: EventCategory = EventCategory.OTHER


def _coerce_severity(value: Any) -> Severity:
    if isinstance(value, Severity):
        return value
    if value is None:
        return Severity.INFO
    text = str(value).strip().lower()
    if text in _SEVERITY_ALIASES:
        return _SEVERITY_ALIASES[text]
    if text.isdigit():
        num = int(text)
        if num <= 2:
            return Severity.INFO
        if num <= 4:
            return Severity.LOW
        if num <= 6:
            return Severity.MEDIUM
        if num <= 8:
            return Severity.HIGH
        return Severity.CRITICAL
    return Severity.INFO


def _coerce_category(value: Any, fallback: EventCategory) -> EventCategory:
    if isinstance(value, EventCategory):
        return value
    if value is None:
        return fallback
    normalized = str(value).strip().lower()
    for cat in EventCategory:
        if cat.value == normalized:
            return cat
    return fallback


def _coerce_port(value: Any) -> int | None:
    if value is None:
        return None
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


class JSONLParser(BaseParser):
    """Parser decoding individual JSON object lines into ``SecurityEvent`` instances."""

    format_name = "jsonl"

    def __init__(
        self,
        config: JSONLConfig | None = None,
        *,
        default_source: str = "jsonl",
        include_raw: bool = True,
    ) -> None:
        super().__init__(default_source=default_source, include_raw=include_raw)
        self.config = config if config is not None else JSONLConfig()

    def can_parse(self, raw: str) -> bool:
        stripped = raw.strip()
        return stripped.startswith("{") and stripped.endswith("}")

    def parse(self, raw: str, *, source: str | None = None) -> SecurityEvent:
        line = self._ensure_non_empty(raw)
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ParseError(
                f"Invalid JSON line: {exc.msg}",
                format_name=self.format_name,
                raw_preview=line,
                cause=exc,
            ) from exc

        if not isinstance(obj, dict):
            raise ParseError(
                f"Expected JSON object per line, got {type(obj).__name__}",
                format_name=self.format_name,
                raw_preview=line,
            )

        for req in self.config.required_fields:
            if get_nested(obj, req) is None:
                raise ParseError(
                    f"Missing required field {req!r}",
                    format_name=self.format_name,
                    raw_preview=line,
                )

        ts_raw = _first_present(obj, self.config.timestamp_fields)
        try:
            timestamp = parse_timestamp(ts_raw) if ts_raw is not None else utc_now()
        except ValueError as exc:
            raise ParseError(
                f"Invalid timestamp value: {ts_raw!r}",
                format_name=self.format_name,
                raw_preview=line,
                cause=exc,
            ) from exc

        cfg = self.config
        tags_raw = obj.get("tags")
        tags = ["jsonl"]
        if isinstance(tags_raw, list):
            tags.extend(str(t).strip().lower() for t in tags_raw if str(t).strip())

        src_val = obj.get("source")
        effective_source = source or (src_val if isinstance(src_val, str) and src_val.strip() else self.default_source)

        return SecurityEvent(
            source=effective_source,
            event_type=str(_first_present(obj, cfg.event_type_fields) or cfg.default_event_type),
            timestamp=timestamp,
            category=_coerce_category(_first_present(obj, cfg.category_fields), cfg.default_category),
            severity=_coerce_severity(_first_present(obj, cfg.severity_fields)),
            message=str(_first_present(obj, cfg.message_fields) or ""),
            src_ip=(str(v) if (v := _first_present(obj, cfg.src_ip_fields)) is not None else None),
            src_port=_coerce_port(_first_present(obj, cfg.src_port_fields)),
            dst_ip=(str(v) if (v := _first_present(obj, cfg.dst_ip_fields)) is not None else None),
            dst_port=_coerce_port(_first_present(obj, cfg.dst_port_fields)),
            protocol=(str(v) if (v := _first_present(obj, cfg.protocol_fields)) is not None else None),
            user=(str(v) if (v := _first_present(obj, cfg.user_fields)) is not None else None),
            host=(str(v) if (v := _first_present(obj, cfg.host_fields)) is not None else None),
            action=(str(v) if (v := _first_present(obj, cfg.action_fields)) is not None else None),
            outcome=(str(v) if (v := _first_present(obj, cfg.outcome_fields)) is not None else None),
            tags=list(dict.fromkeys(tags)),
            metadata={"fields": obj},
            raw=raw if self.include_raw else None,
        )


class JSONLStreamIngester:
    """Streaming JSONL reader producing normalized events and quarantined errors."""

    def __init__(
        self,
        parser: JSONLParser | None = None,
        *,
        skip_blank_lines: bool = True,
        max_line_bytes: int = 131_072,
    ) -> None:
        self.parser = parser if parser is not None else JSONLParser()
        self.skip_blank_lines = skip_blank_lines
        self.max_line_bytes = max_line_bytes

    def ingest_lines(self, lines: Iterable[str], *, source: str | None = None) -> IngestionResult:
        result = IngestionResult()
        eff_source = source or self.parser.default_source
        for line_no, raw_line in enumerate(lines, start=1):
            if self.skip_blank_lines and not raw_line.strip():
                continue
            result.stats.received += 1
            if len(raw_line.encode("utf-8")) > self.max_line_bytes:
                result.stats.failed += 1
                result.errors.append(
                    IngestionErrorRecord(
                        source=eff_source,
                        error_code="SOURCE_LIMIT_EXCEEDED",
                        message=f"JSONL line exceeds {self.max_line_bytes} bytes",
                        raw_preview=raw_line[:160],
                        line_number=line_no,
                    )
                )
                continue
            try:
                event = self.parser.parse(raw_line, source=eff_source)
            except ParseError as exc:
                result.stats.failed += 1
                result.errors.append(
                    IngestionErrorRecord(
                        source=eff_source,
                        error_code=exc.code,
                        message=exc.message,
                        raw_preview=raw_line[:160],
                        line_number=line_no,
                    )
                )
                continue
            result.stats.parsed += 1
            result.stats.emitted += 1
            result.events.append(event)
        return result

    def ingest_file(self, path: str | Path, *, source: str | None = None) -> IngestionResult:
        file_path = Path(path)
        with file_path.open("r", encoding="utf-8") as handle:
            return self.ingest_lines(handle, source=source or file_path.stem)


__all__ = [
    "JSONLConfig",
    "JSONLParser",
    "JSONLStreamIngester",
    "get_nested",
]
