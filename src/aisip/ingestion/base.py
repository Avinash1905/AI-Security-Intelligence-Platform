"""Core protocols, batching primitives, and pipeline orchestration for log ingestion."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol, runtime_checkable

from aisip.core.exceptions import ParseError, SourceLimitError
from aisip.core.models import SecurityEvent
from aisip.core.utils import utc_now


@dataclass(frozen=True)
class RawRecord:
    """Unparsed log record delivered by a collector."""

    payload: str
    source: str
    received_at: datetime = field(default_factory=utc_now)
    line_number: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def byte_size(self) -> int:
        return len(self.payload.encode("utf-8"))


@dataclass(frozen=True)
class IngestionErrorRecord:
    """Structured quarantine entry for a record that failed parsing or validation."""

    source: str
    error_code: str
    message: str
    raw_preview: str
    line_number: int | None = None
    occurred_at: datetime = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "error_code": self.error_code,
            "message": self.message,
            "raw_preview": self.raw_preview,
            "line_number": self.line_number,
        }


@dataclass
class IngestionStats:
    """Aggregate throughput and quality counters for an ingestion run."""

    received: int = 0
    parsed: int = 0
    emitted: int = 0
    dropped: int = 0
    failed: int = 0
    elapsed_ms: float = 0.0

    @property
    def error_rate(self) -> float:
        return self.failed / self.received if self.received > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "received": self.received,
            "parsed": self.parsed,
            "emitted": self.emitted,
            "dropped": self.dropped,
            "failed": self.failed,
            "error_rate": round(self.error_rate, 4),
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


@dataclass
class IngestionResult:
    """Output bundle containing normalized events, quarantined errors, and metrics."""

    events: list[SecurityEvent] = field(default_factory=list)
    errors: list[IngestionErrorRecord] = field(default_factory=list)
    stats: IngestionStats = field(default_factory=IngestionStats)


@runtime_checkable
class LogParser(Protocol):
    """Protocol implemented by all format-specific log parsers."""

    format_name: str

    def can_parse(self, raw: str) -> bool:
        """Return ``True`` if ``raw`` appears compatible with this parser."""
        ...

    def parse(self, raw: str, *, source: str | None = None) -> SecurityEvent:
        """Parse a single raw record into a normalized ``SecurityEvent``."""
        ...


@runtime_checkable
class LogCollector(Protocol):
    """Protocol implemented by log source collectors."""

    source_name: str

    def collect(self) -> Iterator[RawRecord]:
        """Yield incoming ``RawRecord`` entries from the underlying source."""
        ...


@runtime_checkable
class EventStage(Protocol):
    """Protocol for composable post-parse pipeline stages (dedup, skew, enrich)."""

    stage_name: str

    def process(self, event: SecurityEvent) -> SecurityEvent | None:
        """Transform ``event``, or return ``None`` to drop it from the pipeline."""
        ...


class BaseParser(ABC):
    """Abstract helper providing common defaults and validation for parsers."""

    format_name: str = "generic"

    def __init__(self, *, default_source: str | None = None, include_raw: bool = True) -> None:
        self.default_source = default_source or self.format_name
        self.include_raw = include_raw

    def _effective_source(self, source: str | None) -> str:
        return source if source else self.default_source

    def _ensure_non_empty(self, raw: str) -> str:
        cleaned = raw.strip()
        if not cleaned:
            raise ParseError("Log line is empty", format_name=self.format_name)
        return cleaned

    def can_parse(self, raw: str) -> bool:
        return bool(raw.strip())

    @abstractmethod
    def parse(self, raw: str, *, source: str | None = None) -> SecurityEvent:
        """Parse ``raw`` into a normalized ``SecurityEvent``."""

    def parse_many(self, lines: Iterable[str], *, source: str | None = None) -> list[SecurityEvent]:
        """Parse multiple lines strictly, raising on the first malformed record."""
        return [self.parse(line, source=source) for line in lines if line.strip()]


class IterableCollector:
    """In-memory ``LogCollector`` adapter wrapping any iterable of strings or records."""

    def __init__(self, source_name: str, items: Iterable[str | RawRecord]) -> None:
        self.source_name = source_name
        self._items = items

    def collect(self) -> Iterator[RawRecord]:
        for idx, item in enumerate(self._items, start=1):
            if isinstance(item, RawRecord):
                yield item
            else:
                yield RawRecord(payload=item, source=self.source_name, line_number=idx)


class BatchProcessor:
    """Chunk an incoming stream of records into fixed-size batches."""

    def __init__(self, batch_size: int = 500) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        self.batch_size = batch_size

    def iter_batches(self, records: Iterable[RawRecord]) -> Iterator[list[RawRecord]]:
        batch: list[RawRecord] = []
        for record in records:
            batch.append(record)
            if len(batch) >= self.batch_size:
                yield batch
                batch = []
        if batch:
            yield batch


class IngestionPipeline:
    """End-to-end ingestion orchestrator: size guard -> parse -> stages."""

    def __init__(
        self,
        parser: LogParser,
        *,
        stages: Sequence[EventStage] = (),
        max_event_bytes: int = 65_536,
        drop_malformed: bool = True,
    ) -> None:
        if max_event_bytes < 1:
            raise ValueError("max_event_bytes must be >= 1")
        self.parser = parser
        self.stages: list[EventStage] = list(stages)
        self.max_event_bytes = max_event_bytes
        self.drop_malformed = drop_malformed

    def add_stage(self, stage: EventStage) -> None:
        """Append a post-parse transformation or filtering stage."""
        self.stages.append(stage)

    def _quarantine(
        self,
        record: RawRecord,
        code: str,
        message: str,
    ) -> IngestionErrorRecord:
        return IngestionErrorRecord(
            source=record.source,
            error_code=code,
            message=message,
            raw_preview=record.payload[:160],
            line_number=record.line_number,
        )

    def run(self, collector: LogCollector) -> IngestionResult:
        """Execute the pipeline across all records emitted by ``collector``."""
        return self.process_records(collector.collect())

    def process_records(self, records: Iterable[RawRecord]) -> IngestionResult:
        """Process an arbitrary iterable of ``RawRecord`` entries."""
        started = time.perf_counter()
        result = IngestionResult()
        stats = result.stats

        for record in records:
            stats.received += 1
            try:
                if record.byte_size > self.max_event_bytes:
                    raise SourceLimitError(
                        f"Record size {record.byte_size} exceeds limit {self.max_event_bytes}",
                        context={"byte_size": record.byte_size, "limit": self.max_event_bytes},
                    )
                event: SecurityEvent | None = self.parser.parse(record.payload, source=record.source)
                stats.parsed += 1
            except (ParseError, SourceLimitError) as exc:
                stats.failed += 1
                result.errors.append(self._quarantine(record, exc.code, exc.message))
                if not self.drop_malformed:
                    raise
                continue
            except Exception as exc:  # pragma: no cover - defensive boundary
                stats.failed += 1
                result.errors.append(self._quarantine(record, "UNEXPECTED_PARSE_ERROR", str(exc)))
                if not self.drop_malformed:
                    raise
                continue

            for stage in self.stages:
                event = stage.process(event)
                if event is None:
                    stats.dropped += 1
                    break

            if event is not None:
                result.events.append(event)
                stats.emitted += 1

        stats.elapsed_ms = (time.perf_counter() - started) * 1000.0
        return result


__all__ = [
    "BaseParser",
    "BatchProcessor",
    "EventStage",
    "IngestionErrorRecord",
    "IngestionPipeline",
    "IngestionResult",
    "IngestionStats",
    "IterableCollector",
    "LogCollector",
    "LogParser",
    "RawRecord",
]
