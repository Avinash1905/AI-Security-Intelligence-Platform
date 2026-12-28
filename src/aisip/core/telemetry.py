"""Thread-safe in-memory metrics and context-propagated tracing spans."""

from __future__ import annotations

import contextlib
import contextvars
import math
import threading
import time
import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

LabelKey = tuple[tuple[str, str], ...]


def _label_key(labels: Mapping[str, str] | None) -> LabelKey:
    if not labels:
        return ()
    return tuple(sorted((str(k), str(v)) for k, v in labels.items()))


def _labels_dict(key: LabelKey) -> dict[str, str]:
    return dict(key)


@dataclass(frozen=True)
class HistogramSnapshot:
    """Immutable summary snapshot of observed histogram values."""

    count: int
    total: float
    minimum: float
    maximum: float
    buckets: dict[float, int]

    @property
    def mean(self) -> float:
        return self.total / self.count if self.count > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "sum": round(self.total, 6),
            "mean": round(self.mean, 6),
            "min": round(self.minimum, 6),
            "max": round(self.maximum, 6),
            "buckets": {str(b): c for b, c in self.buckets.items()},
        }


class Counter:
    """Monotonically increasing numeric counter partitioned by label sets."""

    def __init__(self, name: str, description: str = "") -> None:
        self.name = name
        self.description = description
        self._values: dict[LabelKey, float] = {}
        self._lock = threading.Lock()

    def inc(self, amount: float = 1.0, labels: Mapping[str, str] | None = None) -> float:
        if amount < 0:
            raise ValueError("Counter increment must be non-negative")
        key = _label_key(labels)
        with self._lock:
            updated = self._values.get(key, 0.0) + amount
            self._values[key] = updated
            return updated

    def get(self, labels: Mapping[str, str] | None = None) -> float:
        key = _label_key(labels)
        with self._lock:
            return self._values.get(key, 0.0)

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {"labels": _labels_dict(k), "value": v}
                for k, v in sorted(self._values.items())
            ]


class Gauge:
    """Point-in-time numeric gauge supporting increment, decrement, and assignment."""

    def __init__(self, name: str, description: str = "") -> None:
        self.name = name
        self.description = description
        self._values: dict[LabelKey, float] = {}
        self._lock = threading.Lock()

    def set(self, value: float, labels: Mapping[str, str] | None = None) -> None:
        key = _label_key(labels)
        with self._lock:
            self._values[key] = value

    def inc(self, amount: float = 1.0, labels: Mapping[str, str] | None = None) -> float:
        key = _label_key(labels)
        with self._lock:
            updated = self._values.get(key, 0.0) + amount
            self._values[key] = updated
            return updated

    def dec(self, amount: float = 1.0, labels: Mapping[str, str] | None = None) -> float:
        return self.inc(-amount, labels=labels)

    def get(self, labels: Mapping[str, str] | None = None) -> float:
        key = _label_key(labels)
        with self._lock:
            return self._values.get(key, 0.0)

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {"labels": _labels_dict(k), "value": v}
                for k, v in sorted(self._values.items())
            ]


DEFAULT_BUCKETS: tuple[float, ...] = (0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)


class _HistogramSeries:
    __slots__ = ("buckets", "count", "maximum", "minimum", "total")

    def __init__(self, boundaries: tuple[float, ...]) -> None:
        self.count = 0
        self.total = 0.0
        self.minimum = math.inf
        self.maximum = -math.inf
        self.buckets: dict[float, int] = {b: 0 for b in boundaries}

    def observe(self, value: float) -> None:
        self.count += 1
        self.total += value
        if value < self.minimum:
            self.minimum = value
        if value > self.maximum:
            self.maximum = value
        for bound in self.buckets:
            if value <= bound:
                self.buckets[bound] += 1


class Histogram:
    """Distribution tracker using cumulative upper-bound buckets."""

    def __init__(
        self,
        name: str,
        description: str = "",
        buckets: tuple[float, ...] = DEFAULT_BUCKETS,
    ) -> None:
        self.name = name
        self.description = description
        self.buckets = tuple(sorted(buckets))
        self._series: dict[LabelKey, _HistogramSeries] = {}
        self._lock = threading.Lock()

    def observe(self, value: float, labels: Mapping[str, str] | None = None) -> None:
        key = _label_key(labels)
        with self._lock:
            series = self._series.get(key)
            if series is None:
                series = _HistogramSeries(self.buckets)
                self._series[key] = series
            series.observe(value)

    def get(self, labels: Mapping[str, str] | None = None) -> HistogramSnapshot | None:
        key = _label_key(labels)
        with self._lock:
            series = self._series.get(key)
            if series is None:
                return None
            return HistogramSnapshot(
                count=series.count,
                total=series.total,
                minimum=series.minimum if series.count else 0.0,
                maximum=series.maximum if series.count else 0.0,
                buckets=dict(series.buckets),
            )

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "labels": _labels_dict(k),
                    "summary": HistogramSnapshot(
                        count=s.count,
                        total=s.total,
                        minimum=s.minimum if s.count else 0.0,
                        maximum=s.maximum if s.count else 0.0,
                        buckets=dict(s.buckets),
                    ).to_dict(),
                }
                for k, s in sorted(self._series.items())
            ]


class MetricsRegistry:
    """Registry managing counters, gauges, and histograms for a service."""

    def __init__(self) -> None:
        self._counters: dict[str, Counter] = {}
        self._gauges: dict[str, Gauge] = {}
        self._histograms: dict[str, Histogram] = {}
        self._lock = threading.Lock()

    def counter(self, name: str, description: str = "") -> Counter:
        with self._lock:
            if name not in self._counters:
                self._counters[name] = Counter(name, description)
            return self._counters[name]

    def gauge(self, name: str, description: str = "") -> Gauge:
        with self._lock:
            if name not in self._gauges:
                self._gauges[name] = Gauge(name, description)
            return self._gauges[name]

    def histogram(
        self,
        name: str,
        description: str = "",
        buckets: tuple[float, ...] = DEFAULT_BUCKETS,
    ) -> Histogram:
        with self._lock:
            if name not in self._histograms:
                self._histograms[name] = Histogram(name, description, buckets=buckets)
            return self._histograms[name]

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "counters": {name: c.snapshot() for name, c in sorted(self._counters.items())},
                "gauges": {name: g.snapshot() for name, g in sorted(self._gauges.items())},
                "histograms": {name: h.snapshot() for name, h in sorted(self._histograms.items())},
            }

    def clear(self) -> None:
        with self._lock:
            self._counters.clear()
            self._gauges.clear()
            self._histograms.clear()


@dataclass(frozen=True)
class SpanContext:
    """Immutable trace and span identifiers propagated across call boundaries."""

    trace_id: str
    span_id: str
    parent_span_id: str | None = None


@dataclass
class Span:
    """Timed unit of work inside a distributed trace."""

    name: str
    context: SpanContext
    start_ns: int = field(default_factory=time.perf_counter_ns)
    end_ns: int | None = None
    status: str = "OK"
    attributes: dict[str, Any] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)

    def set_attribute(self, key: str, value: Any) -> None:
        self.attributes[key] = value

    def add_event(self, name: str, **attributes: Any) -> None:
        self.events.append({"name": name, "timestamp_ns": time.perf_counter_ns(), "attributes": attributes})

    def record_error(self, exc: BaseException) -> None:
        self.status = "ERROR"
        self.add_event("exception", type=type(exc).__name__, message=str(exc))

    def finish(self) -> None:
        if self.end_ns is None:
            self.end_ns = time.perf_counter_ns()

    @property
    def duration_ms(self) -> float:
        end = self.end_ns if self.end_ns is not None else time.perf_counter_ns()
        return (end - self.start_ns) / 1_000_000.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "trace_id": self.context.trace_id,
            "span_id": self.context.span_id,
            "parent_span_id": self.context.parent_span_id,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 4),
            "attributes": dict(self.attributes),
            "events": list(self.events),
        }


_CURRENT_SPAN: contextvars.ContextVar[Span | None] = contextvars.ContextVar(
    "aisip_current_span",
    default=None,
)


class Tracer:
    """Lightweight in-memory tracer recording completed spans."""

    def __init__(self, service_name: str = "aisip", max_recorded: int = 10_000) -> None:
        self.service_name = service_name
        self._max_recorded = max_recorded
        self._recorded: list[Span] = []
        self._lock = threading.Lock()

    @contextlib.contextmanager
    def start_span(self, name: str, **attributes: Any) -> Iterator[Span]:
        parent = _CURRENT_SPAN.get()
        trace_id = parent.context.trace_id if parent else uuid.uuid4().hex
        parent_id = parent.context.span_id if parent else None
        span_ctx = SpanContext(
            trace_id=trace_id,
            span_id=uuid.uuid4().hex[:16],
            parent_span_id=parent_id,
        )
        active = Span(name=name, context=span_ctx, attributes={"service": self.service_name, **attributes})
        token = _CURRENT_SPAN.set(active)
        try:
            yield active
        except BaseException as exc:
            active.record_error(exc)
            raise
        finally:
            active.finish()
            _CURRENT_SPAN.reset(token)
            with self._lock:
                self._recorded.append(active)
                if len(self._recorded) > self._max_recorded:
                    del self._recorded[: len(self._recorded) - self._max_recorded]

    def current_span(self) -> Span | None:
        return _CURRENT_SPAN.get()

    def export(self) -> list[dict[str, Any]]:
        with self._lock:
            return [s.to_dict() for s in self._recorded]

    def clear(self) -> None:
        with self._lock:
            self._recorded.clear()


_DEFAULT_REGISTRY = MetricsRegistry()
_DEFAULT_TRACER = Tracer()


def get_registry() -> MetricsRegistry:
    """Return the process-wide default ``MetricsRegistry``."""
    return _DEFAULT_REGISTRY


def get_tracer() -> Tracer:
    """Return the process-wide default ``Tracer``."""
    return _DEFAULT_TRACER


@contextlib.contextmanager
def trace_span(name: str, **attributes: Any) -> Iterator[Span]:
    """Convenience context manager using the global default tracer."""
    with _DEFAULT_TRACER.start_span(name, **attributes) as active:
        yield active


__all__ = [
    "DEFAULT_BUCKETS",
    "Counter",
    "Gauge",
    "Histogram",
    "HistogramSnapshot",
    "MetricsRegistry",
    "Span",
    "SpanContext",
    "Tracer",
    "get_registry",
    "get_tracer",
    "trace_span",
]
