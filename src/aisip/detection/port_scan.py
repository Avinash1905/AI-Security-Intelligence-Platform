"""Defensive vertical port-scan and horizontal host-sweep detector."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Sequence

from aisip.detection.base import (
    DetectionContext,
    SecurityEvent,
    Severity,
    Signal,
    make_signal_id,
)

_FLOW_EVENT_TYPES = frozenset({"network", "netflow", "connection", "firewall", "flow"})


@dataclass(frozen=True, slots=True)
class PortScanConfig:
    """Thresholds for vertical and horizontal scan detection."""

    window_seconds: int = 120
    vertical_port_threshold: int = 15
    horizontal_host_threshold: int = 12
    min_failure_ratio: float = 0.0
    allowlisted_scanners: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class _FlowRecord:
    event_id: str
    timestamp: datetime
    src_ip: str
    dst_ip: str
    dst_port: int
    rejected: bool


class PortScanDetector:
    """Detects unusual port/host fan-out in network flow telemetry."""

    name = "port_scan_detector"

    def __init__(self, config: PortScanConfig | None = None) -> None:
        self.config = config or PortScanConfig()

    def evaluate(
        self,
        events: Sequence[SecurityEvent],
        context: DetectionContext | None = None,
    ) -> list[Signal]:
        window = timedelta(
            seconds=context.window_seconds if context else self.config.window_seconds
        )
        flows = self._extract_flows(events)
        if not flows:
            return []

        flows.sort(key=lambda f: f.timestamp)
        signals: list[Signal] = []
        signals.extend(self._detect_vertical(flows, window))
        signals.extend(self._detect_horizontal(flows, window))
        return signals

    def _extract_flows(self, events: Sequence[SecurityEvent]) -> list[_FlowRecord]:
        records: list[_FlowRecord] = []
        for event in events:
            if event.event_type.lower() not in _FLOW_EVENT_TYPES:
                continue
            src_ip = event.src_ip
            dst_ip = event.dst_ip
            raw_port = event.attributes.get("dst_port")
            if not src_ip or not dst_ip or raw_port is None:
                continue
            if src_ip in self.config.allowlisted_scanners:
                continue
            try:
                dst_port = int(raw_port)
            except (TypeError, ValueError):
                continue
            if not 0 < dst_port <= 65535:
                continue
            outcome = (event.outcome or str(event.attributes.get("action", ""))).lower()
            rejected = outcome in {"drop", "dropped", "deny", "denied", "reject", "reset"}
            records.append(
                _FlowRecord(
                    event_id=event.event_id,
                    timestamp=event.timestamp,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    rejected=rejected,
                )
            )
        return records

    def _detect_vertical(
        self,
        flows: Sequence[_FlowRecord],
        window: timedelta,
    ) -> list[Signal]:
        grouped: dict[tuple[str, str], list[_FlowRecord]] = defaultdict(list)
        for flow in flows:
            grouped[(flow.src_ip, flow.dst_ip)].append(flow)

        signals: list[Signal] = []
        for (src_ip, dst_ip), records in grouped.items():
            left = 0
            for right, current in enumerate(records):
                while records[left].timestamp < current.timestamp - window:
                    left += 1
                chunk = records[left : right + 1]
                ports = {item.dst_port for item in chunk}
                if len(ports) < self.config.vertical_port_threshold:
                    continue
                rej_ratio = sum(1 for item in chunk if item.rejected) / len(chunk)
                if rej_ratio < self.config.min_failure_ratio:
                    continue
                severity = Severity.HIGH if len(ports) >= self.config.vertical_port_threshold * 3 else Severity.MEDIUM
                signals.append(
                    Signal(
                        signal_id=make_signal_id(
                            self.name, f"vertical:{src_ip}:{dst_ip}:{current.event_id}"
                        ),
                        detector=self.name,
                        title="Vertical port scan activity",
                        summary=(
                            f"Source {src_ip} probed {len(ports)} distinct ports on "
                            f"{dst_ip} within {int(window.total_seconds())}s."
                        ),
                        severity=severity,
                        confidence=min(0.95, 0.55 + 0.01 * len(ports)),
                        timestamp=current.timestamp,
                        category="network_reconnaissance",
                        tactic="discovery",
                        entity=src_ip,
                        event_ids=tuple(item.event_id for item in chunk[-25:]),
                        tags=("port_scan", "vertical_scan"),
                        evidence={
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "distinct_ports": len(ports),
                            "rejected_ratio": round(rej_ratio, 3),
                        },
                    )
                )
                break
        return signals

    def _detect_horizontal(
        self,
        flows: Sequence[_FlowRecord],
        window: timedelta,
    ) -> list[Signal]:
        grouped: dict[tuple[str, int], list[_FlowRecord]] = defaultdict(list)
        for flow in flows:
            grouped[(flow.src_ip, flow.dst_port)].append(flow)

        signals: list[Signal] = []
        for (src_ip, dst_port), records in grouped.items():
            left = 0
            for right, current in enumerate(records):
                while records[left].timestamp < current.timestamp - window:
                    left += 1
                chunk = records[left : right + 1]
                hosts = {item.dst_ip for item in chunk}
                if len(hosts) < self.config.horizontal_host_threshold:
                    continue
                rej_ratio = sum(1 for item in chunk if item.rejected) / len(chunk)
                if rej_ratio < self.config.min_failure_ratio:
                    continue
                severity = Severity.HIGH if len(hosts) >= self.config.horizontal_host_threshold * 3 else Severity.MEDIUM
                signals.append(
                    Signal(
                        signal_id=make_signal_id(
                            self.name, f"horizontal:{src_ip}:{dst_port}:{current.event_id}"
                        ),
                        detector=self.name,
                        title="Horizontal host sweep activity",
                        summary=(
                            f"Source {src_ip} contacted {len(hosts)} distinct hosts on "
                            f"port {dst_port} within {int(window.total_seconds())}s."
                        ),
                        severity=severity,
                        confidence=min(0.95, 0.55 + 0.01 * len(hosts)),
                        timestamp=current.timestamp,
                        category="network_reconnaissance",
                        tactic="discovery",
                        entity=src_ip,
                        event_ids=tuple(item.event_id for item in chunk[-25:]),
                        tags=("host_sweep", "horizontal_scan"),
                        evidence={
                            "src_ip": src_ip,
                            "dst_port": dst_port,
                            "distinct_hosts": len(hosts),
                            "rejected_ratio": round(rej_ratio, 3),
                        },
                    )
                )
                break
        return signals
