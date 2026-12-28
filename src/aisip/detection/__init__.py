"""Defensive detection package for AI-Security-Intelligence-Platform."""

from aisip.detection.base import (
    DetectionContext,
    DetectionResult,
    Detector,
    DetectorRegistry,
    SecurityEvent,
    Severity,
    Signal,
    SignalDisposition,
    deduplicate_signals,
)

__all__ = [
    "DetectionContext",
    "DetectionResult",
    "Detector",
    "DetectorRegistry",
    "SecurityEvent",
    "Severity",
    "Signal",
    "SignalDisposition",
    "deduplicate_signals",
]
