"""Brute-force and credential-stuffing authentication anomaly detector."""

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

_AUTH_EVENT_TYPES = frozenset({"auth", "authentication", "login", "ssh_login", "sso_login"})
_FAILURE_OUTCOMES = frozenset({"failure", "failed", "deny", "denied", "invalid_credentials"})
_SUCCESS_OUTCOMES = frozenset({"success", "succeeded", "allow", "allowed", "authenticated"})


@dataclass(frozen=True, slots=True)
class BruteForceConfig:
    """Thresholds controlling authentication abuse detection."""

    window_seconds: int = 300
    failure_threshold: int = 8
    stuffing_user_threshold: int = 6
    escalate_on_success: bool = True
    ignore_ips: frozenset[str] = frozenset()


@dataclass(slots=True)
class _AuthAttempt:
    event_id: str
    timestamp: datetime
    user: str
    src_ip: str
    success: bool


class BruteForceDetector:
    """Sliding-window detector for brute-force and password-stuffing bursts."""

    name = "brute_force_detector"

    def __init__(self, config: BruteForceConfig | None = None) -> None:
        self.config = config or BruteForceConfig()

    def evaluate(
        self,
        events: Sequence[SecurityEvent],
        context: DetectionContext | None = None,
    ) -> list[Signal]:
        """Inspect authentication events for concentrated failure patterns."""
        window = timedelta(
            seconds=context.window_seconds if context else self.config.window_seconds
        )
        attempts = self._extract_attempts(events)
        if not attempts:
            return []

        attempts.sort(key=lambda a: a.timestamp)
        signals: list[Signal] = []
        signals.extend(self._detect_per_pair(attempts, window))
        signals.extend(self._detect_credential_stuffing(attempts, window))
        return signals

    def _extract_attempts(self, events: Sequence[SecurityEvent]) -> list[_AuthAttempt]:
        attempts: list[_AuthAttempt] = []
        for event in events:
            if event.event_type.lower() not in _AUTH_EVENT_TYPES:
                continue
            src_ip = event.src_ip or str(event.attributes.get("client_ip", ""))
            user = event.user or str(event.attributes.get("username", ""))
            if not src_ip or src_ip in self.config.ignore_ips:
                continue
            outcome = (event.outcome or str(event.attributes.get("status", ""))).lower()
            if outcome in _FAILURE_OUTCOMES:
                success = False
            elif outcome in _SUCCESS_OUTCOMES:
                success = True
            else:
                continue
            attempts.append(
                _AuthAttempt(
                    event_id=event.event_id,
                    timestamp=event.timestamp,
                    user=user or "unknown",
                    src_ip=src_ip,
                    success=success,
                )
            )
        return attempts

    def _detect_per_pair(
        self,
        attempts: Sequence[_AuthAttempt],
        window: timedelta,
    ) -> list[Signal]:
        grouped: dict[tuple[str, str], list[_AuthAttempt]] = defaultdict(list)
        for attempt in attempts:
            grouped[(attempt.src_ip, attempt.user)].append(attempt)

        signals: list[Signal] = []
        for (src_ip, user), records in grouped.items():
            left = 0
            failures_in_window: list[_AuthAttempt] = []
            emitted_key: datetime | None = None
            for record in records:
                while records[left].timestamp < record.timestamp - window:
                    expired = records[left]
                    if not expired.success and expired in failures_in_window:
                        failures_in_window.remove(expired)
                    left += 1
                if not record.success:
                    failures_in_window.append(record)
                    if (
                        len(failures_in_window) >= self.config.failure_threshold
                        and emitted_key is None
                    ):
                        emitted_key = record.timestamp
                        signals.append(
                            self._build_pair_signal(
                                src_ip, user, failures_in_window, succeeded_after=False
                            )
                        )
                elif (
                    record.success
                    and self.config.escalate_on_success
                    and len(failures_in_window) >= self.config.failure_threshold
                ):
                    signals.append(
                        self._build_pair_signal(
                            src_ip,
                            user,
                            failures_in_window + [record],
                            succeeded_after=True,
                        )
                    )
                    failures_in_window.clear()
                    emitted_key = None
        return signals

    def _detect_credential_stuffing(
        self,
        attempts: Sequence[_AuthAttempt],
        window: timedelta,
    ) -> list[Signal]:
        by_ip: dict[str, list[_AuthAttempt]] = defaultdict(list)
        for attempt in attempts:
            if not attempt.success:
                by_ip[attempt.src_ip].append(attempt)

        signals: list[Signal] = []
        for src_ip, records in by_ip.items():
            left = 0
            for right, current in enumerate(records):
                while records[left].timestamp < current.timestamp - window:
                    left += 1
                window_slice = records[left : right + 1]
                distinct_users = {item.user for item in window_slice}
                if len(distinct_users) >= self.config.stuffing_user_threshold:
                    confidence = min(0.95, 0.55 + 0.05 * len(distinct_users))
                    signals.append(
                        Signal(
                            signal_id=make_signal_id(
                                self.name, f"stuffing:{src_ip}:{current.event_id}"
                            ),
                            detector=self.name,
                            title="Possible credential stuffing fan-out",
                            summary=(
                                f"Source {src_ip} failed authentication across "
                                f"{len(distinct_users)} distinct accounts within window."
                            ),
                            severity=Severity.HIGH,
                            confidence=confidence,
                            timestamp=current.timestamp,
                            category="authentication_abuse",
                            tactic="credential_access",
                            entity=src_ip,
                            event_ids=tuple(item.event_id for item in window_slice[-20:]),
                            tags=("credential_stuffing", "auth_anomaly"),
                            evidence={
                                "src_ip": src_ip,
                                "distinct_users": len(distinct_users),
                                "failure_count": len(window_slice),
                            },
                        )
                    )
                    break
        return signals

    def _build_pair_signal(
        self,
        src_ip: str,
        user: str,
        records: Sequence[_AuthAttempt],
        *,
        succeeded_after: bool,
    ) -> Signal:
        latest = records[-1]
        failure_count = sum(1 for r in records if not r.success)
        if succeeded_after:
            severity = Severity.CRITICAL
            title = "Successful login after repeated failures"
            confidence = 0.92
            summary = (
                f"Account '{user}' authenticated from {src_ip} after "
                f"{failure_count} failed attempts."
            )
        else:
            severity = Severity.HIGH if failure_count >= self.config.failure_threshold * 2 else Severity.MEDIUM
            title = "Repeated authentication failures detected"
            confidence = min(0.9, 0.5 + 0.04 * failure_count)
            summary = (
                f"Observed {failure_count} failed logins for account '{user}' "
                f"from {src_ip}."
            )
        return Signal(
            signal_id=make_signal_id(self.name, f"pair:{src_ip}:{user}:{latest.event_id}"),
            detector=self.name,
            title=title,
            summary=summary,
            severity=severity,
            confidence=confidence,
            timestamp=latest.timestamp,
            category="authentication_abuse",
            tactic="credential_access",
            entity=user,
            event_ids=tuple(r.event_id for r in records[-20:]),
            tags=("brute_force", "auth_anomaly") + (("post_failure_success",) if succeeded_after else ()),
            evidence={
                "src_ip": src_ip,
                "user": user,
                "failure_count": failure_count,
                "succeeded_after": succeeded_after,
            },
        )
