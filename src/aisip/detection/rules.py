"""Declarative signature rule engine for normalized security events."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import re
from typing import Any, Callable, Mapping, Sequence

from aisip.detection.base import (
    DetectionContext,
    SecurityEvent,
    Severity,
    Signal,
    make_signal_id,
)


class Operator(str, Enum):
    """Supported predicate operators for declarative signature rules."""

    EQ = "eq"
    NE = "ne"
    IN = "in"
    NOT_IN = "not_in"
    CONTAINS = "contains"
    ICONTAINS = "icontains"
    STARTSWITH = "startswith"
    ENDSWITH = "endswith"
    REGEX = "regex"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    EXISTS = "exists"


class LogicalMode(str, Enum):
    """Boolean combinator applied across rule conditions."""

    ALL = "all"
    ANY = "any"


def resolve_field(event: SecurityEvent, path: str) -> tuple[bool, Any]:
    """Resolve a dotted field path against a SecurityEvent."""
    if not path:
        return False, None
    parts = path.split(".")
    first = parts[0]
    if hasattr(event, first) and first != "attributes":
        current: Any = getattr(event, first)
        rest = parts[1:]
    else:
        current = event.attributes
        rest = parts

    for key in rest:
        if isinstance(current, Mapping) and key in current:
            current = current[key]
        else:
            return False, None
    return current is not None, current


@dataclass(frozen=True, slots=True)
class Condition:
    """Single field predicate inside a signature rule."""

    field_path: str
    operator: Operator
    value: Any = None
    negate: bool = False

    def __post_init__(self) -> None:
        if self.operator is Operator.REGEX and isinstance(self.value, str):
            re.compile(self.value)

    def matches(self, event: SecurityEvent) -> bool:
        """Evaluate this condition against an event."""
        exists, actual = resolve_field(event, self.field_path)
        result = self._evaluate(exists, actual)
        return not result if self.negate else result

    def _evaluate(self, exists: bool, actual: Any) -> bool:
        op = self.operator
        if op is Operator.EXISTS:
            expected_exists = True if self.value is None else bool(self.value)
            return exists is expected_exists
        if not exists:
            return False

        target = self.value
        if op is Operator.EQ:
            return actual == target
        if op is Operator.NE:
            return actual != target
        if op is Operator.IN:
            return isinstance(target, (list, tuple, set, frozenset)) and actual in target
        if op is Operator.NOT_IN:
            return isinstance(target, (list, tuple, set, frozenset)) and actual not in target
        if op is Operator.CONTAINS:
            return isinstance(actual, str) and str(target) in actual
        if op is Operator.ICONTAINS:
            return isinstance(actual, str) and str(target).lower() in actual.lower()
        if op is Operator.STARTSWITH:
            return isinstance(actual, str) and actual.startswith(str(target))
        if op is Operator.ENDSWITH:
            return isinstance(actual, str) and actual.endswith(str(target))
        if op is Operator.REGEX:
            return isinstance(actual, str) and re.search(str(target), actual) is not None
        return self._compare_numeric(actual, target, op)

    @staticmethod
    def _compare_numeric(actual: Any, target: Any, op: Operator) -> bool:
        if not isinstance(actual, (int, float)) or not isinstance(target, (int, float)):
            return False
        if isinstance(actual, bool) or isinstance(target, bool):
            return False
        if op is Operator.GT:
            return actual > target
        if op is Operator.GTE:
            return actual >= target
        if op is Operator.LT:
            return actual < target
        if op is Operator.LTE:
            return actual <= target
        return False


@dataclass(frozen=True, slots=True)
class SignatureRule:
    """Declarative rule emitting a signal when conditions match."""

    rule_id: str
    title: str
    description: str
    conditions: tuple[Condition, ...]
    severity: Severity = Severity.MEDIUM
    confidence: float = 0.75
    mode: LogicalMode = LogicalMode.ALL
    category: str = "signature"
    tactic: str | None = None
    event_types: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    enabled: bool = True

    def matches(self, event: SecurityEvent) -> bool:
        """Return True when the event satisfies this rule."""
        if not self.enabled or not self.conditions:
            return False
        if self.event_types and event.event_type not in self.event_types:
            return False
        results = (cond.matches(event) for cond in self.conditions)
        return all(results) if self.mode is LogicalMode.ALL else any(results)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SignatureRule:
        """Build a SignatureRule from a plain dictionary definition."""
        raw_conditions = data.get("conditions", [])
        conditions = tuple(
            Condition(
                field_path=str(item["field"]),
                operator=Operator(item.get("op", "eq")),
                value=item.get("value"),
                negate=bool(item.get("negate", False)),
            )
            for item in raw_conditions
        )
        return cls(
            rule_id=str(data["rule_id"]),
            title=str(data["title"]),
            description=str(data.get("description", data["title"])),
            conditions=conditions,
            severity=Severity(data.get("severity", "medium")),
            confidence=float(data.get("confidence", 0.75)),
            mode=LogicalMode(data.get("mode", "all")),
            category=str(data.get("category", "signature")),
            tactic=data.get("tactic"),
            event_types=tuple(data.get("event_types", ())),
            tags=tuple(data.get("tags", ())),
            enabled=bool(data.get("enabled", True)),
        )


class SignatureRuleEngine:
    """Detector executing declarative signature rules over telemetry streams."""

    name = "signature_rule_engine"

    def __init__(self, rules: Sequence[SignatureRule] = ()) -> None:
        self._rules: dict[str, SignatureRule] = {}
        self._hooks: list[Callable[[SignatureRule, SecurityEvent], None]] = []
        for rule in rules:
            self.add_rule(rule)

    def add_rule(self, rule: SignatureRule) -> None:
        """Register or replace a signature rule."""
        if not rule.rule_id:
            raise ValueError("rule_id must be non-empty")
        self._rules[rule.rule_id] = rule

    def remove_rule(self, rule_id: str) -> None:
        """Delete a rule by ID if present."""
        self._rules.pop(rule_id, None)

    def list_rules(self, *, enabled_only: bool = False) -> list[SignatureRule]:
        """Return rules sorted by rule_id."""
        rules = sorted(self._rules.values(), key=lambda r: r.rule_id)
        return [r for r in rules if r.enabled] if enabled_only else rules

    def on_match(self, hook: Callable[[SignatureRule, SecurityEvent], None]) -> None:
        """Attach an optional defensive callback invoked on rule matches."""
        self._hooks.append(hook)

    def load_rules(self, definitions: Sequence[Mapping[str, Any]]) -> int:
        """Load multiple rules from dictionary definitions."""
        loaded = 0
        for item in definitions:
            self.add_rule(SignatureRule.from_dict(item))
            loaded += 1
        return loaded

    def evaluate(
        self,
        events: Sequence[SecurityEvent],
        context: DetectionContext | None = None,
    ) -> list[Signal]:
        """Evaluate all enabled rules against the provided events."""
        min_sev = context.min_severity if context else Severity.INFO
        signals: list[Signal] = []
        active_rules = [r for r in self._rules.values() if r.enabled and r.severity >= min_sev]

        for event in events:
            for rule in active_rules:
                if rule.matches(event):
                    for hook in self._hooks:
                        hook(rule, event)
                    signals.append(self._to_signal(rule, event))
        return signals

    def _to_signal(self, rule: SignatureRule, event: SecurityEvent) -> Signal:
        seed = f"{rule.rule_id}:{event.event_id}"
        return Signal(
            signal_id=make_signal_id(self.name, seed),
            detector=self.name,
            title=rule.title,
            summary=rule.description,
            severity=rule.severity,
            confidence=rule.confidence,
            timestamp=event.timestamp,
            category=rule.category,
            tactic=rule.tactic,
            entity=event.entity or event.user or event.src_ip,
            event_ids=(event.event_id,),
            tags=rule.tags + (rule.rule_id,),
            evidence={"rule_id": rule.rule_id, "event_type": event.event_type},
        )
