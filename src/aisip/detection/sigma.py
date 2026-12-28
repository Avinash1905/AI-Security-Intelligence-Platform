"""Sigma-style detection rule compiler and evaluator (pure stdlib)."""

from __future__ import annotations

from dataclasses import dataclass
import fnmatch
import re
from typing import Any, Callable, Mapping, Sequence

from aisip.detection.base import (
    DetectionContext,
    SecurityEvent,
    Severity,
    Signal,
    make_signal_id,
)
from aisip.detection.rules import resolve_field

_TOKEN_RE = re.compile(r"\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z_][A-Za-z0-9_*]*", re.IGNORECASE)
_LEVEL_MAP: dict[str, Severity] = {
    "informational": Severity.INFO,
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


class SigmaCompileError(ValueError):
    """Raised when a Sigma-style rule definition cannot be compiled."""


@dataclass(frozen=True, slots=True)
class FieldMatcher:
    """Compiled matcher for a single field key and its modifiers."""

    field_name: str
    modifiers: tuple[str, ...]
    expected: tuple[Any, ...]
    require_all: bool = False

    def matches(self, event: SecurityEvent) -> bool:
        """Evaluate expected values against the event's resolved field."""
        exists, value = resolve_field(event, self.field_name)
        if not exists:
            return False
        checks = [self._match_single(value, candidate) for candidate in self.expected]
        return all(checks) if self.require_all else any(checks)

    def _match_single(self, actual: Any, candidate: Any) -> bool:
        if "re" in self.modifiers:
            return isinstance(actual, str) and re.search(str(candidate), actual) is not None
        actual_str = str(actual)
        cand_str = str(candidate)
        if "contains" in self.modifiers:
            return cand_str.lower() in actual_str.lower()
        if "startswith" in self.modifiers:
            return actual_str.lower().startswith(cand_str.lower())
        if "endswith" in self.modifiers:
            return actual_str.lower().endswith(cand_str.lower())
        if any(ch in cand_str for ch in ("*", "?")):
            return fnmatch.fnmatchcase(actual_str.lower(), cand_str.lower())
        return actual == candidate or actual_str.lower() == cand_str.lower()


@dataclass(frozen=True, slots=True)
class SelectionBlock:
    """Compiled named selection mapping inside a Sigma-style detection block."""

    name: str
    matchers: tuple[FieldMatcher, ...]

    def matches(self, event: SecurityEvent) -> bool:
        return all(matcher.matches(event) for matcher in self.matchers)


class _ConditionParser:
    """Recursive-descent parser producing a boolean evaluator over selection results."""

    def __init__(self, tokens: list[str], selection_names: set[str]) -> None:
        self._tokens = tokens
        self._pos = 0
        self._selection_names = selection_names

    def parse(self) -> Callable[[Mapping[str, bool]], bool]:
        if not self._tokens:
            raise SigmaCompileError("condition expression must not be empty")
        expr = self._parse_or()
        if self._pos != len(self._tokens):
            raise SigmaCompileError(f"unexpected token: {self._tokens[self._pos]}")
        return expr

    def _peek(self) -> str | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _consume(self) -> str:
        tok = self._tokens[self._pos]
        self._pos += 1
        return tok

    def _parse_or(self) -> Callable[[Mapping[str, bool]], bool]:
        left = self._parse_and()
        while (tok := self._peek()) is not None and tok.lower() == "or":
            self._consume()
            right = self._parse_and()
            left = lambda env, a=left, b=right: a(env) or b(env)
        return left

    def _parse_and(self) -> Callable[[Mapping[str, bool]], bool]:
        left = self._parse_not()
        while (tok := self._peek()) is not None and tok.lower() == "and":
            self._consume()
            right = self._parse_not()
            left = lambda env, a=left, b=right: a(env) and b(env)
        return left

    def _parse_not(self) -> Callable[[Mapping[str, bool]], bool]:
        if (tok := self._peek()) is not None and tok.lower() == "not":
            self._consume()
            operand = self._parse_not()
            return lambda env, op=operand: not op(env)
        return self._parse_primary()

    def _parse_primary(self) -> Callable[[Mapping[str, bool]], bool]:
        tok = self._peek()
        if tok is None:
            raise SigmaCompileError("unexpected end of condition expression")
        if tok == "(":
            self._consume()
            expr = self._parse_or()
            if self._peek() != ")":
                raise SigmaCompileError("unclosed parenthesis in condition expression")
            self._consume()
            return expr
        ident = self._consume()
        if "*" in ident:
            matched = [name for name in self._selection_names if fnmatch.fnmatchcase(name, ident)]
            if not matched:
                raise SigmaCompileError(f"wildcard references no selections: {ident}")
            return lambda env, names=tuple(matched): any(env.get(n, False) for n in names)
        if ident not in self._selection_names:
            raise SigmaCompileError(f"unknown selection reference: {ident}")
        return lambda env, name=ident: env.get(name, False)


@dataclass(frozen=True, slots=True)
class CompiledSigmaRule:
    """Executable representation of a compiled Sigma-style rule."""

    rule_id: str
    title: str
    description: str
    severity: Severity
    selections: Mapping[str, SelectionBlock]
    condition_fn: Callable[[Mapping[str, bool]], bool]
    tactic: str | None = None
    tags: tuple[str, ...] = ()

    def matches(self, event: SecurityEvent) -> bool:
        """Evaluate the compiled rule against a normalized event."""
        results = {name: block.matches(event) for name, block in self.selections.items()}
        return self.condition_fn(results)


class SigmaCompiler:
    """Compiler translating Sigma-style rule dictionaries into matchers."""

    def compile(self, rule_def: Mapping[str, Any]) -> CompiledSigmaRule:
        """Compile a single Sigma-style dictionary."""
        title = str(rule_def.get("title", "")).strip()
        if not title:
            raise SigmaCompileError("rule must define a non-empty title")
        detection = rule_def.get("detection")
        if not isinstance(detection, Mapping):
            raise SigmaCompileError("rule must contain a detection mapping")

        condition_expr = detection.get("condition")
        if not isinstance(condition_expr, str):
            raise SigmaCompileError("detection block must include a string condition")

        selections: dict[str, SelectionBlock] = {}
        for key, body in detection.items():
            if key == "condition":
                continue
            if not isinstance(body, Mapping):
                raise SigmaCompileError(f"selection '{key}' must be a mapping")
            selections[key] = self._compile_selection(key, body)

        if not selections:
            raise SigmaCompileError("detection block must define at least one selection")

        tokens = _TOKEN_RE.findall(condition_expr)
        condition_fn = _ConditionParser(tokens, set(selections)).parse()

        level_key = str(rule_def.get("level", "medium")).lower()
        severity = _LEVEL_MAP.get(level_key, Severity.MEDIUM)
        tags = tuple(str(t) for t in rule_def.get("tags", ()))
        tactic = rule_def.get("tactic") or self._extract_parent_tactic(tags)

        return CompiledSigmaRule(
            rule_id=str(rule_def.get("id", title.lower().replace(" ", "-"))),
            title=title,
            description=str(rule_def.get("description", title)),
            severity=severity,
            selections=selections,
            condition_fn=condition_fn,
            tactic=tactic,
            tags=tags,
        )

    @staticmethod
    def _compile_selection(name: str, body: Mapping[str, Any]) -> SelectionBlock:
        matchers: list[FieldMatcher] = []
        for raw_key, raw_val in body.items():
            parts = str(raw_key).split("|")
            field_name = parts[0]
            modifiers = tuple(m.lower() for m in parts[1:])
            require_all = "all" in modifiers
            values = tuple(raw_val) if isinstance(raw_val, (list, tuple)) else (raw_val,)
            if "re" in modifiers:
                for pattern in values:
                    re.compile(str(pattern))
            matchers.append(FieldMatcher(field_name, modifiers, values, require_all))
        return SelectionBlock(name=name, matchers=tuple(matchers))

    @staticmethod
    def _extract_parent_tactic(tags: Sequence[str]) -> str | None:
        for tag in tags:
            if tag.startswith("attack.") and not tag.startswith("attack.t"):
                return tag.removeprefix("attack.")
        return None


class SigmaDetector:
    """Detector executing compiled Sigma-style rules."""

    name = "sigma_detector"

    def __init__(self, rules: Sequence[CompiledSigmaRule] = ()) -> None:
        self._rules: list[CompiledSigmaRule] = list(rules)
        self._compiler = SigmaCompiler()

    def add_definition(self, rule_def: Mapping[str, Any]) -> CompiledSigmaRule:
        """Compile and register a rule definition."""
        compiled = self._compiler.compile(rule_def)
        self._rules.append(compiled)
        return compiled

    def evaluate(
        self,
        events: Sequence[SecurityEvent],
        context: DetectionContext | None = None,
    ) -> list[Signal]:
        min_sev = context.min_severity if context else Severity.INFO
        signals: list[Signal] = []
        for event in events:
            for rule in self._rules:
                if rule.severity >= min_sev and rule.matches(event):
                    signals.append(
                        Signal(
                            signal_id=make_signal_id(self.name, f"{rule.rule_id}:{event.event_id}"),
                            detector=self.name,
                            title=rule.title,
                            summary=rule.description,
                            severity=rule.severity,
                            confidence=0.8,
                            timestamp=event.timestamp,
                            category="sigma_rule",
                            tactic=rule.tactic,
                            entity=event.entity or event.user or event.src_ip,
                            event_ids=(event.event_id,),
                            tags=rule.tags,
                            evidence={"rule_id": rule.rule_id},
                        )
                    )
        return signals
