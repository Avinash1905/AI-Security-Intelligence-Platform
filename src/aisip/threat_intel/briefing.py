"""Structured threat intelligence briefing report builder."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class TlpLevel(str, Enum):
    """Traffic Light Protocol sharing classification labels."""

    CLEAR = "TLP:CLEAR"
    GREEN = "TLP:GREEN"
    AMBER = "TLP:AMBER"
    RED = "TLP:RED"


@dataclass(frozen=True, slots=True)
class BriefingFinding:
    """Single intelligence finding included inside a briefing."""

    finding_id: str
    title: str
    severity: str
    summary: str
    affected_assets: tuple[str, ...] = ()
    tactic_tags: tuple[str, ...] = ()
    confidence: float = 0.8

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-compatible dictionary."""
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "severity": self.severity.lower(),
            "summary": self.summary,
            "affected_assets": list(self.affected_assets),
            "tactic_tags": list(self.tactic_tags),
            "confidence": round(self.confidence, 3),
        }


@dataclass(frozen=True, slots=True)
class BriefingIndicator:
    """Indicator row rendered inside a briefing appendix."""

    value: str
    kind: str
    verdict: str
    source: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize indicator metadata to a dictionary."""
        return {
            "value": self.value,
            "kind": self.kind,
            "verdict": self.verdict,
            "source": self.source,
        }


@dataclass(slots=True)
class IntelligenceBriefing:
    """Assembled briefing document supporting Markdown and JSON export."""

    title: str
    author: str
    tlp: TlpLevel
    generated_at: datetime
    executive_summary: str
    findings: list[BriefingFinding] = field(default_factory=list)
    indicators: list[BriefingIndicator] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    def severity_counts(self) -> dict[str, int]:
        """Count findings grouped by normalized severity."""
        order = ("critical", "high", "medium", "low")
        counter: Counter[str] = Counter(f.severity.lower() for f in self.findings)
        return {sev: counter.get(sev, 0) for sev in order}

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete briefing to a JSON-compatible dictionary."""
        return {
            "title": self.title,
            "author": self.author,
            "tlp": self.tlp.value,
            "generated_at": self.generated_at.isoformat(),
            "executive_summary": self.executive_summary,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
            "indicators": [i.to_dict() for i in self.indicators],
            "recommendations": list(self.recommendations),
        }

    def to_json(self, *, indent: int = 2) -> str:
        """Render the briefing as formatted JSON text."""
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        """Render the briefing as a clean Markdown report."""
        counts = self.severity_counts()
        lines: list[str] = [
            f"# {self.title}",
            "",
            f"- **Classification:** {self.tlp.value}",
            f"- **Author:** {self.author}",
            f"- **Generated (UTC):** {self.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
            "",
            "## Executive Summary",
            "",
            self.executive_summary.strip(),
            "",
            "## Severity Rollup",
            "",
            "| Critical | High | Medium | Low | Total |",
            "| --- | --- | --- | --- | --- |",
            f"| {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} | {len(self.findings)} |",
            "",
        ]

        if self.findings:
            lines.extend(["## Key Findings", ""])
            for finding in self.findings:
                lines.append(f"### [{finding.severity.upper()}] {finding.finding_id}: {finding.title}")
                lines.append("")
                lines.append(finding.summary.strip())
                if finding.affected_assets:
                    lines.append(f"- **Affected Assets:** {', '.join(finding.affected_assets)}")
                if finding.tactic_tags:
                    lines.append(f"- **Tactics:** {', '.join(finding.tactic_tags)}")
                lines.append(f"- **Confidence:** {finding.confidence:.0%}")
                lines.append("")

        if self.indicators:
            lines.extend(
                [
                    "## Indicators of Compromise",
                    "",
                    "| Value | Type | Verdict | Source |",
                    "| --- | --- | --- | --- |",
                ]
            )
            for ind in self.indicators:
                lines.append(f"| `{ind.value}` | {ind.kind} | {ind.verdict} | {ind.source} |")
            lines.append("")

        if self.recommendations:
            lines.extend(["## Defensive Recommendations", ""])
            for idx, rec in enumerate(self.recommendations, start=1):
                lines.append(f"{idx}. {rec.strip()}")
            lines.append("")

        return "\n".join(lines).rstrip() + "\n"


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class BriefingBuilder:
    """Fluent builder for assembling sorted, deduplicated intelligence briefings."""

    def __init__(
        self,
        title: str,
        *,
        author: str = "AISIP Analyst",
        tlp: TlpLevel = TlpLevel.AMBER,
        generated_at: datetime | None = None,
    ) -> None:
        if not title.strip():
            raise ValueError("Briefing title cannot be empty")
        self._title = title.strip()
        self._author = author.strip() or "AISIP Analyst"
        self._tlp = tlp
        ts = generated_at if generated_at is not None else datetime.now(timezone.utc)
        self._generated_at = ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)
        self._executive_summary = ""
        self._findings: list[BriefingFinding] = []
        self._indicators: dict[tuple[str, str], BriefingIndicator] = {}
        self._recommendations: list[str] = []

    def set_summary(self, text: str) -> BriefingBuilder:
        """Set the executive summary paragraph."""
        self._executive_summary = text.strip()
        return self

    def add_finding(self, finding: BriefingFinding) -> BriefingBuilder:
        """Append a structured finding to the briefing."""
        self._findings.append(finding)
        return self

    def add_indicator(self, indicator: BriefingIndicator) -> BriefingBuilder:
        """Add an indicator, deduplicating by (value, kind)."""
        key = (indicator.value.strip().lower(), indicator.kind.strip().lower())
        self._indicators[key] = indicator
        return self

    def add_recommendation(self, text: str) -> BriefingBuilder:
        """Add a defensive action item if non-empty and not already present."""
        cleaned = text.strip()
        if cleaned and cleaned not in self._recommendations:
            self._recommendations.append(cleaned)
        return self

    def build(self) -> IntelligenceBriefing:
        """Finalize and return an IntelligenceBriefing sorted by severity."""
        sorted_findings = sorted(
            self._findings,
            key=lambda f: (_SEVERITY_RANK.get(f.severity.lower(), 4), -f.confidence, f.finding_id),
        )
        sorted_indicators = sorted(self._indicators.values(), key=lambda i: (i.kind, i.value))
        summary = self._executive_summary or f"Summary of {len(sorted_findings)} findings and {len(sorted_indicators)} indicators."
        return IntelligenceBriefing(
            title=self._title,
            author=self._author,
            tlp=self._tlp,
            generated_at=self._generated_at,
            executive_summary=summary,
            findings=sorted_findings,
            indicators=sorted_indicators,
            recommendations=list(self._recommendations),
        )
