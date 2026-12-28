"""Executive compliance scorecard builder and multi-format exporter."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aisip.compliance.base import ComplianceSeverity, ControlStatus, FrameworkReport


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def grade_from_score(score_pct: float) -> str:
    """Convert a 0-100 compliance score into an executive letter grade."""
    if score_pct >= 93.0:
        return "A"
    if score_pct >= 85.0:
        return "B"
    if score_pct >= 75.0:
        return "C"
    if score_pct >= 60.0:
        return "D"
    return "F"


@dataclass(frozen=True)
class FrameworkSummary:
    """Compact summary row for a single compliance framework."""

    framework: str
    score_percentage: float
    grade: str
    passing: int
    partial: int
    failing: int
    manual_review: int
    not_applicable: int
    total_controls: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "framework": self.framework,
            "score_percentage": round(self.score_percentage, 2),
            "grade": self.grade,
            "passing": self.passing,
            "partial": self.partial,
            "failing": self.failing,
            "manual_review": self.manual_review,
            "not_applicable": self.not_applicable,
            "total_controls": self.total_controls,
        }


@dataclass(frozen=True)
class ExecutiveScorecard:
    """Cross-framework executive compliance posture scorecard."""

    organization: str
    overall_score: float
    overall_grade: str
    frameworks: tuple[FrameworkSummary, ...]
    top_risks: tuple[dict[str, Any], ...]
    generated_at: str = field(default_factory=_utc_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "organization": self.organization,
            "generated_at": self.generated_at,
            "overall_score": round(self.overall_score, 2),
            "overall_grade": self.overall_grade,
            "framework_count": len(self.frameworks),
            "frameworks": [fw.to_dict() for fw in self.frameworks],
            "top_risks": list(self.top_risks),
        }


def build_executive_scorecard(
    organization: str,
    reports: list[FrameworkReport] | tuple[FrameworkReport, ...],
    *,
    max_risks: int = 10,
) -> ExecutiveScorecard:
    """Aggregate one or more ``FrameworkReport`` instances into a scorecard."""
    summaries: list[FrameworkSummary] = []
    risk_rows: list[tuple[int, float, dict[str, Any]]] = []
    sev_weight = {
        ComplianceSeverity.CRITICAL: 4,
        ComplianceSeverity.HIGH: 3,
        ComplianceSeverity.MEDIUM: 2,
        ComplianceSeverity.LOW: 1,
    }

    for report in sorted(reports, key=lambda r: r.framework):
        counts = report.status_counts()
        score = report.score_percentage
        summaries.append(
            FrameworkSummary(
                framework=report.framework,
                score_percentage=score,
                grade=grade_from_score(score),
                passing=counts[ControlStatus.PASS.value],
                partial=counts[ControlStatus.PARTIAL.value],
                failing=counts[ControlStatus.FAIL.value],
                manual_review=counts[ControlStatus.MANUAL_REVIEW.value],
                not_applicable=counts[ControlStatus.NOT_APPLICABLE.value],
                total_controls=len(report.findings),
            )
        )
        for finding in report.findings:
            if finding.status in {ControlStatus.FAIL, ControlStatus.PARTIAL}:
                risk_rows.append(
                    (
                        sev_weight.get(finding.control.severity, 0),
                        1.0 - finding.score,
                        {
                            "framework": report.framework,
                            "control_id": finding.control.control_id,
                            "title": finding.control.title,
                            "severity": finding.control.severity.value,
                            "status": finding.status.value,
                            "remediation": finding.remediation or finding.control.remediation,
                        },
                    )
                )

    risk_rows.sort(key=lambda item: (item[0], item[1]), reverse=True)
    overall = (
        sum(s.score_percentage for s in summaries) / len(summaries)
        if summaries
        else 100.0
    )
    return ExecutiveScorecard(
        organization=organization,
        overall_score=overall,
        overall_grade=grade_from_score(overall),
        frameworks=tuple(summaries),
        top_risks=tuple(row[2] for row in risk_rows[:max_risks]),
    )


def export_scorecard_json(scorecard: ExecutiveScorecard) -> str:
    """Serialize an ``ExecutiveScorecard`` to formatted JSON."""
    return json.dumps(scorecard.to_dict(), indent=2, sort_keys=False)


def export_scorecard_csv(scorecard: ExecutiveScorecard) -> str:
    """Serialize per-framework compliance summary metrics as CSV."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "framework",
            "score_percentage",
            "grade",
            "passing",
            "partial",
            "failing",
            "manual_review",
            "not_applicable",
            "total_controls",
        ]
    )
    for fw in scorecard.frameworks:
        writer.writerow(
            [
                fw.framework,
                f"{fw.score_percentage:.2f}",
                fw.grade,
                fw.passing,
                fw.partial,
                fw.failing,
                fw.manual_review,
                fw.not_applicable,
                fw.total_controls,
            ]
        )
    return buffer.getvalue()


def export_scorecard_markdown(scorecard: ExecutiveScorecard) -> str:
    """Render an executive-ready Markdown compliance posture report."""
    lines: list[str] = [
        f"# Executive Compliance Scorecard — {scorecard.organization}",
        "",
        f"- **Generated:** {scorecard.generated_at}",
        f"- **Overall Score:** {scorecard.overall_score:.1f}% (**Grade {scorecard.overall_grade}**)",
        f"- **Frameworks Assessed:** {len(scorecard.frameworks)}",
        "",
        "## Framework Summary",
        "",
        "| Framework | Score | Grade | Pass | Partial | Fail | Manual | N/A | Total |",
        "|---|---:|:---:|---:|---:|---:|---:|---:|---:|",
    ]
    for fw in scorecard.frameworks:
        lines.append(
            f"| {fw.framework} | {fw.score_percentage:.1f}% | {fw.grade} | "
            f"{fw.passing} | {fw.partial} | {fw.failing} | {fw.manual_review} | "
            f"{fw.not_applicable} | {fw.total_controls} |"
        )
    lines.extend(["", "## Top Remediation Priorities", ""])
    if not scorecard.top_risks:
        lines.append("No failing or partial controls identified.")
    else:
        for idx, risk in enumerate(scorecard.top_risks, start=1):
            remediation = risk["remediation"] or "Assign control owner and remediate."
            lines.append(
                f"{idx}. **[{risk['severity'].upper()}] {risk['framework']} {risk['control_id']}** "
                f"— {risk['title']} ({risk['status']}). *Action:* {remediation}"
            )
    return "\n".join(lines) + "\n"


def write_scorecard(
    scorecard: ExecutiveScorecard,
    output_path: str | Path,
    *,
    fmt: str = "markdown",
) -> Path:
    """Write a scorecard file in ``json``, ``csv``, or ``markdown`` format."""
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    normalized = fmt.strip().lower()
    if normalized == "json":
        content = export_scorecard_json(scorecard)
    elif normalized == "csv":
        content = export_scorecard_csv(scorecard)
    elif normalized in {"md", "markdown"}:
        content = export_scorecard_markdown(scorecard)
    else:
        raise ValueError(f"Unsupported scorecard export format: {fmt!r}")
    destination.write_text(content, encoding="utf-8")
    return destination
