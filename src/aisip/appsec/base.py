"""Core scanner protocol and normalized finding schema for AppSec modules."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Iterable, Protocol, Sequence, runtime_checkable


class Severity(str, Enum):
    """Normalized severity levels ordered from lowest to highest impact."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER[self]

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        normalized = value.strip().lower()
        for member in cls:
            if member.value == normalized:
                return member
        return cls.INFO

    def meets_threshold(self, threshold: "Severity") -> bool:
        return self.rank >= threshold.rank


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Confidence(str, Enum):
    """Confidence indicator for an automated security finding."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class FindingCategory(str, Enum):
    """High-level defensive security finding categories."""

    CODE_QUALITY = "code_quality"
    INJECTION = "injection"
    CRYPTOGRAPHY = "cryptography"
    SECRETS = "secrets"
    DEPENDENCY = "dependency"
    CONTAINER = "container"
    KUBERNETES = "kubernetes"
    CONFIGURATION = "configuration"
    SUPPLY_CHAIN = "supply_chain"
    OTHER = "other"


@dataclass(frozen=True)
class Location:
    """Source location associated with a finding."""

    file_path: str
    start_line: int = 1
    end_line: int | None = None
    start_column: int | None = None
    end_column: int | None = None
    snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "start_line": self.start_line,
            "end_line": self.end_line if self.end_line is not None else self.start_line,
            "start_column": self.start_column,
            "end_column": self.end_column,
            "snippet": self.snippet,
        }


def compute_fingerprint(
    rule_id: str,
    file_path: str,
    start_line: int,
    snippet: str = "",
) -> str:
    """Compute a deterministic SHA-256 fingerprint for finding deduplication."""
    payload = "|".join([rule_id.strip(), file_path.strip(), str(start_line), snippet.strip()])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass
class Finding:
    """Normalized representation of a single security finding."""

    rule_id: str
    title: str
    description: str
    severity: Severity
    category: FindingCategory
    location: Location
    scanner: str
    confidence: Confidence = Confidence.MEDIUM
    remediation: str = ""
    tags: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            self.fingerprint = compute_fingerprint(
                self.rule_id,
                self.location.file_path,
                self.location.start_line,
                self.location.snippet,
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "category": self.category.value,
            "scanner": self.scanner,
            "location": self.location.to_dict(),
            "remediation": self.remediation,
            "tags": list(self.tags),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        loc_data = data.get("location", {})
        location = Location(
            file_path=str(loc_data.get("file_path", "")),
            start_line=int(loc_data.get("start_line", 1)),
            end_line=loc_data.get("end_line"),
            start_column=loc_data.get("start_column"),
            end_column=loc_data.get("end_column"),
            snippet=str(loc_data.get("snippet", "")),
        )
        return cls(
            rule_id=str(data.get("rule_id", "")),
            title=str(data.get("title", "")),
            description=str(data.get("description", "")),
            severity=Severity.from_str(str(data.get("severity", "info"))),
            category=FindingCategory(data.get("category", FindingCategory.OTHER.value)),
            location=location,
            scanner=str(data.get("scanner", "unknown")),
            confidence=Confidence(data.get("confidence", Confidence.MEDIUM.value)),
            remediation=str(data.get("remediation", "")),
            tags=tuple(data.get("tags", ())),
            metadata=dict(data.get("metadata", {})),
            fingerprint=str(data.get("fingerprint", "")),
        )


@dataclass
class ScanTarget:
    """Target specification passed to an AppSec scanner."""

    root_path: Path | None = None
    files: list[Path] = field(default_factory=list)
    contents: dict[str, str] = field(default_factory=dict)
    exclude_parts: tuple[str, ...] = (".git", "__pycache__", ".venv", "node_modules")
    metadata: dict[str, Any] = field(default_factory=dict)

    def iter_sources(self, suffixes: tuple[str, ...] = ()) -> Iterable[tuple[str, str]]:
        """Yield `(path_label, text_content)` pairs from inline contents and disk paths."""
        for label, text in self.contents.items():
            if not suffixes or label.endswith(suffixes):
                yield label, text
        for path in self._collect_paths(suffixes):
            try:
                yield str(path), path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

    def _collect_paths(self, suffixes: tuple[str, ...]) -> list[Path]:
        discovered: list[Path] = []
        candidates = list(self.files)
        if self.root_path and self.root_path.exists():
            if self.root_path.is_file():
                candidates.append(self.root_path)
            else:
                candidates.extend(p for p in self.root_path.rglob("*") if p.is_file())
        for path in candidates:
            if any(part in self.exclude_parts for part in path.parts):
                continue
            if not suffixes or path.name.endswith(suffixes):
                discovered.append(path)
        return discovered


@dataclass
class ScanResult:
    """Container for findings and execution metadata produced by a scanner."""

    scanner_name: str
    findings: list[Finding] = field(default_factory=list)
    scanned_files: int = 0
    errors: list[str] = field(default_factory=list)
    duration_ms: float = 0.0

    def filter_by_severity(self, min_severity: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity.meets_threshold(min_severity)]

    def summary(self) -> dict[str, Any]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return {
            "scanner": self.scanner_name,
            "total": len(self.findings),
            "scanned_files": self.scanned_files,
            "error_count": len(self.errors),
            "duration_ms": round(self.duration_ms, 2),
            "by_severity": counts,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": list(self.errors),
        }


@runtime_checkable
class Scanner(Protocol):
    """Protocol implemented by all AppSec scanners."""

    name: str
    category: FindingCategory

    def scan(self, target: ScanTarget) -> ScanResult:
        """Analyze the target and return structured findings."""
        ...


class BaseScanner:
    """Convenience base class adding timing and deduplication around `_run_scan`."""

    name: str = "base"
    category: FindingCategory = FindingCategory.OTHER

    def scan(self, target: ScanTarget) -> ScanResult:
        start = time.perf_counter()
        result = ScanResult(scanner_name=self.name)
        try:
            self._run_scan(target, result)
        except Exception as exc:  # pragma: no cover - defensive boundary
            result.errors.append(f"{type(exc).__name__}: {exc}")
        result.findings = sort_findings(deduplicate_findings(result.findings))
        result.duration_ms = (time.perf_counter() - start) * 1000.0
        return result

    def _run_scan(self, target: ScanTarget, result: ScanResult) -> None:
        raise NotImplementedError


def deduplicate_findings(findings: Sequence[Finding]) -> list[Finding]:
    """Remove duplicate findings sharing the same fingerprint."""
    seen: set[str] = set()
    unique: list[Finding] = []
    for finding in findings:
        if finding.fingerprint not in seen:
            seen.add(finding.fingerprint)
            unique.append(finding)
    return unique


def sort_findings(findings: Sequence[Finding]) -> list[Finding]:
    """Sort findings by descending severity, file path, line number, and rule id."""
    return sorted(
        findings,
        key=lambda f: (-f.severity.rank, f.location.file_path, f.location.start_line, f.rule_id),
    )
