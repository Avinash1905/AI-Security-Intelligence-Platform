"""Dependency manifest parser and advisory version-range matcher (SCA)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from aisip.appsec.base import (
    BaseScanner,
    Confidence,
    Finding,
    FindingCategory,
    Location,
    ScanResult,
    ScanTarget,
    Severity,
)

_REQ_PATTERN = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9.*+-]+)?"
)
_VERSION_TOKEN = re.compile(r"\d+")


@dataclass(frozen=True)
class Dependency:
    """Single declared software dependency from a package manifest."""

    ecosystem: str
    name: str
    version_spec: str
    file_path: str
    line: int = 1

    @property
    def normalized_name(self) -> str:
        return self.name.strip().lower().replace("_", "-")

    @property
    def is_pinned(self) -> bool:
        spec = self.version_spec.strip()
        if not spec or spec in {"*", "latest"}:
            return False
        return spec.startswith("==") or (spec[0].isdigit() and not any(ch in spec for ch in "^~><"))


@dataclass(frozen=True)
class AdvisoryRecord:
    """Defensive advisory describing an affected package version range."""

    advisory_id: str
    ecosystem: str
    package_name: str
    affected_spec: str
    fixed_version: str
    severity: Severity
    summary: str
    references: tuple[str, ...] = field(default_factory=tuple)


def parse_version_tuple(version: str) -> tuple[int, ...]:
    """Extract numeric version segments for deterministic comparisons."""
    cleaned = version.strip().lstrip("vV=~<>^")
    parts = _VERSION_TOKEN.findall(cleaned.split("-")[0].split("+")[0])
    if not parts:
        return (0,)
    return tuple(int(p) for p in parts[:4])


def _compare_versions(lhs: tuple[int, ...], rhs: tuple[int, ...]) -> int:
    max_len = max(len(lhs), len(rhs))
    a = lhs + (0,) * (max_len - len(lhs))
    b = rhs + (0,) * (max_len - len(rhs))
    return (a > b) - (a < b)


def version_matches_spec(version: str, spec: str) -> bool:
    """Evaluate whether a concrete version satisfies a comma-delimited constraint."""
    raw_version = parse_version_tuple(version)
    clauses = [c.strip() for c in spec.split(",") if c.strip()]
    if not clauses:
        return False
    for clause in clauses:
        if clause == "*":
            continue
        match = re.match(r"^(==|!=|>=|<=|>|<)\s*(.+)$", clause)
        if not match:
            if _compare_versions(raw_version, parse_version_tuple(clause)) != 0:
                return False
            continue
        op, bound_text = match.groups()
        cmp_result = _compare_versions(raw_version, parse_version_tuple(bound_text))
        checks = {
            "==": cmp_result == 0,
            "!=": cmp_result != 0,
            ">=": cmp_result >= 0,
            "<=": cmp_result <= 0,
            ">": cmp_result > 0,
            "<": cmp_result < 0,
        }
        if not checks[op]:
            return False
    return True


def parse_requirements_txt(content: str, file_path: str) -> list[Dependency]:
    """Parse Python pip requirements entries into normalized Dependency records."""
    deps: list[Dependency] = []
    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        line = line.split(";", 1)[0].strip()
        match = _REQ_PATTERN.match(line)
        if not match:
            continue
        name, op, version = match.groups()
        spec = f"{op}{version}" if op and version else (version or "")
        deps.append(Dependency("pypi", name, spec, file_path, lineno))
    return deps


def parse_package_json(content: str, file_path: str) -> list[Dependency]:
    """Parse dependencies and devDependencies sections from package.json."""
    try:
        payload = json.loads(content)
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, dict):
        return []
    deps: list[Dependency] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        mapping = payload.get(section)
        if not isinstance(mapping, dict):
            continue
        for name, spec in mapping.items():
            deps.append(Dependency("npm", str(name), str(spec), file_path, 1))
    return deps


class DependencyScanner(BaseScanner):
    """Match parsed manifest dependencies against defensive advisory records."""

    name = "dependency-sca-scanner"
    category = FindingCategory.DEPENDENCY

    def __init__(
        self,
        advisories: list[AdvisoryRecord] | None = None,
        flag_unpinned: bool = True,
    ) -> None:
        self.advisories: list[AdvisoryRecord] = list(advisories or [])
        self.flag_unpinned = flag_unpinned
        self._index: dict[tuple[str, str], list[AdvisoryRecord]] = {}
        for adv in self.advisories:
            key = (adv.ecosystem.lower(), adv.package_name.lower().replace("_", "-"))
            self._index.setdefault(key, []).append(adv)

    def match_dependency(self, dep: Dependency) -> list[Finding]:
        """Return advisory and hygiene findings for a single dependency."""
        findings: list[Finding] = []
        if self.flag_unpinned and not dep.is_pinned:
            findings.append(
                Finding(
                    rule_id="SCA-PIN-001",
                    title=f"Unpinned dependency: {dep.name}",
                    description=f"Package '{dep.name}' uses loose constraint '{dep.version_spec or 'none'}'.",
                    severity=Severity.LOW,
                    category=FindingCategory.SUPPLY_CHAIN,
                    confidence=Confidence.HIGH,
                    location=Location(dep.file_path, dep.line, snippet=f"{dep.name}{dep.version_spec}"),
                    scanner=self.name,
                    remediation="Pin dependencies to exact versions and maintain lockfiles.",
                    tags=("sca", "supply-chain", dep.ecosystem),
                )
            )
        if not dep.version_spec:
            return findings
        concrete = dep.version_spec.lstrip("=~<>^")
        if not re.match(r"^\d", concrete):
            return findings
        key = (dep.ecosystem.lower(), dep.normalized_name)
        for adv in self._index.get(key, ()):
            if version_matches_spec(concrete, adv.affected_spec):
                findings.append(
                    Finding(
                        rule_id=adv.advisory_id,
                        title=f"Vulnerable dependency: {dep.name} ({concrete})",
                        description=adv.summary,
                        severity=adv.severity,
                        category=FindingCategory.DEPENDENCY,
                        confidence=Confidence.HIGH,
                        location=Location(dep.file_path, dep.line, snippet=f"{dep.name}=={concrete}"),
                        scanner=self.name,
                        remediation=f"Upgrade {dep.name} to version {adv.fixed_version} or newer.",
                        tags=("sca", dep.ecosystem, adv.advisory_id),
                        metadata={"fixed_version": adv.fixed_version, "references": list(adv.references)},
                    )
                )
        return findings

    def parse_manifest(self, path_label: str, text: str) -> list[Dependency]:
        """Dispatch parser based on manifest filename."""
        name = Path(path_label).name.lower()
        if name.startswith("requirements") and name.endswith(".txt"):
            return parse_requirements_txt(text, path_label)
        if name == "package.json":
            return parse_package_json(text, path_label)
        return []

    def _run_scan(self, target: ScanTarget, result: ScanResult) -> None:
        for path_label, text in target.iter_sources(suffixes=(".txt", ".json")):
            deps = self.parse_manifest(path_label, text)
            if not deps:
                continue
            result.scanned_files += 1
            for dep in deps:
                result.findings.extend(self.match_dependency(dep))
