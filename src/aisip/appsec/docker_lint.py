"""Dockerfile parser and defensive container hardening linter."""

from __future__ import annotations

import re
from dataclasses import dataclass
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

_SENSITIVE_ENV = re.compile(r"(?i)\b(PASSWORD|SECRET|TOKEN|PRIVATE_KEY|API_KEY|ACCESS_KEY)\b")
_PIPE_TO_SHELL = re.compile(r"(?i)\b(curl|wget)\b.*\|\s*(sh|bash|zsh)\b")
_SSH_PORT = {"22"}


@dataclass(frozen=True)
class DockerInstruction:
    """Single logical Dockerfile instruction after joining line continuations."""

    command: str
    args: str
    start_line: int
    raw: str


def parse_dockerfile(content: str) -> list[DockerInstruction]:
    """Parse a Dockerfile into logical instructions preserving starting line numbers."""
    instructions: list[DockerInstruction] = []
    buffer: list[str] = []
    start_line = 0
    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not buffer:
            start_line = lineno
        if stripped.endswith("\\"):
            buffer.append(stripped[:-1].strip())
            continue
        buffer.append(stripped)
        logical = " ".join(part for part in buffer if part)
        buffer.clear()
        parts = logical.split(None, 1)
        command = parts[0].upper()
        args = parts[1] if len(parts) > 1 else ""
        instructions.append(DockerInstruction(command, args, start_line, logical))
    return instructions


def _check_from(inst: DockerInstruction, file_path: str, scanner: str) -> list[Finding]:
    findings: list[Finding] = []
    tokens = inst.args.split()
    image_ref = ""
    for token in tokens:
        if not token.startswith("--"):
            image_ref = token
            break
    if not image_ref or image_ref.lower() == "scratch":
        return findings
    if "@sha256:" not in image_ref:
        if ":" not in image_ref.split("/")[-1] or image_ref.endswith(":latest"):
            findings.append(
                Finding(
                    rule_id="DOCKER-001",
                    title="Unpinned base image tag",
                    description=f"Base image '{image_ref}' omits an explicit version tag or uses :latest.",
                    severity=Severity.MEDIUM,
                    category=FindingCategory.CONTAINER,
                    confidence=Confidence.HIGH,
                    location=Location(file_path, inst.start_line, snippet=inst.raw),
                    scanner=scanner,
                    remediation="Pin the base image to a specific immutable version or digest.",
                    tags=("docker", "supply-chain"),
                )
            )
    return findings


def _check_env_or_arg(inst: DockerInstruction, file_path: str, scanner: str) -> list[Finding]:
    if not _SENSITIVE_ENV.search(inst.args):
        return []
    return [
        Finding(
            rule_id="DOCKER-002",
            title=f"Sensitive key name in {inst.command} instruction",
            description="Passing credentials via ENV or ARG can expose them in image layers or history.",
            severity=Severity.HIGH,
            category=FindingCategory.SECRETS,
            confidence=Confidence.MEDIUM,
            location=Location(file_path, inst.start_line, snippet=f"{inst.command} <redacted>"),
            scanner=scanner,
            remediation="Mount build secrets with BuildKit secrets or inject runtime credentials via orchestrator.",
            tags=("docker", "secrets"),
        )
    ]


def _check_run(inst: DockerInstruction, file_path: str, scanner: str) -> list[Finding]:
    findings: list[Finding] = []
    if _PIPE_TO_SHELL.search(inst.args):
        findings.append(
            Finding(
                rule_id="DOCKER-003",
                title="Remote script piped directly into shell",
                description="Executing downloaded scripts without verification raises integrity risks.",
                severity=Severity.HIGH,
                category=FindingCategory.SUPPLY_CHAIN,
                confidence=Confidence.HIGH,
                location=Location(file_path, inst.start_line, snippet=inst.raw[:120]),
                scanner=scanner,
                remediation="Download artifacts, verify checksums/signatures, and then execute.",
                tags=("docker", "supply-chain"),
            )
        )
    lowered = inst.args.lower()
    if "apt-get install" in lowered and "--no-install-recommends" not in lowered:
        findings.append(
            Finding(
                rule_id="DOCKER-004",
                title="apt-get install omits --no-install-recommends",
                description="Installing extra recommended packages increases image size and attack surface.",
                severity=Severity.LOW,
                category=FindingCategory.CONTAINER,
                confidence=Confidence.HIGH,
                location=Location(file_path, inst.start_line, snippet=inst.raw[:120]),
                scanner=scanner,
                remediation="Add --no-install-recommends and clean apt lists in the same layer.",
                tags=("docker", "hardening"),
            )
        )
    if "chmod 777" in lowered:
        findings.append(
            Finding(
                rule_id="DOCKER-005",
                title="Overly permissive file mode (777)",
                description="World-writable permissions weaken container filesystem isolation.",
                severity=Severity.MEDIUM,
                category=FindingCategory.CONFIGURATION,
                confidence=Confidence.HIGH,
                location=Location(file_path, inst.start_line, snippet=inst.raw[:120]),
                scanner=scanner,
                remediation="Apply least-privilege ownership and file modes.",
                tags=("docker", "permissions"),
            )
        )
    return findings


class DockerfileLinter(BaseScanner):
    """Lint Dockerfiles against container hardening best practices."""

    name = "dockerfile-linter"
    category = FindingCategory.CONTAINER

    def lint(self, content: str, file_path: str = "Dockerfile") -> list[Finding]:
        """Analyze Dockerfile content and return hardening findings."""
        instructions = parse_dockerfile(content)
        findings: list[Finding] = []
        has_healthcheck = False
        final_user = ""

        for inst in instructions:
            if inst.command == "FROM":
                findings.extend(_check_from(inst, file_path, self.name))
                final_user = ""
            elif inst.command in {"ENV", "ARG"}:
                findings.extend(_check_env_or_arg(inst, file_path, self.name))
            elif inst.command == "ADD":
                findings.append(
                    Finding(
                        rule_id="DOCKER-006",
                        title="Prefer COPY over ADD",
                        description="ADD supports implicit archive extraction and remote URLs.",
                        severity=Severity.LOW,
                        category=FindingCategory.CONTAINER,
                        confidence=Confidence.HIGH,
                        location=Location(file_path, inst.start_line, snippet=inst.raw[:120]),
                        scanner=self.name,
                        remediation="Use COPY for local files and explicit verified downloads for remote files.",
                        tags=("docker", "hardening"),
                    )
                )
            elif inst.command == "RUN":
                findings.extend(_check_run(inst, file_path, self.name))
            elif inst.command == "USER":
                final_user = inst.args.split()[0].split(":")[0].lower() if inst.args.split() else ""
            elif inst.command == "HEALTHCHECK":
                has_healthcheck = not inst.args.strip().upper().startswith("NONE")
            elif inst.command == "EXPOSE":
                ports = {token.split("/")[0] for token in inst.args.split()}
                if ports & _SSH_PORT:
                    findings.append(
                        Finding(
                            rule_id="DOCKER-007",
                            title="SSH port exposed in container",
                            description="Running SSH inside application containers expands the network surface.",
                            severity=Severity.MEDIUM,
                            category=FindingCategory.CONTAINER,
                            confidence=Confidence.MEDIUM,
                            location=Location(file_path, inst.start_line, snippet=inst.raw),
                            scanner=self.name,
                            remediation="Remove SSH and use orchestrator exec mechanisms for diagnostics.",
                            tags=("docker", "network"),
                        )
                    )

        if instructions and final_user in {"", "root", "0"}:
            findings.append(
                Finding(
                    rule_id="DOCKER-008",
                    title="Container defaults to root user",
                    description="No non-root USER instruction is active in the final image stage.",
                    severity=Severity.HIGH,
                    category=FindingCategory.CONTAINER,
                    confidence=Confidence.HIGH,
                    location=Location(file_path, instructions[-1].start_line, snippet=f"USER {final_user or 'root'}"),
                    scanner=self.name,
                    remediation="Create an unprivileged account and switch to it with USER.",
                    tags=("docker", "least-privilege"),
                )
            )
        if instructions and not has_healthcheck:
            findings.append(
                Finding(
                    rule_id="DOCKER-009",
                    title="Missing HEALTHCHECK instruction",
                    description="No container health probe is configured in the Dockerfile.",
                    severity=Severity.INFO,
                    category=FindingCategory.CONTAINER,
                    confidence=Confidence.MEDIUM,
                    location=Location(file_path, 1, snippet="Dockerfile"),
                    scanner=self.name,
                    remediation="Define a lightweight HEALTHCHECK or orchestrator readiness/liveness probe.",
                    tags=("docker", "reliability"),
                )
            )
        return findings

    def _run_scan(self, target: ScanTarget, result: ScanResult) -> None:
        for path_label, text in target.iter_sources():
            base = Path(path_label).name.lower()
            if "dockerfile" not in base:
                continue
            result.scanned_files += 1
            result.findings.extend(self.lint(text, path_label))
