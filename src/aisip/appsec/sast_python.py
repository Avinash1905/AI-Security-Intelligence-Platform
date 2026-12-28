"""AST-based static application security checker for Python source code."""

from __future__ import annotations

import ast
from dataclasses import dataclass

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


@dataclass(frozen=True)
class _RuleSpec:
    rule_id: str
    title: str
    description: str
    severity: Severity
    category: FindingCategory
    confidence: Confidence
    remediation: str


_CALL_RULES: dict[str, _RuleSpec] = {
    "eval": _RuleSpec(
        rule_id="PY-SAST-001",
        title="Dynamic code evaluation",
        description="Calls to eval can execute untrusted expressions.",
        severity=Severity.HIGH,
        category=FindingCategory.INJECTION,
        confidence=Confidence.HIGH,
        remediation="Use ast.literal_eval for structured literals or explicit parsers.",
    ),
    "exec": _RuleSpec(
        rule_id="PY-SAST-002",
        title="Dynamic code execution",
        description="Calls to exec execute arbitrary Python statements at runtime.",
        severity=Severity.HIGH,
        category=FindingCategory.INJECTION,
        confidence=Confidence.HIGH,
        remediation="Replace dynamic execution with explicit dispatch or configuration.",
    ),
    "pickle.loads": _RuleSpec(
        rule_id="PY-SAST-003",
        title="Unsafe pickle deserialization",
        description="Deserializing untrusted pickle data can trigger arbitrary code execution.",
        severity=Severity.HIGH,
        category=FindingCategory.INJECTION,
        confidence=Confidence.HIGH,
        remediation="Use safe data formats such as JSON with schema validation.",
    ),
    "pickle.load": _RuleSpec(
        rule_id="PY-SAST-003",
        title="Unsafe pickle deserialization",
        description="Deserializing untrusted pickle streams can trigger arbitrary code execution.",
        severity=Severity.HIGH,
        category=FindingCategory.INJECTION,
        confidence=Confidence.HIGH,
        remediation="Use safe data formats such as JSON with schema validation.",
    ),
    "hashlib.md5": _RuleSpec(
        rule_id="PY-SAST-004",
        title="Weak hash algorithm (MD5)",
        description="MD5 is vulnerable to collisions and unsuitable for security-sensitive hashing.",
        severity=Severity.MEDIUM,
        category=FindingCategory.CRYPTOGRAPHY,
        confidence=Confidence.MEDIUM,
        remediation="Use SHA-256 or a password hashing function such as scrypt or Argon2.",
    ),
    "hashlib.sha1": _RuleSpec(
        rule_id="PY-SAST-005",
        title="Weak hash algorithm (SHA-1)",
        description="SHA-1 is deprecated for collision-sensitive security uses.",
        severity=Severity.MEDIUM,
        category=FindingCategory.CRYPTOGRAPHY,
        confidence=Confidence.MEDIUM,
        remediation="Upgrade to SHA-256 or stronger digest algorithms.",
    ),
    "tempfile.mktemp": _RuleSpec(
        rule_id="PY-SAST-006",
        title="Insecure temporary file creation",
        description="mktemp introduces a race condition between name generation and file creation.",
        severity=Severity.MEDIUM,
        category=FindingCategory.CODE_QUALITY,
        confidence=Confidence.HIGH,
        remediation="Use tempfile.NamedTemporaryFile or tempfile.TemporaryDirectory.",
    ),
    "yaml.load": _RuleSpec(
        rule_id="PY-SAST-007",
        title="Potentially unsafe YAML loader",
        description="yaml.load without a safe loader may construct arbitrary Python objects.",
        severity=Severity.HIGH,
        category=FindingCategory.INJECTION,
        confidence=Confidence.MEDIUM,
        remediation="Use yaml.safe_load or explicitly pass Loader=yaml.SafeLoader.",
    ),
}


def _resolve_call_name(node: ast.AST, aliases: dict[str, str]) -> str:
    """Resolve dotted call target name while respecting simple import aliases."""
    parts: list[str] = []
    current: ast.AST | None = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        root = aliases.get(current.id, current.id)
        parts.append(root)
    else:
        return ""
    return ".".join(reversed(parts))


def _keyword_is_true(call: ast.Call, name: str) -> bool:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant):
            return kw.value.value is True
    return False


def _keyword_is_false(call: ast.Call, name: str) -> bool:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant):
            return kw.value.value is False
    return False


class _PythonASTVisitor(ast.NodeVisitor):
    """Collect defensive SAST findings across a single Python module AST."""

    def __init__(self, file_path: str, lines: list[str], scanner_name: str) -> None:
        self.file_path = file_path
        self.lines = lines
        self.scanner_name = scanner_name
        self.aliases: dict[str, str] = {}
        self.findings: list[Finding] = []

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()
        return ""

    def _add(self, spec: _RuleSpec, node: ast.AST) -> None:
        lineno = getattr(node, "lineno", 1)
        end_lineno = getattr(node, "end_lineno", lineno)
        col = getattr(node, "col_offset", None)
        self.findings.append(
            Finding(
                rule_id=spec.rule_id,
                title=spec.title,
                description=spec.description,
                severity=spec.severity,
                category=spec.category,
                confidence=spec.confidence,
                location=Location(
                    file_path=self.file_path,
                    start_line=lineno,
                    end_line=end_lineno,
                    start_column=col,
                    snippet=self._snippet(lineno),
                ),
                scanner=self.scanner_name,
                remediation=spec.remediation,
                tags=("python", "sast", "ast"),
            )
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.aliases[alias.asname or alias.name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            target = f"{module}.{alias.name}" if module else alias.name
            self.aliases[alias.asname or alias.name] = target
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _resolve_call_name(node.func, self.aliases)
        if name in _CALL_RULES:
            if name == "yaml.load" and any(kw.arg == "Loader" for kw in node.keywords):
                pass
            elif name in {"hashlib.md5", "hashlib.sha1"} and _keyword_is_false(node, "usedforsecurity"):
                pass
            else:
                self._add(_CALL_RULES[name], node)

        if name.startswith("subprocess.") and _keyword_is_true(node, "shell"):
            self._add(
                _RuleSpec(
                    rule_id="PY-SAST-008",
                    title="Subprocess invoked with shell=True",
                    description="Invoking subprocess with a shell expands metacharacters and raises injection risk.",
                    severity=Severity.HIGH,
                    category=FindingCategory.INJECTION,
                    confidence=Confidence.HIGH,
                    remediation="Pass command arguments as a sequence with shell=False.",
                ),
                node,
            )

        if name.startswith("requests.") and _keyword_is_false(node, "verify"):
            self._add(
                _RuleSpec(
                    rule_id="PY-SAST-009",
                    title="TLS certificate verification disabled",
                    description="Disabling TLS verification exposes HTTP traffic to interception.",
                    severity=Severity.HIGH,
                    category=FindingCategory.CRYPTOGRAPHY,
                    confidence=Confidence.HIGH,
                    remediation="Keep verify=True and configure a valid CA bundle if needed.",
                ),
                node,
            )

        if name == "assert" or (name == "xml.etree.ElementTree.fromstring"):
            self._add(
                _RuleSpec(
                    rule_id="PY-SAST-010",
                    title="Standard XML parser on potential untrusted input",
                    description="Standard library XML parsers may be vulnerable to entity expansion.",
                    severity=Severity.MEDIUM,
                    category=FindingCategory.CONFIGURATION,
                    confidence=Confidence.LOW,
                    remediation="Use defusedxml or strict input size and feature controls.",
                ),
                node,
            )
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
            self._add(
                _RuleSpec(
                    rule_id="PY-SAST-011",
                    title="Silent exception handler",
                    description="Swallowing exceptions silently can hide security or integrity failures.",
                    severity=Severity.LOW,
                    category=FindingCategory.CODE_QUALITY,
                    confidence=Confidence.MEDIUM,
                    remediation="Log exceptions safely or handle specific expected error types.",
                ),
                node,
            )
        self.generic_visit(node)


class PythonASTScanner(BaseScanner):
    """Run defensive AST checks against Python source files."""

    name = "python-ast-sast"
    category = FindingCategory.CODE_QUALITY

    def scan_source(self, source: str, file_path: str = "<memory>") -> list[Finding]:
        """Analyze a single Python source string and return findings."""
        tree = ast.parse(source, filename=file_path)
        visitor = _PythonASTVisitor(file_path, source.splitlines(), self.name)
        visitor.visit(tree)
        return visitor.findings

    def _run_scan(self, target: ScanTarget, result: ScanResult) -> None:
        for path_label, text in target.iter_sources(suffixes=(".py",)):
            result.scanned_files += 1
            try:
                result.findings.extend(self.scan_source(text, path_label))
            except SyntaxError as exc:
                result.errors.append(f"SyntaxError in {path_label}: {exc.msg} (line {exc.lineno})")
