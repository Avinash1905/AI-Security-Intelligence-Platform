"""Secret and high-entropy token scanner with safe output redaction."""

from __future__ import annotations

import math
import re
from collections import Counter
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
class SecretPattern:
    """Compiled signature definition for detecting potential hardcoded secrets."""

    rule_id: str
    title: str
    pattern: re.Pattern[str]
    severity: Severity
    confidence: Confidence
    min_entropy: float = 0.0


DEFAULT_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        rule_id="SEC-001",
        title="Cloud access key identifier",
        pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        min_entropy=3.0,
    ),
    SecretPattern(
        rule_id="SEC-002",
        title="Private key material header",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
    ),
    SecretPattern(
        rule_id="SEC-003",
        title="Repository personal access token",
        pattern=re.compile(r"\b(?:ghp|gho|ghs|ghr)_[A-Za-z0-9]{30,}\b"),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        min_entropy=3.5,
    ),
    SecretPattern(
        rule_id="SEC-004",
        title="Chat platform bot or user token",
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        min_entropy=3.2,
    ),
    SecretPattern(
        rule_id="SEC-005",
        title="Generic API key assignment",
        pattern=re.compile(
            r"""(?i)\b(?:api_key|apikey|secret_key|access_token|auth_token)\b\s*[:=]\s*["']([^"'\s]{16,})["']"""
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        min_entropy=3.3,
    ),
    SecretPattern(
        rule_id="SEC-006",
        title="Bearer token literal",
        pattern=re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._\-]{24,})"),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        min_entropy=3.5,
    ),
)

_HIGH_ENTROPY_CANDIDATE = re.compile(r"""["']([A-Za-z0-9+/=_\-]{24,128})["']""")
_PLACEHOLDER_MARKERS = ("example", "placeholder", "changeme", "dummy", "sample", "xxxx", "<your")
_ALLOWLIST_COMMENT = "aisip:allow-secret"
_SCANNABLE_SUFFIXES = (
    ".py",
    ".env",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".txt",
    ".sh",
    ".js",
    ".ts",
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def redact_secret(value: str, visible_prefix: int = 3, visible_suffix: int = 2) -> str:
    """Mask a detected secret string so logs and reports never expose raw values."""
    cleaned = value.strip()
    if len(cleaned) <= visible_prefix + visible_suffix + 2:
        return "***"
    return f"{cleaned[:visible_prefix]}...{cleaned[-visible_suffix:]}"


def _looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True
    return len(set(lowered)) <= 4


def _classify_charset(value: str) -> str:
    has_lower = any(c.islower() for c in value)
    has_upper = any(c.isupper() for c in value)
    has_digit = any(c.isdigit() for c in value)
    has_symbol = any(not c.isalnum() for c in value)
    score = sum([has_lower, has_upper, has_digit, has_symbol])
    if score >= 3:
        return "mixed"
    return "simple"


class SecretScanner(BaseScanner):
    """Detect hardcoded credentials using signatures and entropy thresholds."""

    name = "secret-entropy-scanner"
    category = FindingCategory.SECRETS

    def __init__(
        self,
        patterns: tuple[SecretPattern, ...] = DEFAULT_PATTERNS,
        entropy_threshold: float = 4.2,
        min_candidate_length: int = 24,
        enable_entropy_fallback: bool = True,
    ) -> None:
        self.patterns = patterns
        self.entropy_threshold = entropy_threshold
        self.min_candidate_length = min_candidate_length
        self.enable_entropy_fallback = enable_entropy_fallback

    def scan_text(self, text: str, file_path: str = "<memory>") -> list[Finding]:
        """Scan text line-by-line and return redacted secret findings."""
        findings: list[Finding] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _ALLOWLIST_COMMENT in line:
                continue
            matched_spans: list[tuple[int, int]] = []
            for spec in self.patterns:
                for match in spec.pattern.finditer(line):
                    secret_value = match.group(1) if match.lastindex else match.group(0)
                    if _looks_like_placeholder(secret_value):
                        continue
                    entropy = shannon_entropy(secret_value)
                    if entropy < spec.min_entropy:
                        continue
                    matched_spans.append(match.span())
                    findings.append(
                        Finding(
                            rule_id=spec.rule_id,
                            title=spec.title,
                            description=f"Potential credential detected (entropy={entropy:.2f}).",
                            severity=spec.severity,
                            category=FindingCategory.SECRETS,
                            confidence=spec.confidence,
                            location=Location(
                                file_path=file_path,
                                start_line=lineno,
                                start_column=match.start(),
                                end_column=match.end(),
                                snippet=redact_secret(secret_value),
                            ),
                            scanner=self.name,
                            remediation="Remove hardcoded values and load secrets from a managed vault.",
                            tags=("secrets", "credentials"),
                            metadata={"entropy": round(entropy, 3), "length": len(secret_value)},
                        )
                    )
            if self.enable_entropy_fallback:
                findings.extend(self._scan_entropy_line(line, lineno, file_path, matched_spans))
        return findings

    def _scan_entropy_line(
        self,
        line: str,
        lineno: int,
        file_path: str,
        matched_spans: list[tuple[int, int]],
    ) -> list[Finding]:
        results: list[Finding] = []
        for match in _HIGH_ENTROPY_CANDIDATE.finditer(line):
            span = match.span()
            if any(span[0] < m_end and span[1] > m_start for m_start, m_end in matched_spans):
                continue
            candidate = match.group(1)
            if len(candidate) < self.min_candidate_length:
                continue
            if _looks_like_placeholder(candidate) or _classify_charset(candidate) != "mixed":
                continue
            entropy = shannon_entropy(candidate)
            if entropy < self.entropy_threshold:
                continue
            results.append(
                Finding(
                    rule_id="SEC-ENT-001",
                    title="High-entropy literal string",
                    description=f"Quoted literal exceeds entropy threshold ({entropy:.2f}).",
                    severity=Severity.LOW,
                    category=FindingCategory.SECRETS,
                    confidence=Confidence.LOW,
                    location=Location(
                        file_path=file_path,
                        start_line=lineno,
                        start_column=match.start(1),
                        end_column=match.end(1),
                        snippet=redact_secret(candidate),
                    ),
                    scanner=self.name,
                    remediation="Verify whether this value is sensitive and externalize if so.",
                    tags=("secrets", "entropy"),
                    metadata={"entropy": round(entropy, 3), "length": len(candidate)},
                )
            )
        return results

    def _run_scan(self, target: ScanTarget, result: ScanResult) -> None:
        for path_label, text in target.iter_sources(suffixes=_SCANNABLE_SUFFIXES):
            result.scanned_files += 1
            result.findings.extend(self.scan_text(text, path_label))
