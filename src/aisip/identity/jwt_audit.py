"""Defensive JWT configuration auditing and HMAC verification checks."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import Any, Sequence

from aisip.identity.base import IdentityAuditResult, RiskSignal

DEFAULT_ALLOWED_ALGORITHMS: frozenset[str] = frozenset({"HS256", "HS384", "HS512", "RS256", "ES256"})
WEAK_OR_UNSAFE_ALGORITHMS: frozenset[str] = frozenset({"none", "NONE", "None", "HS1"})


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def compute_hmac_signature(signing_input: str, secret: bytes, algorithm: str = "HS256") -> str:
    """Compute a base64url HMAC signature for a JWT signing input."""
    digest_map = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
    if algorithm not in digest_map:
        raise ValueError(f"Unsupported HMAC algorithm: {algorithm!r}")
    mac = hmac.new(secret, signing_input.encode("ascii"), digest_map[algorithm]).digest()
    return _b64url_encode(mac)


def verify_hmac_token(
    token: str,
    secret: bytes,
    allowed_algorithms: frozenset[str] = frozenset({"HS256", "HS384", "HS512"}),
) -> bool:
    """Verify an HMAC-signed token using constant-time digest comparison."""
    parts = token.split(".")
    if len(parts) != 3:
        return False
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
    except (ValueError, json.JSONDecodeError):
        return False
    alg = str(header.get("alg", ""))
    if alg not in allowed_algorithms or alg in WEAK_OR_UNSAFE_ALGORITHMS:
        return False
    if len(secret) < 32:
        return False
    expected = compute_hmac_signature(f"{header_b64}.{payload_b64}", secret, algorithm=alg)
    return hmac.compare_digest(expected, sig_b64)


@dataclass(frozen=True)
class JWTAuditPolicy:
    """Defensive policy constraints for validating JWT configuration and claims."""

    allowed_algorithms: frozenset[str] = DEFAULT_ALLOWED_ALGORITHMS
    expected_issuer: str | None = None
    expected_audience: str | None = None
    max_ttl_seconds: int = 3600
    clock_skew_seconds: int = 60
    required_claims: tuple[str, ...] = ("sub", "iat", "exp", "jti")
    min_hmac_secret_bytes: int = 32


@dataclass(frozen=True)
class JWTAuditFinding:
    """Single validation gap discovered during JWT inspection."""

    code: str
    severity_score: float
    message: str
    remediation: str


@dataclass
class JWTAuditReport:
    """Consolidated result of auditing a JWT token against JWTAuditPolicy."""

    valid: bool
    header: dict[str, Any] = field(default_factory=dict)
    claims: dict[str, Any] = field(default_factory=dict)
    findings: list[JWTAuditFinding] = field(default_factory=list)


class JWTAuditor:
    """Audit JWT structure, algorithm hygiene, claims, and HMAC verifier strength."""

    analyzer_name = "jwt-hmac-auditor"

    def __init__(self, policy: JWTAuditPolicy | None = None) -> None:
        self.policy = policy or JWTAuditPolicy()

    def audit_token(
        self,
        token: str,
        hmac_secret: bytes | None = None,
        now_epoch: float | None = None,
    ) -> JWTAuditReport:
        """Inspect a token without trusting unverified claims for authorization."""
        parts = token.split(".")
        if len(parts) != 3:
            return JWTAuditReport(
                valid=False,
                findings=[
                    JWTAuditFinding(
                        "JWT-FMT-001",
                        70.0,
                        "Token does not have the expected three-segment JWS structure.",
                        "Reject malformed tokens before parsing or routing.",
                    )
                ],
            )
        try:
            header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
            claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        except (ValueError, json.JSONDecodeError):
            return JWTAuditReport(
                valid=False,
                findings=[
                    JWTAuditFinding(
                        "JWT-FMT-002",
                        70.0,
                        "Token header or payload is not valid base64url-encoded JSON.",
                        "Ensure tokens are properly encoded and reject invalid inputs.",
                    )
                ],
            )

        findings: list[JWTAuditFinding] = []
        alg = str(header.get("alg", ""))
        if not alg or alg in WEAK_OR_UNSAFE_ALGORITHMS:
            findings.append(
                JWTAuditFinding(
                    "JWT-ALG-001",
                    95.0,
                    f"Disallowed or unsigned JWT algorithm header: {alg!r}.",
                    "Enforce an explicit server-side algorithm allowlist.",
                )
            )
        elif alg not in self.policy.allowed_algorithms:
            findings.append(
                JWTAuditFinding(
                    "JWT-ALG-002",
                    80.0,
                    f"Algorithm {alg!r} is outside the configured allowlist.",
                    "Restrict accepted signing algorithms to approved modern standards.",
                )
            )

        for header_key in ("jku", "jwk", "x5u"):
            if header_key in header:
                findings.append(
                    JWTAuditFinding(
                        "JWT-HDR-001",
                        75.0,
                        f"Header contains caller-supplied key reference '{header_key}'.",
                        "Ignore inline or remote key URLs and pin trusted verification keys.",
                    )
                )

        if hmac_secret is not None and alg.startswith("HS"):
            if len(hmac_secret) < self.policy.min_hmac_secret_bytes:
                findings.append(
                    JWTAuditFinding(
                        "JWT-KEY-001",
                        80.0,
                        "Configured HMAC secret is shorter than the minimum recommended length.",
                        f"Use cryptographically random secrets of at least {self.policy.min_hmac_secret_bytes} bytes.",
                    )
                )
            if not verify_hmac_token(token, hmac_secret):
                findings.append(
                    JWTAuditFinding(
                        "JWT-SIG-001",
                        95.0,
                        "HMAC signature verification failed.",
                        "Reject tokens failing constant-time signature validation.",
                    )
                )

        now = time.time() if now_epoch is None else now_epoch
        for req in self.policy.required_claims:
            if req not in claims:
                findings.append(
                    JWTAuditFinding(
                        f"JWT-CLM-{req.upper()}",
                        45.0,
                        f"Missing required claim '{req}'.",
                        f"Issue tokens containing standard claim '{req}' and enforce its presence.",
                    )
                )

        exp = claims.get("exp")
        iat = claims.get("iat")
        if isinstance(exp, (int, float)) and now > exp + self.policy.clock_skew_seconds:
            findings.append(
                JWTAuditFinding(
                    "JWT-EXP-001",
                    65.0,
                    "Token expiration timestamp has passed.",
                    "Reject expired tokens and require re-authentication or refresh.",
                )
            )
        if isinstance(exp, (int, float)) and isinstance(iat, (int, float)):
            if exp - iat > self.policy.max_ttl_seconds:
                findings.append(
                    JWTAuditFinding(
                        "JWT-TTL-001",
                        50.0,
                        f"Token lifetime ({int(exp - iat)}s) exceeds max policy ({self.policy.max_ttl_seconds}s).",
                        "Shorten access-token lifetimes and rotate refresh tokens.",
                    )
                )

        if self.policy.expected_issuer and claims.get("iss") != self.policy.expected_issuer:
            findings.append(
                JWTAuditFinding(
                    "JWT-ISS-001",
                    70.0,
                    "Token issuer claim does not match expected issuer.",
                    "Validate the 'iss' claim strictly on every protected endpoint.",
                )
            )
        if self.policy.expected_audience:
            aud = claims.get("aud")
            aud_set = set(aud) if isinstance(aud, list) else {aud}
            if self.policy.expected_audience not in aud_set:
                findings.append(
                    JWTAuditFinding(
                        "JWT-AUD-001",
                        70.0,
                        "Token audience claim does not include expected audience.",
                        "Enforce exact 'aud' claim validation for each service.",
                    )
                )

        return JWTAuditReport(valid=not findings, header=header, claims=claims, findings=findings)

    def analyze(self, tokens: Sequence[tuple[str, str]], now_epoch: float | None = None) -> IdentityAuditResult:
        """Audit `(principal_id, token)` pairs and emit normalized RiskSignals."""
        result = IdentityAuditResult(analyzer=self.analyzer_name, inspected_count=len(tokens))
        for principal_id, token in tokens:
            report = self.audit_token(token, now_epoch=now_epoch)
            for item in report.findings:
                result.signals.append(
                    RiskSignal(
                        signal_id=f"{item.code}-{principal_id}",
                        category="jwt_security",
                        principal_id=principal_id,
                        score=item.severity_score,
                        summary=item.message,
                        evidence={"code": item.code, "alg": report.header.get("alg")},
                        remediation=item.remediation,
                    )
                )
        return result
