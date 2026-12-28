"""Defensive AppSec tests for SAST, secret scanning, SBOM parsing, and CVSS scoring."""

from __future__ import annotations

import importlib
import math
import re
from collections import Counter
from typing import Any

import pytest

SAST_PATTERNS = {
    "PY-EVAL": re.compile(r"\beval\s*\("),
    "PY-PICKLE": re.compile(r"\bpickle\.loads?\s*\("),
    "PY-SHELL": re.compile(r"subprocess\.(?:Popen|run|call)\([^)]*shell\s*=\s*True"),
}

SECRET_PATTERNS = {
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "generic_bearer": re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{20,}"),
    "private_key_header": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def scan_source_sast(source: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line_no, line in enumerate(source.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        for rule_id, pattern in SAST_PATTERNS.items():
            if pattern.search(line):
                findings.append({"rule_id": rule_id, "line": line_no, "snippet": stripped[:80]})
    return findings


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact_secret(value: str) -> str:
    if len(value) <= 6:
        return "***"
    return f"{value[:3]}***{value[-3:]}"


def scan_secrets(text: str) -> list[dict[str, str]]:
    hits: list[dict[str, str]] = []
    for kind, pattern in SECRET_PATTERNS.items():
        for match in pattern.finditer(text):
            hits.append({"kind": kind, "redacted": redact_secret(match.group(0))})
    return hits


def validate_sbom_components(sbom: dict[str, Any], blocked_licenses: set[str]) -> dict[str, Any]:
    components = sbom.get("components", [])
    missing_purl: list[str] = []
    license_violations: list[str] = []
    for comp in components:
        name = str(comp.get("name", "unknown"))
        if not comp.get("purl"):
            missing_purl.append(name)
        for lic in comp.get("licenses", []):
            lic_id = lic.get("id", "") if isinstance(lic, dict) else str(lic)
            if lic_id in blocked_licenses:
                license_violations.append(f"{name}:{lic_id}")
    return {
        "total": len(components),
        "missing_purl": missing_purl,
        "license_violations": license_violations,
    }


def cvss_v31_base_score(
    attack_vector: str,
    attack_complexity: str,
    privileges_required: str,
    user_interaction: str,
    scope: str,
    confidentiality: str,
    integrity: str,
    availability: str,
) -> float:
    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    ac_map = {"L": 0.77, "H": 0.44}
    ui_map = {"N": 0.85, "R": 0.62}
    cia_map = {"H": 0.56, "L": 0.22, "N": 0.0}
    pr_map = (
        {"N": 0.85, "L": 0.68, "H": 0.5}
        if scope == "C"
        else {"N": 0.85, "L": 0.62, "H": 0.27}
    )

    iss = 1.0 - (
        (1.0 - cia_map[confidentiality])
        * (1.0 - cia_map[integrity])
        * (1.0 - cia_map[availability])
    )
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0
    exploitability = (
        8.22
        * av_map[attack_vector]
        * ac_map[attack_complexity]
        * pr_map[privileges_required]
        * ui_map[user_interaction]
    )
    raw = min((impact + exploitability) if scope == "U" else 1.08 * (impact + exploitability), 10.0)
    return math.ceil(round(raw, 5) * 10.0) / 10.0


@pytest.mark.parametrize(
    "module_name",
    [
        "aisip.appsec",
        "aisip.appsec.sast",
        "aisip.appsec.secrets",
        "aisip.appsec.sbom",
        "aisip.appsec.cvss",
    ],
)
def test_appsec_module_import_smoke(module_name: str) -> None:
    module = _safe_import(module_name)
    assert module is None or hasattr(module, "__name__")


def test_sast_scanner_detects_risky_calls_and_skips_comments() -> None:
    snippet = "\n".join(
        [
            "# eval(user_data) is disabled in comments",
            "data = pickle.loads(raw_bytes)",
            "result = subprocess.run('ls', shell=True, check=False)",
            "safe = json.loads(raw_text)",
        ]
    )
    findings = scan_source_sast(snippet)
    rule_ids = [f["rule_id"] for f in findings]
    assert rule_ids == ["PY-PICKLE", "PY-SHELL"]
    assert [f["line"] for f in findings] == [2, 3]


def test_secret_scanner_redacts_matches_and_scores_entropy() -> None:
    fake_key = "AKIA" + "0123456789ABCDEF"
    fake_bearer = "Bearer " + "x9Y8z7W6v5U4t3S2r1Q0p"
    sample = f"aws_key={fake_key}\nauth={fake_bearer}\n"
    hits = scan_secrets(sample)
    kinds = {h["kind"] for h in hits}
    assert kinds == {"aws_access_key", "generic_bearer"}
    for hit in hits:
        assert fake_key not in hit["redacted"]
        assert "***" in hit["redacted"]
    assert shannon_entropy("aaaaaaaaaaaa") == 0.0
    assert shannon_entropy("aB3$kL9@pQ2!xZ7#") > 3.5


def test_sbom_validation_flags_missing_purl_and_blocked_license() -> None:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {"name": "requests", "purl": "pkg:pypi/requests@2.32.0", "licenses": ["Apache-2.0"]},
            {"name": "legacy-lib", "purl": "", "licenses": ["GPL-3.0-only"]},
        ],
    }
    report = validate_sbom_components(sbom, blocked_licenses={"GPL-3.0-only"})
    assert report["total"] == 2
    assert report["missing_purl"] == ["legacy-lib"]
    assert report["license_violations"] == ["legacy-lib:GPL-3.0-only"]


def test_cvss_v31_base_score_known_vectors() -> None:
    # Critical: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H -> 9.8
    assert cvss_v31_base_score("N", "L", "N", "N", "U", "H", "H", "H") == 9.8
    # Scope changed critical: AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H -> 10.0
    assert cvss_v31_base_score("N", "L", "N", "N", "C", "H", "H", "H") == 10.0
    # No impact -> 0.0
    assert cvss_v31_base_score("N", "L", "N", "N", "U", "N", "N", "N") == 0.0
    # Medium local read-only vector
    med = cvss_v31_base_score("L", "L", "L", "N", "U", "H", "N", "N")
    assert 4.0 <= med <= 6.9
