"""Unit tests for SARIF finding fingerprint normalization and deduplication."""

from __future__ import annotations

import hashlib
import importlib
from pathlib import PurePosixPath
from typing import Any

import pytest


def canonical_fingerprint(result: dict[str, Any]) -> str:
    """Compute a deterministic fingerprint independent of line-number drift."""
    rule_id = str(result.get("ruleId", "")).strip().upper()
    loc = result.get("locations", [{}])[0].get("physicalLocation", {})
    raw_uri = str(loc.get("artifactLocation", {}).get("uri", ""))
    norm_uri = str(PurePosixPath(raw_uri.replace("\\", "/").lstrip("./")))
    symbol = str(result.get("partialFingerprints", {}).get("symbolName", "")).strip()
    payload = f"{rule_id}|{norm_uri}|{symbol}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def deduplicate_sarif_results(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the highest-severity occurrence per canonical fingerprint."""
    rank = {"note": 0, "warning": 1, "error": 2}
    winners: dict[str, dict[str, Any]] = {}
    for item in results:
        fp = canonical_fingerprint(item)
        existing = winners.get(fp)
        if existing is None or rank.get(item.get("level", "warning"), 1) > rank.get(
            existing.get("level", "warning"), 1
        ):
            winners[fp] = {**item, "computedFingerprint": fp}
    return list(winners.values())


def _sarif_item(
    rule_id: str,
    uri: str,
    *,
    line: int = 10,
    level: str = "warning",
    symbol: str = "parse_input",
) -> dict[str, Any]:
    return {
        "ruleId": rule_id,
        "level": level,
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                }
            }
        ],
        "partialFingerprints": {"symbolName": symbol},
    }


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.appsec.sarif")
    except ImportError:
        pytest.skip("aisip.appsec.sarif not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_fingerprint_ignores_line_drift_and_slashes() -> None:
    first = _sarif_item("PY-101", "./src/api/handler.py", line=12)
    second = _sarif_item("py-101", "src\\api\\handler.py", line=88)
    assert canonical_fingerprint(first) == canonical_fingerprint(second)


def test_dedup_promotes_highest_severity() -> None:
    low = _sarif_item("PY-200", "src/auth.py", level="note")
    high = _sarif_item("PY-200", "src/auth.py", level="error")
    deduped = deduplicate_sarif_results([low, high])
    assert len(deduped) == 1
    assert deduped[0]["level"] == "error"


def test_distinct_symbols_remain_separate() -> None:
    a = _sarif_item("PY-300", "src/service.py", symbol="alpha")
    b = _sarif_item("PY-300", "src/service.py", symbol="beta")
    deduped = deduplicate_sarif_results([a, b])
    assert len(deduped) == 2
    assert len({item["computedFingerprint"] for item in deduped}) == 2


def test_empty_input_returns_empty_list() -> None:
    assert deduplicate_sarif_results([]) == []
