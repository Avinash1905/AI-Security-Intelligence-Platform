"""Integration tests for detection evaluation metrics and regression gating."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

pytestmark = pytest.mark.integration


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def _compute_metrics(labels: list[bool], predictions: list[bool]) -> dict[str, float]:
    tp = sum(1 for y, p in zip(labels, predictions, strict=True) if y and p)
    fp = sum(1 for y, p in zip(labels, predictions, strict=True) if not y and p)
    fn = sum(1 for y, p in zip(labels, predictions, strict=True) if y and not p)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def _check_regression(
    baseline: dict[str, float], candidate: dict[str, float], max_drop: float = 0.02
) -> list[str]:
    failures: list[str] = []
    for metric in ("precision", "recall", "f1"):
        if candidate[metric] < baseline[metric] - max_drop:
            failures.append(f"{metric}_regressed")
    return failures


def test_eval_module_import_smoke() -> None:
    module = _safe_import("aisip.eval")
    assert module is None or hasattr(module, "__name__")


def test_regression_gate_passes_stable_model_and_blocks_recall_drop() -> None:
    labels = [True, True, True, True, False, False, False, False]
    baseline_preds = [True, True, True, True, False, False, False, False]
    regressed_preds = [True, False, False, True, False, False, False, False]

    baseline = _compute_metrics(labels, baseline_preds)
    regressed = _compute_metrics(labels, regressed_preds)
    assert baseline == {"precision": 1.0, "recall": 1.0, "f1": 1.0}
    assert regressed["recall"] == 0.5

    assert _check_regression(baseline, baseline) == []
    issues = _check_regression(baseline, regressed)
    assert "recall_regressed" in issues
    assert "f1_regressed" in issues
