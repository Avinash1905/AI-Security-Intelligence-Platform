"""Pure-Python precision, recall, F1, FPR, MCC, and ROC-AUC detection metrics."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ConfusionMatrix:
    """Binary detection confusion matrix."""

    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int

    @property
    def total(self) -> int:
        return (
            self.true_positives
            + self.false_positives
            + self.true_negatives
            + self.false_negatives
        )

    def to_dict(self) -> dict[str, int]:
        return {
            "tp": self.true_positives,
            "fp": self.false_positives,
            "tn": self.true_negatives,
            "fn": self.false_negatives,
            "total": self.total,
        }


@dataclass(frozen=True)
class ClassificationMetrics:
    """Summary of detection rule or model classification quality."""

    matrix: ConfusionMatrix
    precision: float
    recall: float
    f1: float
    accuracy: float
    false_positive_rate: float
    specificity: float
    mcc: float
    mean_detection_latency_ms: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "confusion_matrix": self.matrix.to_dict(),
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "accuracy": round(self.accuracy, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "specificity": round(self.specificity, 4),
            "mcc": round(self.mcc, 4),
            "mean_detection_latency_ms": (
                round(self.mean_detection_latency_ms, 3)
                if self.mean_detection_latency_ms is not None
                else None
            ),
        }


def _safe_div(num: float, den: float) -> float:
    return num / den if den != 0.0 else 0.0


def build_confusion_matrix(
    y_true: Sequence[bool | int],
    y_pred: Sequence[bool | int],
) -> ConfusionMatrix:
    """Compute a binary ``ConfusionMatrix`` from ground-truth and predicted labels."""
    if len(y_true) != len(y_pred):
        raise ValueError("y_true and y_pred must have equal length")
    tp = fp = tn = fn = 0
    for actual, pred in zip(y_true, y_pred, strict=True):
        a = bool(actual)
        p = bool(pred)
        if a and p:
            tp += 1
        elif not a and p:
            fp += 1
        elif not a and not p:
            tn += 1
        else:
            fn += 1
    return ConfusionMatrix(
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
    )


def compute_classification_metrics(
    y_true: Sequence[bool | int],
    y_pred: Sequence[bool | int],
    *,
    latencies_ms: Sequence[float] | None = None,
) -> ClassificationMetrics:
    """Compute precision, recall, F1, FPR, specificity, accuracy, and MCC."""
    cm = build_confusion_matrix(y_true, y_pred)
    precision = _safe_div(cm.true_positives, cm.true_positives + cm.false_positives)
    recall = _safe_div(cm.true_positives, cm.true_positives + cm.false_negatives)
    f1 = _safe_div(2.0 * precision * recall, precision + recall)
    accuracy = _safe_div(cm.true_positives + cm.true_negatives, cm.total)
    fpr = _safe_div(cm.false_positives, cm.false_positives + cm.true_negatives)
    specificity = _safe_div(cm.true_negatives, cm.true_negatives + cm.false_positives)

    denom_sq = (
        (cm.true_positives + cm.false_positives)
        * (cm.true_positives + cm.false_negatives)
        * (cm.true_negatives + cm.false_positives)
        * (cm.true_negatives + cm.false_negatives)
    )
    mcc = _safe_div(
        (cm.true_positives * cm.true_negatives) - (cm.false_positives * cm.false_negatives),
        math.sqrt(denom_sq) if denom_sq > 0 else 0.0,
    )
    mean_latency = (
        sum(latencies_ms) / len(latencies_ms) if latencies_ms else None
    )
    return ClassificationMetrics(
        matrix=cm,
        precision=precision,
        recall=recall,
        f1=f1,
        accuracy=accuracy,
        false_positive_rate=fpr,
        specificity=specificity,
        mcc=mcc,
        mean_detection_latency_ms=mean_latency,
    )


def compute_roc_auc(y_true: Sequence[bool | int], scores: Sequence[float]) -> float:
    """Compute ROC-AUC using exact trapezoidal integration over sorted scores."""
    if len(y_true) != len(scores):
        raise ValueError("y_true and scores must have equal length")
    positives = sum(1 for y in y_true if bool(y))
    negatives = len(y_true) - positives
    if positives == 0 or negatives == 0:
        return 0.5

    paired = sorted(
        ((float(s), 1 if bool(y) else 0) for s, y in zip(scores, y_true, strict=True)),
        key=lambda item: item[0],
        reverse=True,
    )
    tpr_prev = 0.0
    fpr_prev = 0.0
    tp = fp = 0
    auc = 0.0
    for _, label in paired:
        if label == 1:
            tp += 1
        else:
            fp += 1
        tpr = tp / positives
        fpr = fp / negatives
        auc += (fpr - fpr_prev) * (tpr + tpr_prev) * 0.5
        tpr_prev = tpr
        fpr_prev = fpr
    return max(0.0, min(1.0, auc))


def sweep_thresholds(
    y_true: Sequence[bool | int],
    scores: Sequence[float],
    thresholds: Sequence[float] | None = None,
) -> dict[str, Any]:
    """Evaluate classification metrics across score thresholds and pick best F1."""
    grid = list(thresholds) if thresholds is not None else [i / 20.0 for i in range(1, 20)]
    results: list[dict[str, Any]] = []
    best: dict[str, Any] | None = None
    for thresh in grid:
        preds = [float(s) >= thresh for s in scores]
        metrics = compute_classification_metrics(y_true, preds)
        entry = {"threshold": round(float(thresh), 4), **metrics.to_dict()}
        results.append(entry)
        if best is None or metrics.f1 > best["f1"]:
            best = entry
    return {"best": best, "curve": results}


def per_category_metrics(
    categories: Sequence[str],
    y_true: Sequence[bool | int],
    y_pred: Sequence[bool | int],
) -> dict[str, dict[str, Any]]:
    """Compute detection metrics sliced by attack/alert category."""
    if not (len(categories) == len(y_true) == len(y_pred)):
        raise ValueError("categories, y_true, and y_pred must have equal length")
    buckets: dict[str, tuple[list[int], list[int]]] = {}
    for cat, actual, pred in zip(categories, y_true, y_pred, strict=True):
        t_list, p_list = buckets.setdefault(cat, ([], []))
        t_list.append(1 if bool(actual) else 0)
        p_list.append(1 if bool(pred) else 0)
    return {
        cat: compute_classification_metrics(t_list, p_list).to_dict()
        for cat, (t_list, p_list) in sorted(buckets.items())
    }
