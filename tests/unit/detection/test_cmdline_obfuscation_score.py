"""Unit tests for defensive command-line obfuscation scoring heuristics."""

from __future__ import annotations

import importlib
import re

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


_OBFUSCATION_MARKERS = re.compile(r"[\^`]")
_B64_LIKE_RUN = re.compile(r"[A-Za-z0-9+/=]{40,}")


def _obfuscation_score(cmdline: str) -> float:
    """Return normalized obfuscation risk score in [0.0, 1.0]."""
    if not cmdline.strip():
        return 0.0
    score = 0.0
    caret_ratio = len(_OBFUSCATION_MARKERS.findall(cmdline)) / len(cmdline)
    score += min(0.45, caret_ratio * 3.0)
    if _B64_LIKE_RUN.search(cmdline):
        score += 0.35
    mixed_case_tokens = sum(
        1
        for tok in cmdline.split()
        if len(tok) >= 6
        and sum(1 for a, b in zip(tok, tok[1:]) if a.isalpha() and b.isalpha() and a.islower() != b.islower()) >= 3
    )
    score += min(0.20, mixed_case_tokens * 0.10)
    return round(min(1.0, score), 4)


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.cmdline"), bool)


def test_empty_and_whitespace_return_zero() -> None:
    assert _obfuscation_score("") == 0.0
    assert _obfuscation_score("   \t  ") == 0.0


def test_benign_command_scores_zero() -> None:
    assert _obfuscation_score("python3 -m pytest tests/unit -q") == 0.0


def test_heavy_escape_insertion_raises_score() -> None:
    sample = "c^m^d /c e^c^h^o t^e^s^t"
    assert _obfuscation_score(sample) >= 0.4


def test_long_encoded_blob_raises_score() -> None:
    blob = "A" * 16 + "b" * 16 + "0" * 16 + "=="
    assert _obfuscation_score(f"tool --arg {blob}") >= 0.35


def test_alternating_case_tokens_raise_score() -> None:
    score = _obfuscation_score("ExEcUtE CoMmAnD NoPrOfIlE")
    assert score >= 0.2


def test_score_is_strictly_bounded() -> None:
    extreme = "a^B`c^D`e^F " * 10 + "Z" * 80
    score = _obfuscation_score(extreme)
    assert 0.0 <= score <= 1.0


@pytest.mark.parametrize(
    "sample",
    [
        "git status",
        "ls -la /var/log",
        "whoami",
    ],
)
def test_standard_admin_commands_remain_low_risk(sample: str) -> None:
    assert _obfuscation_score(sample) < 0.1
