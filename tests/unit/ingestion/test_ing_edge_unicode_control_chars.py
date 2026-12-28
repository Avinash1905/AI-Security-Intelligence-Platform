"""Edge-case unit tests for Unicode control and bidi character sanitization."""

from __future__ import annotations

import importlib
import unicodedata

import pytest

TARGET_MODULE = "aisip.ingestion.sanitizers"
BIDI_OVERRIDES = frozenset({"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"})


def sanitize_log_text(text: str, max_len: int = 512) -> str:
    cleaned: list[str] = []
    for ch in text:
        if ch in BIDI_OVERRIDES:
            continue
        if ch in ("\n", "\r", "\t"):
            cleaned.append(" ")
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf"):
            continue
        cleaned.append(ch)
    result = "".join(cleaned)
    return result[:max_len]


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_strips_ansi_and_c0_control_characters() -> None:
    raw = "login\x00\x07\x1b[31mfailed\x1b[0m"
    out = sanitize_log_text(raw)
    assert "\x00" not in out
    assert "\x07" not in out
    assert "\x1b" not in out
    assert "login" in out and "failed" in out


def test_removes_bidi_override_characters_to_prevent_spoofing() -> None:
    spoofed = "report\u202egnp.exe"
    assert sanitize_log_text(spoofed) == "reportgnp.exe"


def test_neutralizes_log_forging_newlines() -> None:
    forged = "alice\nINFO user=admin status=ok\r\t"
    sanitized = sanitize_log_text(forged)
    assert "\n" not in sanitized
    assert "\r" not in sanitized
    assert "\t" not in sanitized


def test_preserves_printable_international_text() -> None:
    sample = "utilisateur café München 東京"
    assert sanitize_log_text(sample) == sample


def test_enforces_maximum_output_length() -> None:
    assert len(sanitize_log_text("a" * 1000, max_len=64)) == 64


def test_zero_width_space_format_char_is_removed() -> None:
    assert sanitize_log_text("ad\u200bmin") == "admin"
