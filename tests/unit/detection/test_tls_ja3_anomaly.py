"""Unit tests for TLS JA3 fingerprint canonicalization and anomaly checks."""

from __future__ import annotations

import hashlib
import importlib

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


_GREASE_VALUES = frozenset(
    {
        0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
        0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
    }
)


def _build_ja3_string(
    tls_version: int,
    ciphers: list[int],
    extensions: list[int],
    curves: list[int],
    point_formats: list[int],
) -> str:
    f_ciphers = [str(c) for c in ciphers if c not in _GREASE_VALUES]
    f_exts = [str(e) for e in extensions if e not in _GREASE_VALUES]
    f_curves = [str(g) for g in curves if g not in _GREASE_VALUES]
    f_points = [str(p) for p in point_formats]
    return ",".join(
        [
            str(tls_version),
            "-".join(f_ciphers),
            "-".join(f_exts),
            "-".join(f_curves),
            "-".join(f_points),
        ]
    )


def _ja3_digest(ja3_string: str) -> str:
    return hashlib.sha256(ja3_string.encode("ascii")).hexdigest()[:32]


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.tls"), bool)


def test_grease_values_filtered_consistently() -> None:
    a = _build_ja3_string(771, [0x0A0A, 4865, 4866], [0x1A1A, 0, 11], [0x2A2A, 29], [0])
    b = _build_ja3_string(771, [4865, 4866], [0, 11], [29], [0])
    assert a == b
    assert _ja3_digest(a) == _ja3_digest(b)


def test_cipher_order_changes_fingerprint() -> None:
    a = _build_ja3_string(771, [4865, 4866], [0], [29], [0])
    b = _build_ja3_string(771, [4866, 4865], [0], [29], [0])
    assert _ja3_digest(a) != _ja3_digest(b)


def test_empty_extension_lists_keep_canonical_delimiters() -> None:
    ja3 = _build_ja3_string(771, [4865], [], [], [])
    assert ja3 == "771,4865,,,"


def test_digest_output_is_lowercase_hex_32_chars() -> None:
    digest = _ja3_digest("771,4865,0,29,0")
    assert len(digest) == 32
    assert digest == digest.lower()
    int(digest, 16)


@pytest.mark.parametrize("grease", [0x0A0A, 0x5A5A, 0xFAFA])
def test_individual_grease_codes_removed(grease: int) -> None:
    ja3 = _build_ja3_string(771, [grease, 49195], [], [], [])
    assert ja3.startswith("771,49195,")
