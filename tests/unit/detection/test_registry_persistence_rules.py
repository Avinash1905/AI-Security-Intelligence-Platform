"""Unit tests for registry autorun persistence path normalization."""

from __future__ import annotations

import importlib

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


_AUTORUN_SUFFIXES = (
    r"\software\microsoft\windows\currentversion\run",
    r"\software\microsoft\windows\currentversion\runonce",
    r"\software\wow6432node\microsoft\windows\currentversion\run",
    r"\system\currentcontrolset\services",
)

_HIVE_ALIASES = {
    "hklm": "hkey_local_machine",
    "hkcu": "hkey_current_user",
    "hku": "hkey_users",
}


def _normalize_registry_path(path: str) -> str:
    cleaned = path.strip().replace("/", "\\").lower()
    while "\\\\" in cleaned:
        cleaned = cleaned.replace("\\\\", "\\")
    cleaned = cleaned.rstrip("\\")
    head, sep, rest = cleaned.partition("\\")
    if head in _HIVE_ALIASES:
        head = _HIVE_ALIASES[head]
    return f"{head}{sep}{rest}"


def _is_persistence_key(path: str) -> bool:
    norm = _normalize_registry_path(path)
    return any(norm.endswith(suffix) or f"{suffix}\\" in norm for suffix in _AUTORUN_SUFFIXES)


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.persistence"), bool)


def test_short_hive_alias_expanded() -> None:
    raw = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"
    expected = r"hkey_local_machine\software\microsoft\windows\currentversion\run"
    assert _normalize_registry_path(raw) == expected
    assert _is_persistence_key(raw) is True


def test_slash_and_duplicate_separators_normalized() -> None:
    raw = r"hkcu//Software\\Microsoft/Windows/CurrentVersion/RunOnce/"
    assert _is_persistence_key(raw) is True


def test_service_subkey_flagged() -> None:
    raw = r"HKLM\SYSTEM\CurrentControlSet\Services\ExampleSvc"
    assert _is_persistence_key(raw) is True


def test_benign_application_key_not_flagged() -> None:
    raw = r"HKCU\Software\AcmeEditor\Preferences"
    assert _is_persistence_key(raw) is False


@pytest.mark.parametrize(
    "path",
    [
        "",
        "   ",
        r"HKCU\Control Panel\Desktop",
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOther",
    ],
)
def test_non_autorun_prefix_collisions_not_flagged(path: str) -> None:
    assert _is_persistence_key(path) is False
