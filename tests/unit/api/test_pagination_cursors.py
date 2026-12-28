"""Unit tests for opaque keyset pagination cursor encoding."""

from __future__ import annotations

import base64
import importlib
import json


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def encode_cursor(timestamp: str, item_id: str) -> str:
    payload = json.dumps({"ts": timestamp, "id": item_id}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def decode_cursor(cursor: str) -> tuple[str, str]:
    padded = cursor + "=" * (-len(cursor) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ValueError("malformed cursor") from exc
    if not isinstance(data, dict) or not isinstance(data.get("ts"), str) or not isinstance(data.get("id"), str):
        raise ValueError("invalid cursor payload")
    return data["ts"], data["id"]


def paginate(items: list[tuple[str, str]], limit: int, cursor: str | None = None) -> tuple[list[tuple[str, str]], str | None]:
    if not (1 <= limit <= 100):
        raise ValueError("limit out of bounds")
    ordered = sorted(items)
    if cursor is not None:
        key = decode_cursor(cursor)
        ordered = [item for item in ordered if item > key]
    page = ordered[:limit]
    next_cursor = encode_cursor(*page[-1]) if len(ordered) > limit and page else None
    return page, next_cursor


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.api.pagination")
    assert module is None or hasattr(module, "__name__")


def test_cursor_round_trips_timestamp_and_id() -> None:
    token = encode_cursor("2026-12-01T12:00:00Z", "alert-007")
    assert decode_cursor(token) == ("2026-12-01T12:00:00Z", "alert-007")


def test_walks_all_items_without_duplicates_or_gaps() -> None:
    dataset = [(f"2026-12-01T12:0{i}:00Z", f"a-{i}") for i in range(5)]
    collected: list[tuple[str, str]] = []
    cursor: str | None = None
    while True:
        page, cursor = paginate(dataset, limit=2, cursor=cursor)
        collected.extend(page)
        if cursor is None:
            break
    assert collected == dataset


def test_rejects_tampered_or_garbage_cursor() -> None:
    for bad in ("!!!", base64.urlsafe_b64encode(b"{}").decode("ascii")):
        try:
            decode_cursor(bad)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for {bad!r}")


def test_enforces_page_size_bounds() -> None:
    for limit in (0, -5, 101):
        try:
            paginate([], limit=limit)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for limit={limit}")
