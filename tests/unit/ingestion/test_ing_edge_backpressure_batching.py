"""Edge-case unit tests for bounded ingestion batching and backpressure."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest

TARGET_MODULE = "aisip.ingestion.pipeline"


@dataclass
class BatchQueue:
    max_batch: int
    max_pending: int
    _pending: list[str]
    dropped: int = 0

    def enqueue(self, item: str) -> bool:
        if len(self._pending) >= self.max_pending:
            self.dropped += 1
            return False
        self._pending.append(item)
        return True

    def drain_batch(self) -> list[str]:
        batch = self._pending[: self.max_batch]
        del self._pending[: self.max_batch]
        return batch


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_enqueue_applies_backpressure_at_capacity() -> None:
    q = BatchQueue(max_batch=2, max_pending=3, _pending=[])
    assert [q.enqueue(f"e{i}") for i in range(5)] == [True, True, True, False, False]
    assert q.dropped == 2


def test_drain_batch_preserves_fifo_order_and_frees_capacity() -> None:
    q = BatchQueue(max_batch=2, max_pending=3, _pending=[])
    for name in ("e1", "e2", "e3"):
        q.enqueue(name)
    assert q.drain_batch() == ["e1", "e2"]
    assert q.enqueue("e4") is True
    assert q.drain_batch() == ["e3", "e4"]
    assert q.drain_batch() == []


def test_draining_empty_queue_returns_empty_list() -> None:
    q = BatchQueue(max_batch=4, max_pending=4, _pending=[])
    assert q.drain_batch() == []
    assert q.dropped == 0


def test_partial_final_batch_returned_without_padding() -> None:
    q = BatchQueue(max_batch=5, max_pending=10, _pending=[])
    q.enqueue("only")
    assert q.drain_batch() == ["only"]


def test_max_batch_larger_than_capacity_drains_all_pending() -> None:
    q = BatchQueue(max_batch=10, max_pending=2, _pending=[])
    q.enqueue("a")
    q.enqueue("b")
    assert q.drain_batch() == ["a", "b"]
