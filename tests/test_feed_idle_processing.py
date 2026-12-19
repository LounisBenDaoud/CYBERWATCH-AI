from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any

import pytest

from backend.db.crud import PredictionLogWrite
from backend.websocket import feed as feed_module
from backend.websocket.feed import manager, run_feed


class StubTrafficSource:
    """Yields one queued sample, then behaves like an idle source."""

    mode = "live"

    def __init__(self) -> None:
        self._queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        self.status_calls = 0

    def push(self, sample: dict[str, Any]) -> None:
        self._queue.put_nowait(sample)

    async def next_connection(self, timeout: float) -> dict[str, Any] | None:
        self.status_calls += 1
        try:
            return await asyncio.wait_for(self._queue.get(), timeout=timeout)
        except asyncio.TimeoutError:
            return None

    def status(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "detail": "stub",
            "interface": "stub0",
            "performance_mode": False,
        }


class StubDb:
    def __init__(self) -> None:
        self.written: list[list[PredictionLogWrite]] = []

    async def enqueue_prediction_logs(self, entries: list[PredictionLogWrite]) -> None:
        self.written.append(entries)


def _sample() -> dict[str, Any]:
    return {
        "features": {"feature_a": 1},
        "display": {
            "src_ip": "10.0.0.5",
            "dst_ip": "192.168.1.10",
            "protocol": "TCP",
        },
        "detection": None,
    }


def _stub_predictions(artifacts: Any, payloads: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {"classification": "PortScan", "confidence": 97.5}
        for _ in payloads
    ]


def test_run_feed_persists_with_zero_websocket_clients(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Packets are predicted and written to prediction_logs even with no
    dashboard client connected (previously the loop idled entirely)."""

    async def scenario() -> list[list[PredictionLogWrite]]:
        traffic_source = StubTrafficSource()
        db = StubDb()
        app: Any = type("App", (), {})()
        app.state = type(
            "State", (), {"traffic_source": traffic_source, "db": db, "model_artifacts": object()}
        )()

        monkeypatch.setattr(feed_module, "predict_batch", _stub_predictions)
        assert not manager.has_connections()

        task = asyncio.create_task(run_feed(app))
        # Let the loop spin up and reach its idle batch timeout.
        await asyncio.sleep(0.1)
        traffic_source.push(_sample())
        # Batch interval (0.5s) plus processing margin.
        await asyncio.sleep(1.5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        return db.written

    batches = asyncio.run(scenario())
    assert batches, "no prediction logs written with zero WS clients"
    flat = [entry for batch in batches for entry in batch]
    assert any(
        entry.src_ip == "10.0.0.5" and entry.classification == "PortScan"
        for entry in flat
    )
