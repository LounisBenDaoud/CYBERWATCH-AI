from __future__ import annotations

import asyncio
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime
import logging
import time
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from backend.config import (
    INFERENCE_BATCH_INTERVAL_SECONDS,
    INFERENCE_BATCH_SIZE,
    WEBSOCKET_CLIENT_THROTTLE_SECONDS,
)
from backend.db.crud import PredictionLogWrite
from backend.utils.attack_map import attack_payload
from backend.utils.model_loader import predict_batch
from backend.utils.notifications import NotificationEvent, notifier

router = APIRouter()

logger = logging.getLogger("cyberwatch.feed")


@dataclass(slots=True)
class ClientConnection:
    websocket: WebSocket
    last_sent_at: float = 0.0
    latest_capture_mode: str = "initializing"
    latest_capture_status: dict[str, object] = field(default_factory=dict)
    pending_events: list[dict[str, object]] = field(default_factory=list)
    flush_task: asyncio.Task[None] | None = None


class ConnectionManager:
    def __init__(self) -> None:
        self.active_connections: dict[WebSocket, ClientConnection] = {}

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections[websocket] = ClientConnection(websocket=websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        connection = self.active_connections.pop(websocket, None)
        if connection is None:
            return

        if connection.flush_task is not None and not connection.flush_task.done():
            connection.flush_task.cancel()

    def has_connections(self) -> bool:
        return bool(self.active_connections)

    async def broadcast_capture_status(self, status: dict[str, object]) -> None:
        # Send state transitions even when no packets arrive. Packet counters do
        # not trigger separate messages on every update.
        state = {key: status.get(key) for key in ("mode", "detail", "interface", "performance_mode")}
        for connection in list(self.active_connections.values()):
            if connection.latest_capture_status == state:
                continue
            try:
                await connection.websocket.send_json({
                    "type": "capture_status", "capture_status": status,
                    "capture_mode": status["mode"], "items": [],
                })
                connection.latest_capture_status = state
                connection.latest_capture_mode = str(status["mode"])
            except Exception:
                self.disconnect(connection.websocket)

    async def broadcast_events(
        self,
        events: list[dict[str, object]],
        *,
        capture_mode: str
    ) -> None:
        if not events:
            return

        stale_connections: list[WebSocket] = []

        for connection in list(self.active_connections.values()):
            try:
                connection.pending_events.extend(events)
                connection.latest_capture_mode = capture_mode
                await self._flush_or_schedule(connection)
            except Exception:
                stale_connections.append(connection.websocket)

        for connection in stale_connections:
            self.disconnect(connection)

    async def _flush_or_schedule(self, connection: ClientConnection) -> None:
        elapsed = time.monotonic() - connection.last_sent_at
        if elapsed >= WEBSOCKET_CLIENT_THROTTLE_SECONDS:
            await self._send_pending(connection)
            return

        if connection.flush_task is None or connection.flush_task.done():
            # Delaying the next send keeps each client under one update per second while
            # still delivering all captured rows once the throttle window expires.
            connection.flush_task = asyncio.create_task(
                self._flush_when_ready(connection.websocket)
            )

    async def _flush_when_ready(self, websocket: WebSocket) -> None:
        try:
            connection = self.active_connections.get(websocket)
            if connection is None:
                return

            delay = max(
                WEBSOCKET_CLIENT_THROTTLE_SECONDS
                - (time.monotonic() - connection.last_sent_at),
                0.0,
            )
            if delay > 0:
                await asyncio.sleep(delay)

            connection = self.active_connections.get(websocket)
            if connection is None or not connection.pending_events:
                return

            await self._send_pending(connection)
        except Exception:
            self.disconnect(websocket)
        finally:
            connection = self.active_connections.get(websocket)
            current_task = asyncio.current_task()
            if connection is not None and connection.flush_task is current_task:
                connection.flush_task = None

    async def _send_pending(self, connection: ClientConnection) -> None:
        if not connection.pending_events:
            return

        payload = {
            "items": list(connection.pending_events),
            "capture_mode": connection.latest_capture_mode,
        }
        await connection.websocket.send_json(payload)
        connection.pending_events.clear()
        connection.last_sent_at = time.monotonic()


manager = ConnectionManager()


async def run_feed(app: Any) -> None:
    while True:
        # Processing must not depend on the client count: with zero WebSocket
        # clients the backend still needs to run prediction and persist rows.
        # Broadcasting is a no-op when there are no connections.
        traffic_source = app.state.traffic_source
        await manager.broadcast_capture_status(traffic_source.status())
        samples = await collect_prediction_batch(traffic_source)
        if not samples:
            continue

        # Grouping packets into one prediction call reduces repeated preprocessing and
        # model invocation overhead compared with scoring every packet individually.
        predictions = await asyncio.to_thread(
            predict_batch,
            app.state.model_artifacts,
            [sample["features"] for sample in samples],
        )

        log_entries: list[PredictionLogWrite] = []
        payload_items: list[dict[str, object]] = []

        for sample, prediction in zip(samples, predictions):
            timestamp = datetime.utcnow()
            display = sample["display"]
            raw_detection = sample.get("detection")
            detection = raw_detection if isinstance(raw_detection, dict) else None
            event_id = f"{timestamp.isoformat(timespec='microseconds')}-{len(payload_items)}"

            if detection is not None:
                classification = str(detection["classification"])
                confidence = float(str(detection["evidence_score"]))
                detection_source = "behavior"
            else:
                classification = str(prediction["classification"])
                confidence = float(str(prediction["confidence"]))
                detection_source = "model"

            attack_fields = attack_payload(classification, detection.get("rule_id") if detection else None)

            log_entries.append(
                PredictionLogWrite(
                    timestamp=timestamp,
                    src_ip=str(display["src_ip"]),
                    dst_ip=str(display["dst_ip"]),
                    protocol=str(display["protocol"]),
                    classification=classification,
                    confidence=confidence,
                    rule_id=(str(detection["rule_id"]) if detection else None),
                )
            )
            payload_items.append(
                {
                    "event_id": event_id,
                    "timestamp": timestamp.isoformat(timespec="seconds"),
                    "src_ip": display["src_ip"],
                    "dst_ip": display["dst_ip"],
                    "protocol": display["protocol"],
                    "classification": classification,
                    "confidence": confidence,
                    "detection_source": detection_source,
                    "rule_id": detection.get("rule_id") if detection else None,
                    "evidence": detection.get("evidence") if detection else None,
                    "model_classification": prediction["classification"],
                    "model_confidence": prediction["confidence"],
                    **attack_fields,
                }
            )

        await app.state.db.enqueue_prediction_logs(log_entries)
        await manager.broadcast_events(payload_items, capture_mode=traffic_source.mode)

        # Notifications are opt-in; submit() is non-blocking and a no-op when
        # disabled, so this never affects capture, inference or logging. The
        # try/except keeps run_feed alive even if a future edit makes submit
        # raise — notifications must never take down the feed.
        try:
            for item, entry in zip(payload_items, log_entries):
                notifier.submit(
                    NotificationEvent(
                        timestamp=str(item["timestamp"]),
                        src_ip=str(entry.src_ip),
                        dst_ip=str(entry.dst_ip),
                        protocol=str(entry.protocol),
                        classification=str(entry.classification),
                        confidence=float(entry.confidence),
                        rule_id=entry.rule_id,
                        detection_source=(
                            "behavior" if entry.rule_id else "model"
                        ),
                    )
                )
        except Exception:
            logger.exception("notification submit failed; feed continues")


async def collect_prediction_batch(traffic_source: Any) -> list[dict[str, Any]]:
    deadline = asyncio.get_running_loop().time() + INFERENCE_BATCH_INTERVAL_SECONDS
    batch: list[dict[str, Any]] = []

    while len(batch) < INFERENCE_BATCH_SIZE:
        remaining = max(deadline - asyncio.get_running_loop().time(), 0.0)
        sample = await traffic_source.next_connection(timeout=remaining)
        if sample is None:
            if asyncio.get_running_loop().time() >= deadline:
                break
            continue

        batch.append(sample)
        if asyncio.get_running_loop().time() >= deadline:
            break

    return batch


@router.websocket("/ws/feed")
async def websocket_feed(websocket: WebSocket) -> None:
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception:
        manager.disconnect(websocket)
