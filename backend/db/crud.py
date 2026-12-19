from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Awaitable, Callable

import aiosqlite

from backend.config import (
    DATABASE_CACHE_TTL_SECONDS,
    DATABASE_CLEANUP_INTERVAL_SECONDS,
    DATABASE_MAX_ROWS,
    DATABASE_WRITE_BATCH_SIZE,
    TIMELINE_MAX_EVENTS,
)
from backend.utils.labels import NORMAL_DISPLAY_LABEL, to_display_classification
from model.preprocess import THREAT_CATEGORIES


CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS prediction_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    protocol TEXT NOT NULL,
    classification TEXT NOT NULL,
    confidence REAL NOT NULL,
    rule_id TEXT
);
"""

# Existing databases created before rule_id existed keep their data; this
# migration adds the column when it is missing.
MIGRATE_RULE_ID_SQL = (
    "ALTER TABLE prediction_logs ADD COLUMN rule_id TEXT"
)

CREATE_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS ix_prediction_logs_timestamp
ON prediction_logs (timestamp DESC);

CREATE INDEX IF NOT EXISTS ix_prediction_logs_classification
ON prediction_logs (classification);

CREATE INDEX IF NOT EXISTS ix_prediction_logs_timestamp_classification
ON prediction_logs (timestamp DESC, classification);

CREATE INDEX IF NOT EXISTS ix_prediction_logs_src_ip_timestamp
ON prediction_logs (src_ip, timestamp);
"""

INSERT_LOG_SQL = """
INSERT INTO prediction_logs (
    timestamp,
    src_ip,
    dst_ip,
    protocol,
    classification,
    confidence,
    rule_id
) VALUES (?, ?, ?, ?, ?, ?, ?)
"""

LIST_LOGS_SQL = """
SELECT id, timestamp, src_ip, dst_ip, protocol, classification, confidence, rule_id
FROM prediction_logs
ORDER BY timestamp DESC
LIMIT ? OFFSET ?
"""

COUNT_LOGS_SQL = "SELECT COUNT(*) AS total FROM prediction_logs"

STATS_SQL = """
SELECT classification, COUNT(*) AS total, AVG(confidence) AS avg_confidence
FROM prediction_logs
GROUP BY classification
"""

CLEANUP_SQL = """
DELETE FROM prediction_logs
WHERE id NOT IN (
    SELECT id
    FROM prediction_logs
    ORDER BY id DESC
    LIMIT ?
)
"""

TIMELINE_EVENTS_SQL = """
SELECT id, timestamp, src_ip, dst_ip, protocol, classification, confidence, rule_id
FROM prediction_logs
WHERE timestamp >= ?
ORDER BY src_ip ASC, timestamp ASC
LIMIT ?
"""


@dataclass(slots=True)
class PredictionLogWrite:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    protocol: str
    classification: str
    confidence: float
    rule_id: str | None = None

    def to_db_tuple(self) -> tuple[str, str, str, str, str, float, str | None]:
        return (
            self.timestamp.isoformat(timespec="seconds"),
            self.src_ip,
            self.dst_ip,
            self.protocol,
            self.classification,
            float(self.confidence),
            self.rule_id,
        )


class TTLResponseCache:
    def __init__(self, ttl_seconds: float) -> None:
        self.ttl_seconds = ttl_seconds
        self._entries: dict[str, tuple[float, Any]] = {}
        self._lock = asyncio.Lock()

    async def get_or_set(
        self,
        key: str,
        factory: Callable[[], Awaitable[Any]]
    ) -> Any:
        now = time.monotonic()
        async with self._lock:
            cached = self._entries.get(key)
            if cached and cached[0] > now:
                return cached[1]

        value = await factory()

        async with self._lock:
            self._entries[key] = (time.monotonic() + self.ttl_seconds, value)

        return value

    async def invalidate(self, *keys: str) -> None:
        async with self._lock:
            if not keys:
                self._entries.clear()
                return

            for key in keys:
                self._entries.pop(key, None)


class AsyncPredictionStore:
    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path
        self._write_connection: aiosqlite.Connection | None = None
        self._write_queue: asyncio.Queue[PredictionLogWrite] = asyncio.Queue()
        self._writer_task: asyncio.Task[None] | None = None
        self._cleanup_task: asyncio.Task[None] | None = None
        self._stopped = asyncio.Event()
        self._cache = TTLResponseCache(DATABASE_CACHE_TTL_SECONDS)

    async def start(self) -> None:
        # WAL mode and NORMAL sync reduce SQLite lock contention and commit cost for
        # the dashboard's frequent reads and buffered writes.
        self._write_connection = await aiosqlite.connect(self.database_path)
        await self._configure_connection(self._write_connection)
        await self._write_connection.execute(CREATE_TABLE_SQL)
        await self._migrate_schema(self._write_connection)
        await self._write_connection.executescript(CREATE_INDEX_SQL)
        await self._write_connection.commit()

        self._stopped.clear()
        self._writer_task = asyncio.create_task(self._writer_loop())
        self._cleanup_task = asyncio.create_task(self._cleanup_loop())

    async def _migrate_schema(self, connection: aiosqlite.Connection) -> None:
        cursor = await connection.execute("PRAGMA table_info(prediction_logs)")
        columns = {row[1] for row in await cursor.fetchall()}
        if "rule_id" not in columns:
            await connection.execute(MIGRATE_RULE_ID_SQL)

    async def stop(self) -> None:
        self._stopped.set()

        if self._writer_task is not None:
            await self._writer_task
            self._writer_task = None

        if self._cleanup_task is not None:
            self._cleanup_task.cancel()
            try:
                await self._cleanup_task
            except asyncio.CancelledError:
                pass
            self._cleanup_task = None

        if self._write_connection is not None:
            await self._write_connection.close()
            self._write_connection = None

    async def enqueue_prediction_log(self, entry: PredictionLogWrite) -> None:
        await self._write_queue.put(entry)

    async def enqueue_prediction_logs(self, entries: list[PredictionLogWrite]) -> None:
        for entry in entries:
            self._write_queue.put_nowait(entry)

    async def fetch_prediction_logs(
        self,
        *,
        limit: int,
        offset: int
    ) -> list[dict[str, Any]]:
        async with self._open_read_connection() as connection:
            cursor = await connection.execute(LIST_LOGS_SQL, (limit, offset))
            rows = await cursor.fetchall()

        return [
            {
                **dict(row),
                "classification": to_display_classification(row["classification"]),
            }
            for row in rows
        ]

    async def count_prediction_logs(self) -> int:
        async with self._open_read_connection() as connection:
            cursor = await connection.execute(COUNT_LOGS_SQL)
            row = await cursor.fetchone()
        return int(row["total"] if row is not None else 0)

    async def fetch_timeline_events(self, *, since: str, limit: int = TIMELINE_MAX_EVENTS) -> list[dict[str, Any]]:
        """Raw events for the correlation timeline, ordered per source IP."""
        async with self._open_read_connection() as connection:
            cursor = await connection.execute(TIMELINE_EVENTS_SQL, (since, limit))
            rows = await cursor.fetchall()
        return [dict(row) for row in rows]

    async def get_cached_stats(self) -> dict[str, dict[str, float | int]]:
        # A 1-second TTL avoids recomputing aggregate queries on every rapid dashboard
        # refresh while still keeping the stats effectively real-time.
        return await self._cache.get_or_set("stats", self._query_prediction_stats)

    async def get_cached_summary(self) -> dict[str, Any]:
        # Summary shares the same short-lived cache so repeated reads do not keep
        # hitting SQLite for identical aggregate work.
        return await self._cache.get_or_set("summary", self._query_prediction_summary)

    async def _writer_loop(self) -> None:
        buffered_entries: list[PredictionLogWrite] = []

        while not self._stopped.is_set() or not self._write_queue.empty():
            try:
                entry = await asyncio.wait_for(self._write_queue.get(), timeout=0.5)
                buffered_entries.append(entry)
            except asyncio.TimeoutError:
                entry = None

            while len(buffered_entries) < DATABASE_WRITE_BATCH_SIZE:
                try:
                    buffered_entries.append(self._write_queue.get_nowait())
                except asyncio.QueueEmpty:
                    break

            if buffered_entries and (
                len(buffered_entries) >= DATABASE_WRITE_BATCH_SIZE
                or entry is None
                or self._stopped.is_set()
            ):
                await self._flush_batch(buffered_entries)
                buffered_entries.clear()

    async def _cleanup_loop(self) -> None:
        while not self._stopped.is_set():
            await asyncio.sleep(DATABASE_CLEANUP_INTERVAL_SECONDS)
            await self._cleanup_old_rows()

    async def _flush_batch(self, entries: list[PredictionLogWrite]) -> None:
        connection = self._require_write_connection()

        # Executemany keeps per-row insert overhead low and avoids committing once
        # per packet during sustained capture.
        await connection.executemany(
            INSERT_LOG_SQL,
            [entry.to_db_tuple() for entry in entries],
        )
        await connection.commit()
        await self._cache.invalidate("stats", "summary")

    async def _cleanup_old_rows(self) -> None:
        connection = self._require_write_connection()
        await connection.execute(CLEANUP_SQL, (DATABASE_MAX_ROWS,))
        await connection.commit()
        await self._cache.invalidate("stats", "summary")

    async def _query_prediction_stats(self) -> dict[str, dict[str, float | int]]:
        stats = {
            to_display_classification(category): {"count": 0, "avg_confidence": 0.0}
            for category in THREAT_CATEGORIES
        }

        async with self._open_read_connection() as connection:
            cursor = await connection.execute(STATS_SQL)
            rows = await cursor.fetchall()

        for row in rows:
            classification = to_display_classification(row["classification"])
            current = stats.get(
                classification,
                {"count": 0, "avg_confidence": 0.0},
            )
            row_count = int(row["total"])
            row_average = float(row["avg_confidence"] or 0.0)
            next_count = current["count"] + row_count
            weighted_average = 0.0
            if next_count > 0:
                weighted_average = (
                    current["avg_confidence"] * current["count"]
                    + row_average * row_count
                ) / next_count
            stats[classification] = {
                "count": next_count,
                "avg_confidence": round(weighted_average, 1),
            }

        if NORMAL_DISPLAY_LABEL not in stats:
            stats[NORMAL_DISPLAY_LABEL] = {"count": 0, "avg_confidence": 0.0}

        return stats

    async def _query_prediction_summary(self) -> dict[str, Any]:
        stats = await self._query_prediction_stats()
        return {
            "total": sum(category_stats["count"] for category_stats in stats.values()),
            "categories": stats,
        }

    async def _configure_connection(self, connection: aiosqlite.Connection) -> None:
        connection.row_factory = aiosqlite.Row
        await connection.execute("PRAGMA journal_mode=WAL;")
        await connection.execute("PRAGMA synchronous=NORMAL;")

    def _open_read_connection(self) -> aiosqlite.Connection:
        return _ConfiguredConnection(self.database_path, self._configure_connection)

    def _require_write_connection(self) -> aiosqlite.Connection:
        if self._write_connection is None:
            raise RuntimeError("Prediction store has not been started.")
        return self._write_connection


class _ConfiguredConnection:
    def __init__(
        self,
        database_path: Path,
        configurator: Callable[[aiosqlite.Connection], Awaitable[None]]
    ) -> None:
        self.database_path = database_path
        self.configurator = configurator
        self.connection: aiosqlite.Connection | None = None

    async def __aenter__(self) -> aiosqlite.Connection:
        self.connection = await aiosqlite.connect(self.database_path)
        await self.configurator(self.connection)
        return self.connection

    async def __aexit__(self, exc_type: Any, exc: Any, exc_tb: Any) -> None:
        if self.connection is not None:
            await self.connection.close()
