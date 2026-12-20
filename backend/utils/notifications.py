from __future__ import annotations

import asyncio
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
import ssl
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from backend.config import (
    WEBHOOK_DEDUP_MAX_ENTRIES,
    WEBHOOK_DEDUP_TTL_SECONDS,
    WEBHOOK_FAILURE_COOLDOWN_SECONDS,
    WEBHOOK_FORMAT,
    WEBHOOK_MAX_ATTEMPTS,
    WEBHOOK_MIN_SEVERITY,
    WEBHOOK_QUEUE_MAXSIZE,
    WEBHOOK_RATE_LIMIT_SECONDS,
    WEBHOOK_RETRY_BACKOFF_SECONDS,
    WEBHOOK_TIMEOUT_SECONDS,
    WEBHOOK_URL,
)
from backend.utils.attack_map import attack_payload, severity_for

logger = logging.getLogger("cyberwatch.notifications")

SEVERITY_ORDER = {"": 0, "medium": 1, "high": 2}


@dataclass(slots=True)
class NotificationEvent:
    """One candidate alert. Built from feed payload items, never Normal/Benign
    only because severity metadata gates eligibility."""
    timestamp: str
    src_ip: str
    dst_ip: str
    protocol: str
    classification: str
    confidence: float
    rule_id: str | None
    detection_source: str


def is_eligible(event: NotificationEvent, min_severity: str = WEBHOOK_MIN_SEVERITY) -> bool:
    """Eligibility derives solely from rule/category severity metadata. Model
    confidence is deliberately not consulted."""
    severity = severity_for(event.classification, event.rule_id)
    return SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER.get(min_severity, 2)


def redact_url(url: str) -> str:
    """Log-safe form of the webhook URL: scheme/host shown, any credentials,
    path beyond the first segment, and the whole query string removed. Discord
    webhook tokens live in the path; never render them."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if parts.port:
            host = f"{host}:{parts.port}"
        return f"{parts.scheme}://{host}/[redacted]"
    except ValueError:
        return "[unparseable-url]"


def build_payload(
    event: NotificationEvent,
    fmt: str = WEBHOOK_FORMAT,
) -> dict[str, Any]:
    """Minimal generic payload; 'discord' switches to a single-embed message.
    No credentials or raw packet payloads — metadata only."""
    attack = attack_payload(event.classification, event.rule_id)
    technique = (
        f"{attack['attack_technique_id']} {attack['attack_technique_name']}"
        if attack["attack_technique_id"] else None
    )
    if fmt == "discord":
        return {
            "embeds": [{
                "title": f"CyberWatch AI alert: {event.classification}",
                "description": (
                    f"{event.src_ip} -> {event.dst_ip} ({event.protocol})"
                ),
                "color": 0xCC2936,
                "fields": [
                    {"name": "Rule", "value": event.rule_id or "(model)", "inline": True},
                    {"name": "Source", "value": event.detection_source, "inline": True},
                    {"name": "Technique", "value": technique or "None", "inline": True},
                    {"name": "Time (UTC)", "value": event.timestamp, "inline": False},
                ],
                "timestamp": _ensure_z(event.timestamp),
            }],
        }
    return {
        "source": "cyberwatch-ai",
        "event_id": event.timestamp,
        "timestamp": event.timestamp,
        "src_ip": event.src_ip,
        "dst_ip": event.dst_ip,
        "protocol": event.protocol,
        "classification": event.classification,
        "rule_id": event.rule_id,
        "detection_source": event.detection_source,
        "technique_id": attack["attack_technique_id"],
        "severity": severity_for(event.classification, event.rule_id),
    }


def _ensure_z(timestamp: str) -> str:
    if timestamp.endswith("Z") or "+" in timestamp[10:]:
        return timestamp
    return timestamp + "Z"


class _Deduplicator:
    """Bounded TTL dedup keyed on (rule_id/classification, src, dst)."""

    def __init__(self, ttl: float, max_entries: int) -> None:
        self._ttl = ttl
        self._max = max_entries
        self._seen: dict[tuple[str, str, str], float] = {}

    def is_duplicate(self, event: NotificationEvent, now: float) -> bool:
        key = (event.rule_id or event.classification, event.src_ip, event.dst_ip)
        self._evict(now)
        if key in self._seen:
            return True
        self._seen[key] = now
        return False

    def _evict(self, now: float) -> None:
        horizon = now - self._ttl
        expired = [k for k, ts in self._seen.items() if ts < horizon]
        for key in expired:
            del self._seen[key]
        while len(self._seen) >= self._max:
            oldest = min(self._seen, key=self._seen.get)  # type: ignore[arg-type]
            del self._seen[oldest]


def _post_json(url: str, body: bytes, timeout: float) -> int:
    """Blocking HTTP POST in a worker thread. Uses default TLS verification,
    never follows redirects (redirects could relay credentials/path tokens)."""

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802
            return None

    context = ssl.create_default_context()
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "CyberWatchAI/1.0"},
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            return int(response.status)
    except urllib.error.HTTPError as exc:
        # HTTPError is a response, not a transport failure: return its status.
        return int(exc.code)


class WebhookNotifier:
    """Non-blocking notification pipeline. Failure or slowness here can never
    stall capture, inference, logging or the dashboard: producers use
    try_put_nowait and the worker swallows its own errors."""

    def __init__(
        self,
        url: str = WEBHOOK_URL,
        fmt: str = WEBHOOK_FORMAT,
        *,
        queue_maxsize: int = WEBHOOK_QUEUE_MAXSIZE,
        timeout: float = WEBHOOK_TIMEOUT_SECONDS,
        max_attempts: int = WEBHOOK_MAX_ATTEMPTS,
        retry_backoff: float = WEBHOOK_RETRY_BACKOFF_SECONDS,
        failure_cooldown: float = WEBHOOK_FAILURE_COOLDOWN_SECONDS,
        rate_limit: float = WEBHOOK_RATE_LIMIT_SECONDS,
        dedup_ttl: float = WEBHOOK_DEDUP_TTL_SECONDS,
        dedup_max: int = WEBHOOK_DEDUP_MAX_ENTRIES,
    ) -> None:
        self._url = url
        self._fmt = fmt
        self._enabled = bool(url)
        self._queue: asyncio.Queue[NotificationEvent] = asyncio.Queue(maxsize=queue_maxsize)
        self._timeout = timeout
        self._max_attempts = max_attempts
        self._retry_backoff = retry_backoff
        self._failure_cooldown = failure_cooldown
        self._rate_limit = rate_limit
        self._dedup = _Deduplicator(dedup_ttl, dedup_max)
        self._worker: asyncio.Task[None] | None = None
        self._closing = False
        self._last_send = 0.0
        self._paused_until = 0.0
        self.dropped_count = 0
        self.sent_count = 0
        self.failed_count = 0
        self._failed_attempts = 0
        self.suppressed_count = 0

    # ---- producer side (called from the feed loop) ----

    def submit(self, event: NotificationEvent) -> None:
        """Never blocks, never raises. Queue overflow drops the oldest event.
        Deduplication happens here so a duplicate never occupies a queue slot."""
        if not self._enabled or self._closing:
            return
        if not is_eligible(event):
            return
        now = time.monotonic()
        # Dedup marks the key as seen here, before delivery: if this event is
        # later dropped (overflow, failed delivery) an identical follow-up
        # within the TTL is still suppressed. Accepted trade-off — the
        # alternative (marking after success) needs delivery-time bookkeeping.
        if self._dedup.is_duplicate(event, now):
            self.suppressed_count += 1
            return
        try:
            self._queue.put_nowait(event)
        except asyncio.QueueFull:
            with suppress(asyncio.QueueEmpty):
                self._queue.get_nowait()
            self.dropped_count += 1
            with suppress(asyncio.QueueFull, asyncio.QueueEmpty):
                self._queue.put_nowait(event)

    # ---- lifecycle ----

    def start(self) -> None:
        if self._enabled and self._worker is None:
            self._worker = asyncio.create_task(self._run(), name="webhook-notifier")

    async def stop(self, drain_timeout: float = 5.0) -> None:
        """Graceful shutdown: allow in-flight attempt and a bounded drain,
        then cancel. An idle worker exits immediately via a sentinel, so an
        empty queue never burns the full drain timeout."""
        self._closing = True
        worker = self._worker
        if worker is None:
            return
        with suppress(asyncio.QueueFull):
            self._queue.put_nowait(None)  # sentinel: unblocks an idle worker
        try:
            await asyncio.wait_for(asyncio.shield(worker), timeout=drain_timeout)
            return
        except (asyncio.TimeoutError, asyncio.CancelledError):
            pass
        worker.cancel()
        with suppress(asyncio.CancelledError, Exception):
            await worker
        self._worker = None

    # ---- consumer side ----

    async def _run(self) -> None:
        while True:
            # stop() sends None as a shutdown sentinel; typing ignores the mixed
            # element type because only sentinel or NotificationEvent arrive.
            event = await self._queue.get()  # type: ignore[misc]
            if event is None:
                return
            pause = self._paused_until - time.monotonic()
            if pause > 0:
                await asyncio.sleep(min(pause, self._failure_cooldown))
            wait = self._rate_limit - (time.monotonic() - self._last_send)
            if wait > 0:
                await asyncio.sleep(wait)
            await self._deliver(event)

    async def _deliver(self, event: NotificationEvent) -> None:
        body = json.dumps(build_payload(event, self._fmt)).encode("utf-8")
        for attempt in range(1, self._max_attempts + 1):
            try:
                status = await asyncio.to_thread(
                    _post_json, self._url, body, self._timeout
                )
            except Exception as exc:
                # Broad by design: http.client.HTTPException (BadStatusLine,
                # IncompleteRead, ...) derives from Exception, not OSError — a
                # garbled response must degrade to a failed attempt, never kill
                # the worker. Details are not logged: they may echo URL material.
                logger.warning("webhook delivery error: %s", type(exc).__name__)
                status = 0
            if 200 <= status < 300:
                self.sent_count += 1
                self._last_send = time.monotonic()
                self._paused_until = 0.0
                self._failed_attempts = 0
                return
            retryable = status == 0 or status >= 500
            if not retryable or attempt >= self._max_attempts:
                break
            await asyncio.sleep(self._retry_backoff)
        self.failed_count += 1
        self._failed_attempts += 1
        logger.warning(
            "webhook delivery failed after %d attempt(s); last status=%s url=%s",
            attempt, status or "transport-error", redact_url(self._url),
        )
        if self._failed_attempts >= 2:
            self._paused_until = time.monotonic() + self._failure_cooldown

    @property
    def enabled(self) -> bool:
        return self._enabled


# Shared instance for the feed loop; inert unless CYBERWATCH_WEBHOOK_URL is set.
notifier = WebhookNotifier()
