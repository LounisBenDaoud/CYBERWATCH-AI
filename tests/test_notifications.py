from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from backend.utils.notifications import (
    NotificationEvent,
    WebhookNotifier,
    build_payload,
    is_eligible,
    redact_url,
)


def _event(
    classification: str = "Exploit",
    rule_id: str | None = "known-exploit-probe",
    src_ip: str = "10.0.0.9",
    dst_ip: str = "192.168.1.10",
    confidence: float = 55.0,
) -> NotificationEvent:
    return NotificationEvent(
        timestamp="2026-12-20T00:00:00Z",
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol="TCP",
        classification=classification,
        confidence=confidence,
        rule_id=rule_id,
        detection_source="behavior" if rule_id else "model",
    )


# ---- eligibility (severity metadata, never model confidence) ----

def test_high_severity_rules_are_eligible() -> None:
    assert is_eligible(_event(rule_id="syn-rate-spike", classification="DoS"))
    assert is_eligible(_event(rule_id="repeated-c2-beacon", classification="Botnet"))


def test_medium_severity_not_eligible_at_high_threshold() -> None:
    assert not is_eligible(_event(rule_id="vertical-port-scan", classification="PortScan"))


def test_model_high_severity_without_rule_is_eligible() -> None:
    assert is_eligible(_event(rule_id=None, classification="DoS/DDoS"))


def test_normal_and_benign_never_eligible() -> None:
    assert not is_eligible(_event(rule_id=None, classification="Normal"))
    assert not is_eligible(_event(rule_id=None, classification="Benign"))


def test_low_confidence_does_not_block_and_high_confidence_does_not_promote() -> None:
    # Confidence is irrelevant to eligibility in both directions.
    assert is_eligible(_event(confidence=1.0))
    assert not is_eligible(
        _event(rule_id="vertical-port-scan", classification="PortScan", confidence=99.9)
    )


def test_unknown_rule_or_category_not_eligible() -> None:
    assert not is_eligible(_event(rule_id="brand-new-rule", classification="Exploit"))
    assert not is_eligible(_event(rule_id=None, classification="SomeNewLabel"))


# ---- disabled mode ----

def test_disabled_notifier_never_enqueues() -> None:
    n = WebhookNotifier(url="")
    n.submit(_event())
    assert n._queue.empty()
    assert not n.enabled
    n.start()  # must not spawn a worker
    assert n._worker is None


# ---- payload / redaction ----

def test_generic_payload_is_minimal_metadata() -> None:
    payload = build_payload(_event(), "json")
    assert payload["classification"] == "Exploit"
    assert payload["severity"] == "high"
    assert "evidence" not in payload and "payload" not in payload


def test_discord_payload_uses_embeds() -> None:
    payload = build_payload(_event(), "discord")
    assert len(payload["embeds"]) == 1
    assert "CyberWatch" in payload["embeds"][0]["title"]


def test_redact_url_hides_path_and_query() -> None:
    redacted = redact_url("https://discord.com/api/webhooks/12345/secret-token?wait=true")
    assert "secret-token" not in redacted
    assert "12345" not in redacted
    assert redacted.startswith("https://discord.com/")


# ---- deduplication ----

def test_identical_event_within_ttl_is_suppressed() -> None:
    n = WebhookNotifier(url="http://127.0.0.1:9/receive", rate_limit=0.0)
    n.submit(_event())
    n.submit(_event())
    assert n._queue.qsize() == 1


def test_different_sources_are_not_deduplicated() -> None:
    n = WebhookNotifier(url="http://127.0.0.1:9/receive", rate_limit=0.0)
    n.submit(_event(src_ip="10.0.0.1"))
    n.submit(_event(src_ip="10.0.0.2"))
    assert n._queue.qsize() == 2


# ---- queue overflow ----

def test_queue_overflow_drops_oldest_without_blocking() -> None:
    n = WebhookNotifier(url="http://127.0.0.1:9/receive", queue_maxsize=2, rate_limit=0.0)
    for i in range(5):
        n.submit(_event(src_ip=f"10.0.0.{i}"))
    assert n._queue.qsize() == 2
    assert n.dropped_count == 3


# ---- worker behavior against a local receiver ----

class _Receiver(BaseHTTPRequestHandler):
    status = 200
    delay = 0.0
    requests: list[dict] = []

    def do_POST(self):  # noqa: N802
        if self.delay:
            import time as _t
            _t.sleep(self.delay)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        type(self).requests.append(json.loads(body.decode("utf-8")))
        self.send_response(type(self).status)
        self.end_headers()

    def log_message(self, *args):  # noqa: N802
        pass


@pytest.fixture()
def receiver():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Receiver)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _Receiver.requests = []
    _Receiver.status = 200
    _Receiver.delay = 0.0
    yield f"http://127.0.0.1:{server.server_address[1]}/hook"
    server.shutdown()
    server.server_close()


def test_delivers_eligible_event(receiver) -> None:
    async def scenario() -> WebhookNotifier:
        n = WebhookNotifier(url=receiver, rate_limit=0.0)
        n.start()
        n.submit(_event())
        await n.stop(drain_timeout=5.0)
        return n

    n = asyncio.run(scenario())
    assert n.sent_count == 1
    assert len(_Receiver.requests) == 1
    assert _Receiver.requests[0]["classification"] == "Exploit"


def test_4xx_is_permanent_failure_no_retry(receiver) -> None:
    _Receiver.status = 400

    async def scenario() -> WebhookNotifier:
        n = WebhookNotifier(url=receiver, rate_limit=0.0, max_attempts=3)
        n.start()
        n.submit(_event())
        await n.stop(drain_timeout=5.0)
        return n

    n = asyncio.run(scenario())
    assert n.sent_count == 0
    assert n.failed_count == 1
    assert len(_Receiver.requests) == 1  # no retries on 4xx


def test_5xx_retries_up_to_max_attempts(receiver) -> None:
    _Receiver.status = 500

    async def scenario() -> WebhookNotifier:
        n = WebhookNotifier(
            url=receiver, rate_limit=0.0, max_attempts=2, retry_backoff=0.01
        )
        n.start()
        n.submit(_event())
        await n.stop(drain_timeout=5.0)
        return n

    n = asyncio.run(scenario())
    assert n.failed_count == 1
    assert len(_Receiver.requests) == 2


def test_timeout_is_bounded(receiver) -> None:
    _Receiver.delay = 30.0  # far beyond the notifier timeout

    async def scenario() -> WebhookNotifier:
        n = WebhookNotifier(url=receiver, rate_limit=0.0, timeout=0.2, max_attempts=1)
        n.start()
        n.submit(_event())
        await n.stop(drain_timeout=10.0)
        return n

    n = asyncio.run(scenario())
    assert n.failed_count == 1
    assert n.sent_count == 0


def test_disabled_notifier_makes_no_requests(receiver) -> None:
    async def scenario() -> None:
        n = WebhookNotifier(url="")
        n.start()
        n.submit(_event())
        await n.stop()

    asyncio.run(scenario())
    assert len(_Receiver.requests) == 0


def test_shutdown_after_stop_is_inert(receiver) -> None:
    async def scenario() -> None:
        n = WebhookNotifier(url=receiver, rate_limit=0.0)
        n.start()
        await n.stop()
        n.submit(_event())  # after closing: silently ignored
        assert n._queue.empty()

    asyncio.run(scenario())


def test_transport_failure_to_dead_port_does_not_crash_worker() -> None:
    async def scenario() -> WebhookNotifier:
        n = WebhookNotifier(
            url="http://127.0.0.1:9/hook",  # discard port, connection refused
            rate_limit=0.0,
            max_attempts=1,
            failure_cooldown=0.01,
        )
        n.start()
        n.submit(_event())
        await n.stop(drain_timeout=10.0)
        return n

    n = asyncio.run(scenario())
    assert n.failed_count == 1
    assert n.sent_count == 0


class _GarbledReceiver(BaseHTTPRequestHandler):
    """Responds to the first POST with a malformed HTTP response, then validly
    to later ones. Exercises the http.client.HTTPException path: a garbled
    response must cost one failed attempt, never kill the worker."""

    requests = 0
    valid_bodies: list[dict] = []

    def do_POST(self):  # noqa: N802
        type(self).requests += 1
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if type(self).requests == 1:
            # Raw garbage on the socket -> client sees BadStatusLine.
            self.wfile.write(b"NOT-HTTP/1.1 garbage\r\n\r\n")
            return
        type(self).valid_bodies.append(json.loads(body.decode("utf-8")))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):  # noqa: N802
        pass


def test_worker_survives_malformed_response_and_delivers_later() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _GarbledReceiver)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _GarbledReceiver.requests = 0
    _GarbledReceiver.valid_bodies = []
    url = f"http://127.0.0.1:{server.server_address[1]}/hook"
    try:
        async def scenario() -> WebhookNotifier:
            n = WebhookNotifier(
                url=url, rate_limit=0.0, max_attempts=1, failure_cooldown=0.0
            )
            n.start()
            n.submit(_event(src_ip="10.0.0.1"))
            await asyncio.sleep(0.5)  # let the garbled attempt fail
            n.submit(_event(src_ip="10.0.0.2"))  # worker must still be alive
            await n.stop(drain_timeout=5.0)
            return n

        n = asyncio.run(scenario())
        assert n.failed_count == 1
        assert n.sent_count == 1  # worker survived and delivered the next event
        assert len(_GarbledReceiver.valid_bodies) == 1
    finally:
        server.shutdown()
        server.server_close()


def test_idle_shutdown_exits_fast() -> None:
    """stop() with an empty queue must return well under the drain timeout
    via the sentinel."""

    async def scenario() -> float:
        n = WebhookNotifier(url="http://127.0.0.1:9/hook")
        n.start()
        loop = asyncio.get_running_loop()
        started = loop.time()
        await n.stop(drain_timeout=5.0)
        return loop.time() - started

    elapsed = asyncio.run(scenario())
    assert elapsed < 1.0, f"idle shutdown took {elapsed:.2f}s; sentinel not working"
