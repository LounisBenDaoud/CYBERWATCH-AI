from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from backend.db.crud import AsyncPredictionStore, PredictionLogWrite
from backend.utils.timeline import build_campaigns


def _db_time(value: datetime) -> datetime:
    """Store timestamps the same way PredictionLogWrite.to_db_tuple does."""
    return value.replace(tzinfo=None) if value.tzinfo else value


def _make_event(
    src_ip: str = "10.0.0.5",
    dst_ip: str = "192.168.1.10",
    timestamp: datetime | None = None,
    classification: str = "PortScan",
    rule_id: str | None = None,
    confidence: float = 90.0,
    protocol: str = "TCP",
) -> dict[str, object]:
    return {
        "id": timestamp.hour * 100 + timestamp.minute if timestamp else 0,
        "timestamp": timestamp.isoformat(timespec="seconds") if timestamp else datetime(2026, 1, 1).isoformat(timespec="seconds"),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "classification": classification,
        "confidence": confidence,
        "rule_id": rule_id,
    }


def test_build_campaigns_groups_by_gap() -> None:
    base = datetime(2026, 1, 1, 1, 0, 0)
    events = [
        _make_event(timestamp=base),
        _make_event(timestamp=base + timedelta(seconds=8), classification="BruteForce"),
        _make_event(timestamp=base + timedelta(seconds=32), classification="WebAttack", rule_id="nikto-user-agent"),
        # Gap of 15 minutes > default 10 → new campaign.
        _make_event(timestamp=base + timedelta(minutes=15), classification="BruteForce"),
    ]
    campaigns = build_campaigns(events, gap_minutes=10)
    assert len(campaigns) == 2
    first, second = campaigns
    assert first["event_count"] == 3
    assert second["event_count"] == 1
    assert first["started_at"] == base.isoformat(timespec="seconds")
    assert first["duration_seconds"] == 32
    assert set(first["classifications"]) == {"PortScan", "BruteForce", "WebAttack"}


def test_build_campaigns_keeps_sources_separate() -> None:
    base = datetime(2026, 1, 1, 1, 0, 0)
    events = [
        _make_event(src_ip="10.0.0.5", timestamp=base),
        _make_event(src_ip="10.0.0.6", timestamp=base + timedelta(seconds=1)),
        _make_event(src_ip="10.0.0.5", timestamp=base + timedelta(seconds=2)),
    ]
    campaigns = build_campaigns(events)
    assert len(campaigns) == 2
    by_src = {c["src_ip"]: c for c in campaigns}
    assert by_src["10.0.0.5"]["event_count"] == 2
    assert by_src["10.0.0.6"]["event_count"] == 1


def test_build_campaigns_collects_attack_techniques() -> None:
    base = datetime(2026, 1, 1, 1, 0, 0)
    events = [
        _make_event(timestamp=base, classification="PortScan"),
        _make_event(timestamp=base + timedelta(seconds=5), classification="WebAttack", rule_id="nikto-user-agent"),
        _make_event(timestamp=base + timedelta(seconds=9), classification="WebAttack", rule_id="nikto-user-agent"),
    ]
    campaigns = build_campaigns(events)
    assert len(campaigns) == 1
    techniques = campaigns[0]["techniques"]
    ids = {t["technique_id"] for t in techniques}
    assert ids == {"T1046", "T1595.002"}


def test_build_campaigns_excludes_normal_traffic() -> None:
    base = datetime(2026, 1, 1, 1, 0, 0)
    events = [
        _make_event(timestamp=base, classification="Normal"),
        _make_event(timestamp=base + timedelta(seconds=1), classification="PortScan"),
        _make_event(timestamp=base + timedelta(seconds=2), classification="Normal"),
    ]
    campaigns = build_campaigns(events)
    assert len(campaigns) == 1
    assert campaigns[0]["event_count"] == 1
    assert campaigns[0]["classifications"] == {"PortScan": 1}


def test_build_campaigns_empty_and_configurable_gap() -> None:
    assert build_campaigns([]) == []
    base = datetime(2026, 1, 1, 1, 0, 0)
    events = [
        _make_event(timestamp=base),
        _make_event(timestamp=base + timedelta(minutes=3)),
    ]
    # 3-minute gap splits when the threshold is 1 minute.
    assert len(build_campaigns(events, gap_minutes=1)) == 2
    assert len(build_campaigns(events, gap_minutes=10)) == 1


def test_build_campaigns_dst_ips_and_confidence() -> None:
    base = datetime(2026, 1, 1, 1, 0, 0)
    events = [
        _make_event(timestamp=base, dst_ip="192.168.1.10", confidence=80.0),
        _make_event(timestamp=base + timedelta(seconds=10), dst_ip="192.168.1.11", confidence=95.0),
    ]
    campaign = build_campaigns(events)[0]
    assert campaign["dst_ips"] == ["192.168.1.10", "192.168.1.11"]
    assert campaign["avg_confidence"] == 87.5


def test_timeline_endpoint_returns_campaigns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi.testclient import TestClient
    import backend.main as main_module
    from backend.main import app

    monkeypatch.setattr(main_module, "DATABASE_PATH", tmp_path / "timeline.db")

    async def seed() -> None:
        store = AsyncPredictionStore(tmp_path / "timeline.db")
        await store.start()
        now = datetime.now(timezone.utc)
        entries = [
            PredictionLogWrite(
                timestamp=_db_time(now - timedelta(seconds=40)),
                src_ip="10.9.9.9",
                dst_ip="192.168.1.10",
                protocol="TCP",
                classification="PortScan",
                confidence=95.0,
            ),
            PredictionLogWrite(
                timestamp=_db_time(now - timedelta(seconds=10)),
                src_ip="10.9.9.9",
                dst_ip="192.168.1.10",
                protocol="TCP",
                classification="BruteForce",
                confidence=97.0,
            ),
            PredictionLogWrite(
                timestamp=_db_time(now - timedelta(seconds=5)),
                src_ip="10.8.8.8",
                dst_ip="192.168.1.20",
                protocol="HTTP",
                classification="WebAttack",
                confidence=88.0,
                rule_id="nikto-user-agent",
            ),
        ]
        await store.enqueue_prediction_logs(entries)
        await asyncio.sleep(1.2)
        await store.stop()

    asyncio.run(seed())

    with TestClient(app) as client:
        payload = client.get("/timeline", params={"minutes": 60}).json()
        assert payload["total_campaigns"] == 2
        assert payload["total_events"] == 3
        by_src = {c["src_ip"]: c for c in payload["campaigns"]}
        campaign = by_src["10.9.9.9"]
        assert campaign["event_count"] == 2
        assert [e["classification"] for e in campaign["events"]] == ["PortScan", "BruteForce"]
        assert any(t["technique_id"] == "T1046" for t in campaign["techniques"])

        nikto = by_src["10.8.8.8"]
        assert nikto["events"][0]["attack_technique_id"] == "T1595.002"

        filtered = client.get("/timeline", params={"minutes": 60, "src_ip": "10.9.9.9"}).json()
        assert filtered["total_campaigns"] == 1
        assert filtered["campaigns"][0]["src_ip"] == "10.9.9.9"

        gap_split = client.get("/timeline", params={"minutes": 60, "gap_minutes": 0.05}).json()
        assert gap_split["total_campaigns"] == 3
