from __future__ import annotations

import asyncio
from datetime import datetime
from pathlib import Path

import pytest

from backend.db.crud import AsyncPredictionStore, PredictionLogWrite
from backend.schemas.prediction import PredictionLogRead


@pytest.fixture()
def store_path(tmp_path: Path) -> Path:
    return tmp_path / "prediction_logs.db"


def test_rule_id_persists_and_round_trips(store_path: Path) -> None:
    async def scenario() -> list[dict[str, object]]:
        store = AsyncPredictionStore(store_path)
        await store.start()
        await store.enqueue_prediction_logs([
            PredictionLogWrite(
                timestamp=datetime.now(),
                src_ip="10.0.0.9",
                dst_ip="192.168.1.10",
                protocol="TCP",
                classification="WebAttack",
                confidence=99.0,
                rule_id="nikto-user-agent",
            ),
        ])
        # Give the writer loop a moment to flush the batch.
        await asyncio.sleep(1.2)
        rows = await store.fetch_prediction_logs(limit=5, offset=0)
        await store.stop()
        return rows

    rows = asyncio.run(scenario())
    assert len(rows) == 1
    assert rows[0]["rule_id"] == "nikto-user-agent"


def test_rule_id_migration_on_legacy_database(store_path: Path) -> None:
    async def create_legacy() -> None:
        store = AsyncPredictionStore(store_path)
        await store.start()
        await store.enqueue_prediction_logs([
            PredictionLogWrite(
                timestamp=datetime.now(),
                src_ip="10.0.0.1",
                dst_ip="192.168.1.10",
                protocol="TCP",
                classification="PortScan",
                confidence=96.0,
            ),
        ])
        await asyncio.sleep(1.2)
        await store.stop()

    asyncio.run(create_legacy())

    # Reopening exercises the ALTER TABLE path against the pre-migration file.
    async def reopen() -> list[dict[str, object]]:
        store = AsyncPredictionStore(store_path)
        await store.start()
        rows = await store.fetch_prediction_logs(limit=5, offset=0)
        await store.stop()
        return rows

    rows = asyncio.run(reopen())
    assert rows[0]["rule_id"] is None


def test_log_row_uses_rule_specific_attack_mapping(store_path: Path) -> None:
    """A stored behavior row maps via its rule, not its category."""
    row = {
        "id": 1,
        "timestamp": datetime.now(),
        "src_ip": "10.0.0.9",
        "dst_ip": "192.168.1.10",
        "protocol": "TCP",
        "classification": "WebAttack",
        "confidence": 99.0,
        "rule_id": "nikto-user-agent",
    }
    parsed = PredictionLogRead.model_validate(row)
    assert parsed.attack_technique_id == "T1595.002"
    assert parsed.attack_technique_name == "Active Scanning: Vulnerability Scanning"
    assert parsed.attack_tactic == "Reconnaissance"


def test_log_row_without_rule_uses_category_mapping() -> None:
    row = {
        "id": 2,
        "timestamp": datetime.now(),
        "src_ip": "10.0.0.1",
        "dst_ip": "192.168.1.10",
        "protocol": "TCP",
        "classification": "PortScan",
        "confidence": 96.0,
        "rule_id": None,
    }
    parsed = PredictionLogRead.model_validate(row)
    assert parsed.attack_technique_id == "T1046"
    assert parsed.attack_tactic == "Discovery"
