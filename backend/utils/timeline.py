from __future__ import annotations

from datetime import datetime, timedelta

from backend.utils.labels import NORMAL_DISPLAY_LABEL
from backend.utils.attack_map import attack_payload


# An "attack campaign" is a sequence of events from the same source IP where
# consecutive events are at most `gap_minutes` apart. A silence longer than
# that starts a new campaign.

def parse_db_timestamp(raw: str) -> datetime:
    """Parse timestamps as stored by PredictionLogWrite (isoformat seconds)."""
    return datetime.fromisoformat(raw)


def build_campaigns(
    events: list[dict[str, object]],
    *,
    gap_minutes: float = 10.0,
) -> list[dict[str, object]]:
    """Group prediction-log rows into per-source attack campaigns.

    Events must carry the prediction_logs columns. Rows are sessionized per
    src_ip with a gap threshold, sorted chronologically, and summarized
    (duration, classifications, ATT&CK techniques, event count).
    """
    gap = timedelta(minutes=gap_minutes)

    # Benign traffic dominates real captures (75 Normal events in a quiet
    # minute is typical); campaigns are attack narratives, so drop benign
    # rows before sessionizing.
    events = [e for e in events if str(e["classification"]) != NORMAL_DISPLAY_LABEL]

    # Sort once by (src_ip, timestamp); each source's events are then a
    # contiguous slice that only needs a linear pass.
    ordered = sorted(
        events,
        key=lambda e: (str(e["src_ip"]), str(e["timestamp"])),
    )

    campaigns: list[dict[str, object]] = []
    current: list[dict[str, object]] = []
    current_src: str | None = None

    def close_campaign() -> None:
        if not current:
            return
        campaigns.append(_summarize(current, current_src or "unknown", gap))

    for event in ordered:
        src = str(event["src_ip"])
        ts = parse_db_timestamp(str(event["timestamp"]))

        if current and (src != current_src or ts - parse_db_timestamp(str(current[-1]["timestamp"])) > gap):
            close_campaign()
            current = []

        current.append(event)
        current_src = src

    close_campaign()
    return campaigns


def _summarize(
    events: list[dict[str, object]],
    src_ip: str,
    gap: timedelta,
) -> dict[str, object]:
    entries = [_event_entry(e) for e in events]

    timestamps = [parse_db_timestamp(str(e["timestamp"])) for e in events]
    started = min(timestamps)
    ended = max(timestamps)

    classifications: dict[str, int] = {}
    techniques: list[dict[str, str]] = []
    seen_techniques: set[str] = set()

    for entry in entries:
        classification = str(entry["classification"])
        classifications[classification] = classifications.get(classification, 0) + 1
        technique_id = entry.get("attack_technique_id")
        if technique_id and technique_id not in seen_techniques:
            seen_techniques.add(technique_id)
            techniques.append({
                "technique_id": technique_id,
                "technique_name": entry.get("attack_technique_name"),
                "tactic": entry.get("attack_tactic"),
            })

    # Confidence for the campaign: the mean confidence of its threat events.
    confidences = [float(e["confidence"]) for e in events]
    avg_confidence = round(sum(confidences) / len(confidences), 1)

    return {
        "src_ip": src_ip,
        "dst_ips": sorted({str(e["dst_ip"]) for e in events}),
        "event_count": len(events),
        "started_at": started.isoformat(timespec="seconds"),
        "ended_at": ended.isoformat(timespec="seconds"),
        "duration_seconds": round((ended - started).total_seconds()),
        "avg_confidence": avg_confidence,
        "classifications": classifications,
        "techniques": techniques,
        "events": entries,
    }


def _event_entry(event: dict[str, object]) -> dict[str, object]:
    classification = str(event["classification"])
    rule_id = event.get("rule_id")
    technique = attack_payload(classification, rule_id if rule_id else None)
    return {
        "id": event["id"],
        "timestamp": event["timestamp"],
        "dst_ip": event["dst_ip"],
        "protocol": event["protocol"],
        "classification": classification,
        "confidence": float(event["confidence"]),
        "rule_id": rule_id,
        "attack_technique_id": technique["attack_technique_id"],
        "attack_technique_name": technique["attack_technique_name"],
        "attack_tactic": technique["attack_tactic"],
    }
