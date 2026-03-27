from __future__ import annotations

from collections import deque
from functools import lru_cache
import random
from typing import Any

from model.preprocess import (
    BENIGN_LABEL,
    FEATURE_COLUMNS,
    THREAT_CATEGORIES,
    load_grouped_cicids_dataset,
    protocol_name_to_number,
    protocol_number_to_name,
)

THREAT_SCENARIOS = list(THREAT_CATEGORIES)
SCENARIO_SEQUENCE = [
    BENIGN_LABEL,
    BENIGN_LABEL,
    "DoS/DDoS",
    BENIGN_LABEL,
    "PortScan",
    BENIGN_LABEL,
    "BruteForce",
    "WebAttack",
    BENIGN_LABEL,
    "Botnet",
    "Exploit",
    "DoS/DDoS",
]
TARGETS = ["10.0.0.1", "10.0.0.12", "10.0.1.8", "172.16.0.10", "192.168.1.20"]
NORMAL_DESTINATIONS = ["104.18.32.47", "172.64.155.209", "151.101.1.69", *TARGETS]
SIMULATED_PROTOCOLS = {
    BENIGN_LABEL: ["TCP", "UDP"],
    "DoS/DDoS": ["TCP", "UDP", "ICMP"],
    "PortScan": ["TCP", "UDP"],
    "BruteForce": ["TCP"],
    "WebAttack": ["TCP"],
    "Botnet": ["TCP", "UDP"],
    "Exploit": ["TCP"],
}
MATCHED_TEMPLATE_TARGETS = {
    BENIGN_LABEL: 400,
    "DoS/DDoS": 280,
    "PortScan": 220,
    "BruteForce": 160,
    "WebAttack": 160,
    "Botnet": 120,
    "Exploit": 80,
}

_scenario_cycle: deque[str] = deque()


def random_ip(private: bool) -> str:
    if private:
        prefix = random.choice(["10.0.0", "10.0.1", "172.16.0", "192.168.1"])
    else:
        prefix = random.choice(["45.61.14", "83.97.201", "185.17.44", "203.0.113"])
    return f"{prefix}.{random.randint(2, 254)}"


def _python_scalar(value: Any) -> Any:
    return value.item() if hasattr(value, "item") else value


def _blank_feature_row() -> dict[str, float]:
    return {column: 0.0 for column in FEATURE_COLUMNS}


def _base_template(
    *,
    dst_port: int,
    protocol: str,
    flow_duration_us: float,
    fwd_packets: int,
    bwd_packets: int,
    fwd_length_mean: float,
    bwd_length_mean: float,
    syn_count: int,
    ack_count: int,
    psh_count: int,
    rst_count: int = 0,
    urg_count: int = 0,
    active_mean_us: float = 0.0,
    idle_mean_us: float = 0.0,
    init_fwd_window: int = 65535,
    init_bwd_window: int = 65535,
) -> dict[str, float]:
    row = _blank_feature_row()
    total_packets = max(fwd_packets + bwd_packets, 1)
    total_fwd_length = fwd_packets * fwd_length_mean
    total_bwd_length = bwd_packets * bwd_length_mean
    flow_duration_seconds = max(flow_duration_us / 1_000_000.0, 0.001)
    packet_lengths = (
        [fwd_length_mean] * max(fwd_packets, 1)
        + [bwd_length_mean] * max(bwd_packets, 0)
    )
    mean_packet_length = sum(packet_lengths) / len(packet_lengths)
    variance = (
        sum((packet_length - mean_packet_length) ** 2 for packet_length in packet_lengths)
        / len(packet_lengths)
    )

    row.update(
        {
            "Destination Port": float(dst_port),
            "Protocol": float(protocol_name_to_number(protocol)),
            "Flow Duration": float(flow_duration_us),
            "Total Fwd Packets": float(fwd_packets),
            "Total Backward Packets": float(bwd_packets),
            "Total Length of Fwd Packets": float(total_fwd_length),
            "Total Length of Bwd Packets": float(total_bwd_length),
            "Fwd Packet Length Max": float(fwd_length_mean * 1.35),
            "Fwd Packet Length Min": float(max(fwd_length_mean * 0.6, 1.0)),
            "Fwd Packet Length Mean": float(fwd_length_mean),
            "Fwd Packet Length Std": float(max(fwd_length_mean * 0.12, 0.0)),
            "Bwd Packet Length Max": float(bwd_length_mean * 1.35 if bwd_packets else 0.0),
            "Bwd Packet Length Min": float(max(bwd_length_mean * 0.6, 1.0) if bwd_packets else 0.0),
            "Bwd Packet Length Mean": float(bwd_length_mean if bwd_packets else 0.0),
            "Bwd Packet Length Std": float(max(bwd_length_mean * 0.14, 0.0) if bwd_packets else 0.0),
            "Flow Bytes/s": round((total_fwd_length + total_bwd_length) / flow_duration_seconds, 4),
            "Flow Packets/s": round(total_packets / flow_duration_seconds, 4),
            "Flow IAT Mean": float(flow_duration_us / max(total_packets - 1, 1)),
            "Flow IAT Std": float(flow_duration_us / max(total_packets * 3, 1)),
            "Flow IAT Max": float(flow_duration_us / max(total_packets // 2 or 1, 1)),
            "Flow IAT Min": float(max(flow_duration_us / max(total_packets * 12, 1), 0.0)),
            "Fwd IAT Total": float(flow_duration_us * 0.62 if fwd_packets > 1 else 0.0),
            "Fwd IAT Mean": float((flow_duration_us * 0.62) / max(fwd_packets - 1, 1) if fwd_packets > 1 else 0.0),
            "Fwd IAT Std": float(flow_duration_us / max(fwd_packets * 5, 1)),
            "Fwd IAT Max": float(flow_duration_us / max(fwd_packets // 2 or 1, 1)),
            "Fwd IAT Min": float(max(flow_duration_us / max(fwd_packets * 16, 1), 0.0)),
            "Bwd IAT Total": float(flow_duration_us * 0.38 if bwd_packets > 1 else 0.0),
            "Bwd IAT Mean": float((flow_duration_us * 0.38) / max(bwd_packets - 1, 1) if bwd_packets > 1 else 0.0),
            "Bwd IAT Std": float(flow_duration_us / max(max(bwd_packets, 1) * 6, 1) if bwd_packets else 0.0),
            "Bwd IAT Max": float(flow_duration_us / max(max(bwd_packets, 1) // 2 or 1, 1) if bwd_packets else 0.0),
            "Bwd IAT Min": float(max(flow_duration_us / max(max(bwd_packets, 1) * 18, 1), 0.0) if bwd_packets else 0.0),
            "Fwd PSH Flags": float(psh_count if protocol == "TCP" and fwd_packets else 0.0),
            "Bwd PSH Flags": float(max(psh_count - 1, 0) if protocol == "TCP" and bwd_packets else 0.0),
            "Fwd Header Length": float(max(fwd_packets, 1) * (20 if protocol == "TCP" else 8)),
            "Bwd Header Length": float(max(bwd_packets, 0) * (20 if protocol == "TCP" else 8)),
            "FIN Flag Count": float(1 if ack_count and protocol == "TCP" else 0),
            "SYN Flag Count": float(syn_count if protocol == "TCP" else 0),
            "RST Flag Count": float(rst_count if protocol == "TCP" else 0),
            "PSH Flag Count": float(psh_count if protocol == "TCP" else 0),
            "ACK Flag Count": float(ack_count if protocol == "TCP" else 0),
            "URG Flag Count": float(urg_count if protocol == "TCP" else 0),
            "Down/Up Ratio": float(round(bwd_packets / max(fwd_packets, 1), 4)),
            "Average Packet Size": float(mean_packet_length),
            "Avg Fwd Segment Size": float(fwd_length_mean),
            "Avg Bwd Segment Size": float(bwd_length_mean if bwd_packets else 0.0),
            "Packet Length Max": float(max(packet_lengths)),
            "Packet Length Min": float(min(packet_lengths)),
            "Packet Length Mean": float(mean_packet_length),
            "Packet Length Std": float(variance ** 0.5),
            "Packet Length Variance": float(variance),
            "Init_Win_bytes_forward": float(init_fwd_window if protocol == "TCP" else 0),
            "Init_Win_bytes_backward": float(init_bwd_window if protocol == "TCP" else 0),
            "act_data_pkt_fwd": float(max(fwd_packets - 1, 0)),
            "Active Mean": float(active_mean_us),
            "Active Std": float(active_mean_us * 0.18 if active_mean_us else 0.0),
            "Active Max": float(active_mean_us * 1.3 if active_mean_us else 0.0),
            "Active Min": float(active_mean_us * 0.7 if active_mean_us else 0.0),
            "Idle Mean": float(idle_mean_us),
            "Idle Std": float(idle_mean_us * 0.22 if idle_mean_us else 0.0),
            "Idle Max": float(idle_mean_us * 1.25 if idle_mean_us else 0.0),
            "Idle Min": float(idle_mean_us * 0.75 if idle_mean_us else 0.0),
        }
    )
    return row


def _fallback_templates() -> dict[str, list[dict[str, Any]]]:
    return {
        BENIGN_LABEL: [
            _base_template(
                dst_port=443,
                protocol="TCP",
                flow_duration_us=1_800_000,
                fwd_packets=14,
                bwd_packets=11,
                fwd_length_mean=118.0,
                bwd_length_mean=148.0,
                syn_count=2,
                ack_count=16,
                psh_count=7,
                active_mean_us=540_000,
                idle_mean_us=180_000,
            ),
            _base_template(
                dst_port=53,
                protocol="UDP",
                flow_duration_us=180_000,
                fwd_packets=4,
                bwd_packets=3,
                fwd_length_mean=74.0,
                bwd_length_mean=88.0,
                syn_count=0,
                ack_count=0,
                psh_count=0,
                active_mean_us=110_000,
                idle_mean_us=0.0,
            ),
        ],
        "DoS/DDoS": [
            _base_template(
                dst_port=80,
                protocol="TCP",
                flow_duration_us=240_000,
                fwd_packets=220,
                bwd_packets=3,
                fwd_length_mean=60.0,
                bwd_length_mean=54.0,
                syn_count=210,
                ack_count=6,
                psh_count=0,
                rst_count=2,
                active_mean_us=200_000,
                idle_mean_us=0.0,
            ),
            _base_template(
                dst_port=53,
                protocol="UDP",
                flow_duration_us=160_000,
                fwd_packets=180,
                bwd_packets=2,
                fwd_length_mean=72.0,
                bwd_length_mean=48.0,
                syn_count=0,
                ack_count=0,
                psh_count=0,
                active_mean_us=145_000,
                idle_mean_us=0.0,
            ),
        ],
        "PortScan": [
            _base_template(
                dst_port=3389,
                protocol="TCP",
                flow_duration_us=45_000,
                fwd_packets=3,
                bwd_packets=1,
                fwd_length_mean=52.0,
                bwd_length_mean=40.0,
                syn_count=3,
                ack_count=1,
                psh_count=0,
                rst_count=1,
                active_mean_us=45_000,
                idle_mean_us=0.0,
            ),
        ],
        "BruteForce": [
            _base_template(
                dst_port=22,
                protocol="TCP",
                flow_duration_us=900_000,
                fwd_packets=18,
                bwd_packets=12,
                fwd_length_mean=92.0,
                bwd_length_mean=110.0,
                syn_count=4,
                ack_count=14,
                psh_count=6,
                rst_count=1,
                active_mean_us=260_000,
                idle_mean_us=210_000,
            ),
        ],
        "WebAttack": [
            _base_template(
                dst_port=80,
                protocol="TCP",
                flow_duration_us=1_250_000,
                fwd_packets=22,
                bwd_packets=18,
                fwd_length_mean=140.0,
                bwd_length_mean=210.0,
                syn_count=2,
                ack_count=20,
                psh_count=12,
                active_mean_us=410_000,
                idle_mean_us=260_000,
            ),
        ],
        "Botnet": [
            _base_template(
                dst_port=8080,
                protocol="TCP",
                flow_duration_us=2_200_000,
                fwd_packets=16,
                bwd_packets=8,
                fwd_length_mean=96.0,
                bwd_length_mean=84.0,
                syn_count=2,
                ack_count=14,
                psh_count=4,
                active_mean_us=320_000,
                idle_mean_us=540_000,
            ),
        ],
        "Exploit": [
            _base_template(
                dst_port=443,
                protocol="TCP",
                flow_duration_us=1_600_000,
                fwd_packets=20,
                bwd_packets=26,
                fwd_length_mean=150.0,
                bwd_length_mean=210.0,
                syn_count=2,
                ack_count=24,
                psh_count=10,
                urg_count=1,
                active_mean_us=470_000,
                idle_mean_us=350_000,
            ),
        ],
    }


@lru_cache(maxsize=1)
def _load_category_templates() -> dict[str, list[dict[str, Any]]]:
    template_pool = {scenario: [] for scenario in THREAT_SCENARIOS}

    try:
        feature_frame, labels = load_grouped_cicids_dataset()
        feature_frame = feature_frame.loc[:, FEATURE_COLUMNS]
        for scenario in THREAT_SCENARIOS:
            scenario_rows = feature_frame.loc[labels == scenario]
            template_pool[scenario].extend(
                {
                    key: _python_scalar(value)
                    for key, value in row.items()
                }
                for row in scenario_rows.to_dict(orient="records")
            )
    except Exception:
        template_pool = _fallback_templates()

    try:
        from backend.utils.model_loader import load_model_artifacts, predict_batch

        artifacts = load_model_artifacts()
        matched_pool: dict[str, list[dict[str, Any]]] = {}
        rng = random.Random(42)

        for scenario, rows in template_pool.items():
            shuffled_rows = rows.copy()
            rng.shuffle(shuffled_rows)
            matched_rows: list[dict[str, Any]] = []
            target_count = min(MATCHED_TEMPLATE_TARGETS[scenario], len(shuffled_rows))

            for start_index in range(0, len(shuffled_rows), 256):
                batch_rows = shuffled_rows[start_index:start_index + 256]
                predictions = predict_batch(artifacts, batch_rows)
                matched_rows.extend(
                    row
                    for row, prediction in zip(batch_rows, predictions)
                    if prediction["classification"] == scenario
                )
                if len(matched_rows) >= target_count:
                    break

            matched_pool[scenario] = matched_rows[:target_count] if matched_rows else rows

        return matched_pool
    except Exception:
        return template_pool


def _refill_scenario_cycle() -> None:
    global _scenario_cycle

    next_cycle = SCENARIO_SEQUENCE.copy()
    random.shuffle(next_cycle)
    _scenario_cycle = deque(next_cycle)


def _next_scenario() -> str:
    if not _scenario_cycle:
        _refill_scenario_cycle()
    return _scenario_cycle.popleft()


def _jitter_int(value: Any, *, minimum: int = 0, spread: float = 0.2) -> int:
    base_value = int(float(value))
    delta = max(int(abs(base_value) * spread), 1)
    return max(minimum, base_value + random.randint(-delta, delta))


def _jitter_float(value: Any, *, minimum: float = 0.0, spread: float = 0.15) -> float:
    base_value = float(value)
    adjusted = base_value + random.uniform(-abs(base_value) * spread, abs(base_value) * spread)
    return round(max(adjusted, minimum), 4)


def _mutate_template(features: dict[str, Any], scenario: str) -> dict[str, Any]:
    mutated = dict(features)

    int_like_columns = {
        "Destination Port",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Fwd PSH Flags",
        "Bwd PSH Flags",
        "Fwd Header Length",
        "Bwd Header Length",
        "FIN Flag Count",
        "SYN Flag Count",
        "RST Flag Count",
        "PSH Flag Count",
        "ACK Flag Count",
        "URG Flag Count",
        "Init_Win_bytes_forward",
        "Init_Win_bytes_backward",
        "act_data_pkt_fwd",
    }

    for column, value in list(mutated.items()):
        if column in int_like_columns:
            mutated[column] = _jitter_int(value, minimum=0, spread=0.18)
        else:
            mutated[column] = _jitter_float(value, minimum=0.0, spread=0.18)

    mutated["Protocol"] = float(features.get("Protocol", protocol_name_to_number("tcp")))

    if scenario == BENIGN_LABEL:
        mutated["Destination Port"] = random.choice([53, 80, 123, 443, 993])
        mutated["Protocol"] = float(protocol_name_to_number(random.choice(SIMULATED_PROTOCOLS[scenario])))
    elif scenario == "DoS/DDoS":
        mutated["Destination Port"] = random.choice([53, 80, 443])
        mutated["Protocol"] = float(protocol_name_to_number(random.choice(SIMULATED_PROTOCOLS[scenario])))
        mutated["SYN Flag Count"] = max(mutated["SYN Flag Count"], random.randint(40, 220))
        mutated["Flow Packets/s"] = max(mutated["Flow Packets/s"], round(random.uniform(500, 2000), 4))
    elif scenario == "PortScan":
        mutated["Destination Port"] = random.choice([21, 22, 23, 25, 80, 135, 443, 445, 3389, 8080])
        mutated["SYN Flag Count"] = max(mutated["SYN Flag Count"], random.randint(2, 8))
        mutated["Total Backward Packets"] = min(mutated["Total Backward Packets"], random.randint(0, 2))
    elif scenario == "BruteForce":
        mutated["Destination Port"] = random.choice([21, 22, 23, 25])
        mutated["ACK Flag Count"] = max(mutated["ACK Flag Count"], random.randint(8, 20))
        mutated["RST Flag Count"] = max(mutated["RST Flag Count"], random.randint(0, 3))
    elif scenario == "WebAttack":
        mutated["Destination Port"] = random.choice([80, 443, 8080])
        mutated["PSH Flag Count"] = max(mutated["PSH Flag Count"], random.randint(4, 16))
        mutated["ACK Flag Count"] = max(mutated["ACK Flag Count"], random.randint(8, 22))
    elif scenario == "Botnet":
        mutated["Destination Port"] = random.choice([53, 8080, 8443])
        mutated["Flow Duration"] = max(mutated["Flow Duration"], random.uniform(900_000, 4_000_000))
        mutated["Idle Mean"] = max(mutated["Idle Mean"], random.uniform(300_000, 1_200_000))
    elif scenario == "Exploit":
        mutated["Destination Port"] = random.choice([443, 4444, 8080])
        mutated["URG Flag Count"] = max(mutated["URG Flag Count"], random.randint(0, 2))
        mutated["Average Packet Size"] = max(mutated["Average Packet Size"], random.uniform(120.0, 260.0))

    return mutated


def _build_display_metadata(features: dict[str, Any], scenario: str) -> dict[str, str]:
    protocol = protocol_number_to_name(features.get("Protocol")).upper()

    if scenario == BENIGN_LABEL:
        src_ip = random_ip(private=True)
        dst_ip = random.choice(NORMAL_DESTINATIONS)
    else:
        src_ip = random_ip(private=False)
        dst_ip = random.choice(TARGETS)

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "scenario_hint": scenario,
    }


def generate_simulated_connection() -> dict[str, Any]:
    scenario = _next_scenario()
    templates = _load_category_templates()
    template = random.choice(templates[scenario])
    features = _mutate_template(template, scenario)

    return {
        "features": features,
        "display": _build_display_metadata(features, scenario),
    }
