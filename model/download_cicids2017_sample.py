from __future__ import annotations

from math import ceil
from pathlib import Path
import json
import random
import time
import urllib.parse
import urllib.request

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_DIR = PROJECT_ROOT / "data" / "CICIDS2017"
OUTPUT_PATH = DATASET_DIR / "cicids2017_viewer_sample.csv"

DATASET_SERVER_URL = "https://datasets-server.huggingface.co/filter"
DATASET_NAME = "c01dsnap/CIC-IDS2017"
PAGE_SIZE = 100
REQUEST_TIMEOUT_SECONDS = 120
MAX_RETRIES = 5

SAMPLE_SPECS = [
    {"name": "BENIGN", "where": "\" Label\"='BENIGN'", "target_rows": 15000},
    {"name": "DDoS", "where": "\" Label\"='DDoS'", "target_rows": 4000},
    {"name": "DoS Hulk", "where": "\" Label\"='DoS Hulk'", "target_rows": 4000},
    {
        "name": "DoS GoldenEye",
        "where": "\" Label\"='DoS GoldenEye'",
        "target_rows": 3000,
    },
    {
        "name": "DoS slowloris",
        "where": "\" Label\"='DoS slowloris'",
        "target_rows": 2000,
    },
    {
        "name": "DoS Slowhttptest",
        "where": "\" Label\"='DoS Slowhttptest'",
        "target_rows": 2000,
    },
    {"name": "PortScan", "where": "\" Label\"='PortScan'", "target_rows": 5000},
    {"name": "Bot", "where": "\" Label\"='Bot'", "target_rows": None},
    {
        "name": "FTP-Patator",
        "where": "\" Label\"='FTP-Patator'",
        "target_rows": 3000,
    },
    {
        "name": "SSH-Patator",
        "where": "\" Label\"='SSH-Patator'",
        "target_rows": 3000,
    },
    {
        "name": "Web Attack - Brute Force",
        "where": "\" Label\" LIKE 'Web Attack % Brute Force'",
        "target_rows": None,
    },
    {
        "name": "Web Attack - XSS",
        "where": "\" Label\" LIKE 'Web Attack % XSS'",
        "target_rows": None,
    },
    {
        "name": "Web Attack - Sql Injection",
        "where": "\" Label\" LIKE 'Web Attack % Sql Injection'",
        "target_rows": None,
    },
    {
        "name": "Infiltration",
        "where": "\" Label\"='Infiltration'",
        "target_rows": None,
    },
    {"name": "Heartbleed", "where": "\" Label\"='Heartbleed'", "target_rows": None},
]


def _build_url(where: str, offset: int, length: int) -> str:
    return DATASET_SERVER_URL + "?" + urllib.parse.urlencode(
        {
            "dataset": DATASET_NAME,
            "config": "default",
            "split": "train",
            "where": where,
            "offset": str(offset),
            "length": str(length),
        }
    )


def _fetch_json(where: str, offset: int, length: int) -> dict[str, object]:
    last_error: Exception | None = None
    url = _build_url(where, offset, length)

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            with urllib.request.urlopen(url, timeout=REQUEST_TIMEOUT_SECONDS) as response:
                return json.load(response)
        except Exception as exc:
            last_error = exc
            sleep_seconds = min(20, attempt * 2)
            print(
                f"Retry {attempt}/{MAX_RETRIES} for offset={offset}, length={length}: {exc}"
            )
            time.sleep(sleep_seconds)

    raise RuntimeError(f"Failed to fetch CICIDS2017 rows from {url}") from last_error


def _discover_total_rows(where: str) -> int:
    payload = _fetch_json(where, offset=0, length=1)
    return int(payload.get("num_rows_total", 0))


def _choose_offsets(total_rows: int, target_rows: int, page_size: int) -> list[int]:
    if total_rows <= 0:
        return []

    if target_rows >= total_rows:
        return list(range(0, total_rows, page_size))

    page_count = max(1, ceil(target_rows / page_size))
    max_offset = max(total_rows - page_size, 0)
    if page_count == 1:
        return [max_offset // 2]

    offsets = {
        min(max_offset, round(index * max_offset / (page_count - 1)))
        for index in range(page_count)
    }
    return sorted(offsets)


def _sample_rows(where: str, target_rows: int | None) -> pd.DataFrame:
    total_rows = _discover_total_rows(where)
    if total_rows == 0:
        return pd.DataFrame()

    desired_rows = total_rows if target_rows is None else min(target_rows, total_rows)
    frames: list[pd.DataFrame] = []
    offsets = _choose_offsets(total_rows, desired_rows, PAGE_SIZE)

    print(
        f"Sampling {desired_rows} rows from {total_rows} matching `{where}` "
        f"across {len(offsets)} page requests."
    )

    for offset in offsets:
        payload = _fetch_json(where, offset=offset, length=PAGE_SIZE)
        rows = payload.get("rows", [])
        if not rows:
            continue
        frame = pd.DataFrame(row["row"] for row in rows)
        frames.append(frame)

    if not frames:
        return pd.DataFrame()

    sampled = pd.concat(frames, ignore_index=True)
    if len(sampled) > desired_rows:
        sampled = sampled.iloc[:desired_rows].copy()
    return sampled


def export_cicids2017_viewer_sample(output_path: Path = OUTPUT_PATH) -> Path:
    random.seed(42)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    frames: list[pd.DataFrame] = []
    for spec in SAMPLE_SPECS:
        frame = _sample_rows(
            where=spec["where"],
            target_rows=spec["target_rows"],
        )
        if frame.empty:
            print(f"Skipped {spec['name']}: no rows returned.")
            continue
        print(f"Collected {len(frame)} rows for {spec['name']}.")
        frames.append(frame)

    if not frames:
        raise RuntimeError("No CICIDS2017 rows were downloaded from the dataset viewer API.")

    combined = pd.concat(frames, ignore_index=True)
    combined = combined.sample(frac=1.0, random_state=42).reset_index(drop=True)
    combined.to_csv(output_path, index=False)

    label_column = next(
        (column_name for column_name in combined.columns if column_name.strip().lower() == "label"),
        None,
    )
    print(f"Saved {len(combined)} rows to {output_path}")
    if label_column is not None:
        print("Label distribution:")
        safe_counts = combined[label_column].map(lambda value: ascii(str(value))).value_counts(dropna=False)
        print(safe_counts)

    return output_path


if __name__ == "__main__":
    export_cicids2017_viewer_sample()
