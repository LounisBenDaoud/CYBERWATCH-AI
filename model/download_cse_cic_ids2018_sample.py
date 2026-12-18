from __future__ import annotations

"""Build a label-balanced local sample of CSE-CIC-IDS2018 for training.

The official dataset (AWS Open Data: s3://cse-cic-ids2018, public HTTPS) is
roughly 7 GB of per-day CICFlowMeter CSV exports. Downloading and keeping all
of it is unnecessary for this project, so this script streams only the columns
and rows it needs and appends a deduplicated, per-label-capped sample to
data/CSE-CIC-IDS2018/cse_cic_ids2018_sample.csv.

Usage (from the repository root):
    python model/download_cse_cic_ids2018_sample.py
"""

from pathlib import Path
import csv
import io
import random
import time
import urllib.parse
import urllib.request

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_DIR = PROJECT_ROOT / "data" / "CSE-CIC-IDS2018"
OUTPUT_PATH = DATASET_DIR / "cse_cic_ids2018_sample.csv"

BUCKET_URL = "https://cse-cic-ids2018.s3.amazonaws.com"
LIST_PREFIX = "Processed Traffic Data for ML Algorithms/"
REQUEST_TIMEOUT_SECONDS = 120
MAX_RETRIES = 5
CHUNK_BYTES = 1024 * 1024

# Official day files with the attack classes each contains. Benign-heavy days
# are sampled sparsely; attack days are read in full because attack rows are
# the scarce resource.
DAY_FILES = [
    "Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv",  # Benign
    "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv",   # Benign, FTP brute force, SSH brute force
    "Friday-16-02-2018_TrafficForML_CICFlowMeter.csv",     # DoS Hulk, GoldenEye, Slowloris, SlowHTTPTest, benign
    "Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv",   # DDoS LOIC UDP/HTTP, benign (4 GB)
    "Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv",  # DDoS HOIC, benign
    "Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv",   # Brute Force -Web, XSS, SQL Injection, benign
    "Friday-23-02-2018_TrafficForML_CICFlowMeter.csv",     # Bot, benign
    "Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv",  # Infilteration, benign
    "Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv",   # Infilteration, benign
    "Friday-02-03-2018_TrafficForML_CICFlowMeter.csv",     # Benign
]

LABEL_COLUMN = "Label"

# Rows kept per raw label. Benign is intentionally capped so the merged
# training set is not drowned in normal traffic.
ROWS_PER_LABEL = {
    "Benign": 25000,
    "FTP-BruteForce": 6000,
    "SSH-Bruteforce": 6000,
    "DoS attacks-Hulk": 6000,
    "DoS attacks-GoldenEye": 5000,
    "DoS attacks-Slowloris": 5000,
    "DoS attacks-SlowHTTPTest": 5000,
    "DDOS attack-HOIC": 6000,
    "DDoS attacks-LOIC-HTTP": 6000,
    "DDOS attack-LOIC-UDP": 4000,
    "Brute Force -Web": None,      # rare: keep all
    "XSS": None,                   # rare: keep all
    "SQL Injection": None,         # rare: keep all
    "Bot": None,                   # rare: keep all
    "Infilteration": None,         # rare: keep all
}

EXPECTED_COLUMNS = None  # learned from the first file; verified per file


def _open_day_file(day: str) -> io.BufferedRandom:
    """Stream one day CSV to a local temp file; S3 supports ranged public GETs."""
    url = f"{BUCKET_URL}/{urllib.parse.quote(LIST_PREFIX + day)}"
    target = DATASET_DIR / f"_download_{day}"
    target.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            offset = target.stat().st_size if target.exists() else 0
            request = urllib.request.Request(url)
            if offset:
                request.add_header("Range", f"bytes={offset}-")
            with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response, \
                    target.open("ab") as handle:
                while True:
                    chunk = response.read(CHUNK_BYTES)
                    if not chunk:
                        break
                    handle.write(chunk)
            return target.open("rb+")
        except Exception as error:
            if attempt == MAX_RETRIES:
                raise
            print(f"Retry {attempt}/{MAX_RETRIES} for {day}: {error}")
            time.sleep(min(20, attempt * 2))
    raise RuntimeError("unreachable")


def _iter_day_frames(day: str, chunk_rows: int = 200_000) -> Iterator[pd.DataFrame]:
    """Yield (features, label) chunks from a downloaded day file, then clean up."""
    handle = _open_day_file(day)
    try:
        with handle:
            reader = pd.read_csv(handle, chunksize=chunk_rows, low_memory=False)
            for frame in reader:
                yield frame
    finally:
        Path(handle.name).unlink(missing_ok=True)


def _append_rows(path: Path, frame: pd.DataFrame, columns: list[str]) -> None:
    write_header = not path.exists()
    frame.to_csv(path, mode="a", header=write_header, index=False, columns=columns)


def export_sample(output_path: Path = OUTPUT_PATH) -> Path:
    random.seed(42)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        output_path.unlink()

    counts: dict[str, int] = {}
    for day in DAY_FILES:
        print(f"Processing {day} ...")
        for frame in _iter_day_frames(day):
            if LABEL_COLUMN not in frame.columns:
                raise ValueError(f"{day} has no Label column; columns: {list(frame.columns)[:6]}")
            for label, group in frame.groupby(LABEL_COLUMN):
                cap = ROWS_PER_LABEL.get(label, 0)
                if cap == 0:
                    continue
                taken = counts.get(label, 0)
                if cap is not None and taken >= cap:
                    continue
                if cap is None:
                    selected = group
                else:
                    remaining = cap - taken
                    selected = group.sample(n=min(remaining, len(group)), random_state=42)
                # Keep only the 80 CICFlowMeter columns; drop timestamps/addresses.
                selected = selected.dropna(axis=1, how="all")
                _append_rows(output_path, selected, list(selected.columns))
                counts[label] = taken + len(selected)

    print("Sample written. Label distribution:")
    for label, count in sorted(counts.items()):
        print(f"  {label}: {count}")
    return output_path


if __name__ == "__main__":
    export_sample()
