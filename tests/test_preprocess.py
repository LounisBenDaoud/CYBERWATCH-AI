"""Leakage-safety tests for the model preprocessing pipeline.

These pin the guarantees the honest-evaluation work depends on:
  - exact duplicate feature rows are dropped before any split
  - rare categories are no longer oversampled with replacement
  - the label encoder is fit on the fixed category list, never on test data
  - malformed CSV lines are skipped instead of failing the whole load
"""

import sys
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from model.preprocess import (
    FEATURE_COLUMNS,
    THREAT_CATEGORIES,
    fit_label_encoder,
    load_grouped_cicids_dataset,
)


def _flow_row(port: int, duration: float) -> dict[str, object]:
    # Minimal valid row for every canonical feature; the values besides the
    # identifying ones are irrelevant to the dedupe/split logic under test.
    row: dict[str, object] = {column: 0.0 for column in FEATURE_COLUMNS}
    row["Destination Port"] = port
    row["Flow Duration"] = duration
    row["Total Fwd Packets"] = 1
    return row


def _write_csv(path: Path, rows: list[dict[str, object]], label: str) -> None:
    frame = pd.DataFrame(rows)
    frame["Label"] = label
    path.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(path, index=False)


@pytest.fixture()
def dataset_dir(tmp_path: Path) -> Path:
    # Three identical DoS rows plus one unique; five identical BruteForce rows.
    dos_rows = [_flow_row(80, 1.0), _flow_row(80, 1.0), _flow_row(80, 1.0), _flow_row(81, 2.0)]
    brute_rows = [_flow_row(22, 3.0) for _ in range(5)]
    _write_csv(tmp_path / "dos.csv", dos_rows, "DOS HULK")
    _write_csv(tmp_path / "brute.csv", brute_rows, "SSH-PATATOR")
    return tmp_path


def test_exact_duplicates_are_dropped(dataset_dir: Path):
    features, labels = load_grouped_cicids_dataset(dataset_dir, drop_exact_duplicates=True)
    dos = features[labels == "DoS/DDoS"]
    brute = features[labels == "BruteForce"]
    assert len(dos) == 2, "identical DoS rows must collapse to unique rows"
    assert len(brute) == 1, "identical BruteForce rows must collapse to one row"
    assert features.duplicated().sum() == 0


def test_duplicates_kept_when_dedup_disabled(dataset_dir: Path):
    features, _ = load_grouped_cicids_dataset(dataset_dir, drop_exact_duplicates=False)
    # 4 identical DoS rows and 5 identical BruteForce rows: each group's last
    # unique row survives, so 3 + 4 = 7... actually 2 + 4 = 6 duplicate rows.
    assert features.duplicated().sum() == 6


def test_rare_categories_are_not_oversampled(dataset_dir: Path):
    features, labels = load_grouped_cicids_dataset(dataset_dir)
    brute = features[labels == "BruteForce"]
    assert len(brute) == 1, "oversampling must not fabricate rows for rare categories"


def test_label_encoder_fit_on_fixed_category_list():
    y_train = pd.Series(["DoS/DDoS"] * 3)
    y_test = pd.Series(["Benign"])
    _encoded_train, _encoded_test, encoder = fit_label_encoder(y_train, y_test)
    # Every category must encode, including ones absent from train and test.
    for category in THREAT_CATEGORIES:
        assert 0 <= encoder.transform([category])[0] < len(THREAT_CATEGORIES)
    assert list(encoder.classes_) == [str(c) for c in THREAT_CATEGORIES] or set(
        encoder.classes_
    ) == set(THREAT_CATEGORIES)


def test_malformed_csv_lines_are_skipped(tmp_path: Path):
    columns = ",".join(FEATURE_COLUMNS) + ",Label"
    good_row_1 = ",".join(["80"] + ["0"] * (len(FEATURE_COLUMNS) - 1)) + ",DOS HULK"
    good_row_2 = ",".join(["81"] + ["0"] * (len(FEATURE_COLUMNS) - 1)) + ",DOS HULK"
    broken_row = "not,a,valid,row"
    path = tmp_path / "broken.csv"
    path.write_text(
        "\n".join([columns, good_row_1, broken_row, good_row_2]), encoding="utf-8"
    )

    features, labels = load_grouped_cicids_dataset(tmp_path, drop_exact_duplicates=True)
    assert len(features) == 2
    assert set(labels) == {"DoS/DDoS"}


def test_unmapped_label_raises(tmp_path: Path):
    _write_csv(tmp_path / "unknown.csv", [_flow_row(80, 1.0)], "TOTALLY-UNKNOWN-LABEL")
    with pytest.raises(ValueError, match="unsupported"):
        load_grouped_cicids_dataset(tmp_path)
