"""Cross-dataset generalization evaluation.

The random row-level holdout inside one merged sample can reward
memorization: near-identical flows exist on both sides of the split. This
script measures the opposite direction — train on one dataset epoch and test
on the other, with no row ever shared:

  - train on CICIDS2017, test on CSE-CIC-IDS2018
  - train on CSE-CIC-IDS2018, test on CICIDS2017

The gap between these numbers and the in-sample holdout is the honest
generalization story.
"""

from __future__ import annotations

from pathlib import Path
import sys

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.preprocessing import LabelEncoder, StandardScaler

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from model.preprocess import (
    DATA_DIR,
    THREAT_CATEGORIES,
    load_grouped_cicids_dataset,
    scale_numeric_features,
)

DIR_2017 = DATA_DIR / "CICIDS2017"
DIR_2018 = DATA_DIR / "CSE-CIC-IDS2018"


def _load(dataset_dir: Path) -> tuple[pd.DataFrame, pd.Series]:
    return load_grouped_cicids_dataset(dataset_dir, drop_exact_duplicates=True)


def _run_direction(name: str, train_dir: Path, test_dir: Path) -> None:
    print(f"\n{'=' * 60}\n{name}: train on {train_dir.name}, test on {test_dir.name}\n{'=' * 60}")

    x_train_raw, y_train = _load(train_dir)
    x_test_raw, y_test = _load(test_dir)
    print(f"train rows: {len(x_train_raw)} | test rows: {len(x_test_raw)}")

    # Scaler and encoder are fit on the training epoch only; the test epoch is
    # transformed, never fitted.
    x_train, x_test, scaler = scale_numeric_features(x_train_raw, x_test_raw)
    encoder = LabelEncoder().fit(THREAT_CATEGORIES)
    y_train_enc = encoder.transform(y_train)
    y_test_enc = encoder.transform(y_test)

    classifier = RandomForestClassifier(
        n_estimators=300,
        random_state=42,
        n_jobs=1,
        class_weight="balanced_subsample",
        min_samples_leaf=2,
    )
    classifier.fit(x_train, y_train_enc)
    predictions = classifier.predict(x_test)

    present_labels = sorted(set(y_test_enc) | set(predictions))
    present_names = encoder.inverse_transform(present_labels)
    print(f"Cross-dataset accuracy: {accuracy_score(y_test_enc, predictions):.4f}")
    print(f"Macro F1 (all classes): {f1_score(y_test_enc, predictions, average='macro', zero_division=0):.4f}")
    print(
        classification_report(
            y_test_enc,
            predictions,
            labels=present_labels,
            target_names=list(present_names),
            zero_division=0,
        )
    )


def run_generalization_eval() -> None:
    _run_direction("2017 -> 2018", DIR_2017, DIR_2018)
    _run_direction("2018 -> 2017", DIR_2018, DIR_2017)


if __name__ == "__main__":
    run_generalization_eval()
