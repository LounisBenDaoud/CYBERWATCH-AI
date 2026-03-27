from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

import joblib
import pandas as pd

from backend.utils.labels import to_display_classification
from model.preprocess import (
    LABEL_ENCODER_PATH,
    SCALER_PATH,
    expected_model_features,
    prepare_inference_frame,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MODEL_PATH = PROJECT_ROOT / "model" / "threat_model.pkl"


@dataclass(slots=True)
class ModelArtifacts:
    model: Any
    scaler: Any
    label_encoder: Any
    feature_names: Sequence[str]


def _load_joblib_artifact(path: Path) -> Any:
    # Memory-mapping large artifacts lets multiple workers share file-backed pages
    # instead of duplicating them eagerly in RAM.
    try:
        return joblib.load(path, mmap_mode="r")
    except (TypeError, ValueError):
        return joblib.load(path)


def load_model_artifacts(
    model_path: Path = MODEL_PATH,
    scaler_path: Path = SCALER_PATH,
    label_encoder_path: Path = LABEL_ENCODER_PATH
) -> ModelArtifacts:
    missing_files = [
        path for path in [model_path, scaler_path, label_encoder_path] if not path.exists()
    ]

    if missing_files:
        missing = ", ".join(str(path) for path in missing_files)
        raise RuntimeError(
            "Missing trained model artifacts. "
            f"Run `python model/train.py` before starting the backend. Missing: {missing}"
        )

    model = _load_joblib_artifact(model_path)
    if hasattr(model, "n_jobs"):
        model.n_jobs = 1
    model_feature_names = tuple(model.feature_names_in_)
    if model_feature_names != expected_model_features():
        raise RuntimeError(
            "Loaded model artifacts do not match the CICIDS2017 feature contract. "
            "Run `python model/train.py` after placing the CICIDS2017 CSV files under "
            "data/CICIDS2017/."
        )

    return ModelArtifacts(
        model=model,
        scaler=_load_joblib_artifact(scaler_path),
        label_encoder=_load_joblib_artifact(label_encoder_path),
        feature_names=model_feature_names,
    )


def predict_features(
    artifacts: ModelArtifacts, feature_payload: Mapping[str, object]
) -> dict[str, object]:
    return predict_batch(artifacts, [feature_payload])[0]


def predict_batch(
    artifacts: ModelArtifacts,
    feature_payloads: Sequence[Mapping[str, object]]
) -> list[dict[str, object]]:
    if not feature_payloads:
        return []

    prepared_frame = prepare_inference_frame(
        pd.DataFrame(list(feature_payloads)),
        scaler=artifacts.scaler,
        model_feature_names=artifacts.feature_names
    )

    # Predicting a batch at once avoids repeated pandas/scikit-learn setup for every
    # packet and materially lowers CPU usage under sustained traffic.
    predicted_indices = artifacts.model.predict(prepared_frame)
    predicted_probabilities = artifacts.model.predict_proba(prepared_frame)
    classifications = artifacts.label_encoder.inverse_transform(predicted_indices)

    return [
        {
            "classification": to_display_classification(classification),
            "confidence": round(float(probabilities.max() * 100), 1),
        }
        for classification, probabilities in zip(classifications, predicted_probabilities)
    ]
