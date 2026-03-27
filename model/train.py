from __future__ import annotations

from pathlib import Path
import sys

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from model.preprocess import MODEL_DIR, THREAT_CATEGORIES, load_and_preprocess_datasets

MODEL_PATH = MODEL_DIR / "threat_model.pkl"


def train_model(model_path: Path = MODEL_PATH) -> Path:
    x_train, x_test, y_train, y_test, label_encoder, _scaler = (
        load_and_preprocess_datasets(save_artifacts=True)
    )

    classifier = RandomForestClassifier(
        n_estimators=300,
        random_state=42,
        n_jobs=1,
        class_weight="balanced_subsample",
        min_samples_leaf=2,
    )
    classifier.fit(x_train, y_train)

    train_predictions = classifier.predict(x_train)
    test_predictions = classifier.predict(x_test)

    print(f"Training accuracy: {accuracy_score(y_train, train_predictions):.4f}")
    print(f"Holdout accuracy: {accuracy_score(y_test, test_predictions):.4f}")
    print("Training classification report:")
    print(
        classification_report(
            y_train,
            train_predictions,
            labels=list(range(len(label_encoder.classes_))),
            target_names=label_encoder.classes_,
            zero_division=0,
        )
    )

    print("Holdout classification report:")
    print(
        classification_report(
            y_test,
            test_predictions,
            labels=list(range(len(label_encoder.classes_))),
            target_names=label_encoder.classes_,
            zero_division=0,
        )
    )

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(classifier, model_path)
    print(f"Saved trained model to {model_path}")
    print(f"Threat categories: {', '.join(THREAT_CATEGORIES)}")
    return model_path


if __name__ == "__main__":
    train_model()
