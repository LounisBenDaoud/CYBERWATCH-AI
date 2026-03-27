from __future__ import annotations

from pathlib import Path
import sys

import joblib
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from model.preprocess import LABEL_ENCODER_PATH, MODEL_DIR, SCALER_PATH, load_test_split_for_model

MODEL_PATH = MODEL_DIR / "threat_model.pkl"
CONFUSION_MATRIX_PATH = MODEL_DIR / "confusion_matrix.png"


def evaluate_model(
    model_path: Path = MODEL_PATH,
    scaler_path: Path = SCALER_PATH,
    label_encoder_path: Path = LABEL_ENCODER_PATH,
    confusion_matrix_path: Path = CONFUSION_MATRIX_PATH
) -> Path:
    classifier = joblib.load(model_path)
    if hasattr(classifier, "n_jobs"):
        classifier.n_jobs = 1
    scaler = joblib.load(scaler_path)
    label_encoder = joblib.load(label_encoder_path)

    x_test, y_test = load_test_split_for_model(
        scaler=scaler,
        label_encoder=label_encoder,
        model_feature_names=classifier.feature_names_in_,
    )

    y_pred = classifier.predict(x_test)
    print(f"Holdout accuracy: {accuracy_score(y_test, y_pred):.4f}")
    print("Test classification report:")
    print(
        classification_report(
            y_test,
            y_pred,
            labels=list(range(len(label_encoder.classes_))),
            target_names=label_encoder.classes_,
            zero_division=0,
        )
    )

    matrix = confusion_matrix(y_test, y_pred)
    plt.figure(figsize=(10, 8))
    sns.heatmap(
        matrix,
        annot=True,
        fmt="d",
        cmap="mako",
        xticklabels=label_encoder.classes_,
        yticklabels=label_encoder.classes_,
    )
    plt.title("CyberWatch AI Confusion Matrix")
    plt.xlabel("Predicted label")
    plt.ylabel("True label")
    plt.tight_layout()

    confusion_matrix_path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(confusion_matrix_path, dpi=200, bbox_inches="tight")
    plt.close()
    print(f"Saved confusion matrix to {confusion_matrix_path}")
    return confusion_matrix_path


if __name__ == "__main__":
    evaluate_model()
