from __future__ import annotations


BENIGN_MODEL_LABEL = "Benign"
NORMAL_DISPLAY_LABEL = "Normal"


def to_display_classification(label: object) -> str:
    text = str(label)
    if text == BENIGN_MODEL_LABEL:
        return NORMAL_DISPLAY_LABEL
    return text
