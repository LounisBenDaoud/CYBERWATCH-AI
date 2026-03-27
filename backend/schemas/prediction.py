from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator


FeatureValue = int | float | str


class PredictionRequest(BaseModel):
    features: dict[str, FeatureValue] | None = Field(
        default=None,
        description="CICIDS2017-style feature payload keyed by feature name.",
    )
    src_ip: str | None = None
    dst_ip: str | None = None
    protocol: str | None = None

    model_config = ConfigDict(extra="allow")

    @model_validator(mode="after")
    def validate_payload(self) -> "PredictionRequest":
        extra_fields = getattr(self, "__pydantic_extra__", {}) or {}
        if self.features or extra_fields:
            return self
        raise ValueError(
            "Provide a non-empty `features` object or send flat feature keys in the request body."
        )

    def feature_payload(self) -> dict[str, FeatureValue]:
        if self.features is not None:
            return dict(self.features)
        extra_fields = getattr(self, "__pydantic_extra__", {}) or {}
        return {key: value for key, value in extra_fields.items()}


class PredictionResponse(BaseModel):
    classification: str
    confidence: float
    timestamp: datetime


class PredictionLogRead(BaseModel):
    id: int
    timestamp: datetime
    src_ip: str
    dst_ip: str
    protocol: str
    classification: str
    confidence: float

    model_config = ConfigDict(from_attributes=True)


class PredictionLogListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[PredictionLogRead]


class ThreatStat(BaseModel):
    count: int
    avg_confidence: float
