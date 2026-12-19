from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator

from backend.utils.attack_map import attack_payload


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
    rule_id: str | None = None
    attack_technique_id: str | None = None
    attack_technique_name: str | None = None
    attack_tactic: str | None = None

    model_config = ConfigDict(from_attributes=True)

    @model_validator(mode="after")
    def attach_attack_mapping(self) -> "PredictionLogRead":
        # Mapping is derived, not stored: the log rows stay schema-stable even
        # when the ATT&CK tables gain techniques. The persisted rule_id (when
        # the row came from the behavior detector) gives the precise mapping;
        # model-only rows fall back to the category mapping.
        fields = attack_payload(self.classification, self.rule_id)
        self.attack_technique_id = fields["attack_technique_id"]
        self.attack_technique_name = fields["attack_technique_name"]
        self.attack_tactic = fields["attack_tactic"]
        return self


class PredictionLogListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[PredictionLogRead]


class TimelineEvent(BaseModel):
    id: int
    timestamp: datetime
    dst_ip: str
    protocol: str
    classification: str
    confidence: float
    rule_id: str | None = None
    attack_technique_id: str | None = None
    attack_technique_name: str | None = None
    attack_tactic: str | None = None


class TimelineTechnique(BaseModel):
    technique_id: str
    technique_name: str | None = None
    tactic: str | None = None


class TimelineCampaign(BaseModel):
    src_ip: str
    dst_ips: list[str]
    event_count: int
    started_at: datetime
    ended_at: datetime
    duration_seconds: int
    avg_confidence: float
    classifications: dict[str, int]
    techniques: list[TimelineTechnique]
    events: list[TimelineEvent]


class TimelineResponse(BaseModel):
    gap_minutes: float
    campaigns: list[TimelineCampaign]
    total_campaigns: int
    total_events: int


class ThreatStat(BaseModel):
    count: int
    avg_confidence: float
