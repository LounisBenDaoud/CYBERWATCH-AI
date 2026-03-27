from __future__ import annotations

import asyncio
from datetime import datetime

from fastapi import APIRouter, Request

from backend.db.crud import PredictionLogWrite
from backend.schemas.prediction import PredictionRequest, PredictionResponse
from backend.utils.model_loader import ModelArtifacts, predict_features
from model.preprocess import protocol_number_to_name

router = APIRouter(tags=["prediction"])


@router.post("/predict", response_model=PredictionResponse)
async def predict_connection(
    payload: PredictionRequest,
    request: Request,
) -> PredictionResponse:
    artifacts: ModelArtifacts = request.app.state.model_artifacts
    feature_payload = payload.feature_payload()
    prediction = await asyncio.to_thread(
        predict_features,
        artifacts,
        feature_payload,
    )
    timestamp = datetime.utcnow()
    protocol_name = payload.protocol or protocol_number_to_name(feature_payload.get("Protocol"))

    await request.app.state.db.enqueue_prediction_log(
        PredictionLogWrite(
            timestamp=timestamp,
            src_ip=payload.src_ip or "manual-input",
            dst_ip=payload.dst_ip or "manual-target",
            protocol=protocol_name.upper(),
            classification=str(prediction["classification"]),
            confidence=float(prediction["confidence"]),
        )
    )

    return PredictionResponse(
        classification=str(prediction["classification"]),
        confidence=float(prediction["confidence"]),
        timestamp=timestamp
    )
