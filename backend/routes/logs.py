from __future__ import annotations

import asyncio

from fastapi import APIRouter, Query, Request

from backend.schemas.prediction import PredictionLogListResponse, PredictionLogRead

router = APIRouter(tags=["logs"])


@router.get("/logs", response_model=PredictionLogListResponse)
async def list_prediction_logs(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> PredictionLogListResponse:
    store = request.app.state.db
    items, total = await asyncio.gather(
        store.fetch_prediction_logs(limit=limit, offset=offset),
        store.count_prediction_logs(),
    )
    return PredictionLogListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[PredictionLogRead.model_validate(item) for item in items]
    )
