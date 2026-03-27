from __future__ import annotations

from fastapi import APIRouter, Request

router = APIRouter(tags=["capture"])


@router.get("/capture/status")
async def get_capture_status(request: Request) -> dict[str, object]:
    return request.app.state.traffic_source.status()
