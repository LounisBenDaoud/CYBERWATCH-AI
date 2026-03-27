from __future__ import annotations

from fastapi import APIRouter, Request

router = APIRouter(tags=["stats"])


@router.get("/stats")
async def get_stats(request: Request) -> dict[str, dict[str, float | int]]:
    return await request.app.state.db.get_cached_stats()


@router.get("/summary")
async def get_summary(request: Request) -> dict[str, object]:
    return await request.app.state.db.get_cached_summary()
