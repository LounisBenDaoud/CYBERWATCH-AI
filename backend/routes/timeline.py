from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Query, Request

from backend.config import TIMELINE_SESSION_GAP_MINUTES, TIMELINE_MAX_EVENTS
from backend.schemas.prediction import TimelineCampaign, TimelineResponse
from backend.utils.timeline import build_campaigns

router = APIRouter(tags=["timeline"])


@router.get("/timeline", response_model=TimelineResponse)
async def get_timeline(
    request: Request,
    minutes: int = Query(
        default=120, ge=1, le=10_080,
        description="Look-back window for events, in minutes.",
    ),
    gap_minutes: float = Query(
        default=TIMELINE_SESSION_GAP_MINUTES,
        gt=0, le=1440,
        description="Max silence between events of one campaign, in minutes.",
    ),
    src_ip: str | None = Query(
        default=None,
        description="Restrict the timeline to a single source IP.",
    ),
) -> TimelineResponse:
    """Per-source attack campaigns built from recent prediction logs.

    Events from one source IP separated by no more than `gap_minutes` of
    silence are stitched into a single ordered campaign with a summary
    (duration, event count, classifications, ATT&CK techniques).
    """
    store = request.app.state.db
    since = datetime.now(timezone.utc) - timedelta(minutes=minutes)

    events = await store.fetch_timeline_events(
        since=since.isoformat(timespec="seconds"),
        limit=TIMELINE_MAX_EVENTS,
    )
    if src_ip is not None:
        events = [event for event in events if event["src_ip"] == src_ip]

    campaigns = [
        TimelineCampaign.model_validate(campaign)
        for campaign in build_campaigns(events, gap_minutes=gap_minutes)
    ]

    return TimelineResponse(
        gap_minutes=gap_minutes,
        campaigns=campaigns,
        total_campaigns=len(campaigns),
        total_events=sum(campaign.event_count for campaign in campaigns),
    )
