from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.db.crud import AsyncPredictionStore
from backend.db.database import DATABASE_PATH
from backend.routes.capture import router as capture_router
from backend.routes.logs import router as logs_router
from backend.routes.predict import router as predict_router
from backend.routes.stats import router as stats_router
from backend.routes.timeline import router as timeline_router
from backend.utils.live_capture import TrafficSourceManager
from backend.utils.model_loader import load_model_artifacts
from backend.utils.notifications import notifier
from backend.websocket.feed import router as websocket_router
from backend.websocket.feed import run_feed


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.model_artifacts = load_model_artifacts()
    app.state.db = AsyncPredictionStore(DATABASE_PATH)
    await app.state.db.start()
    app.state.traffic_source = TrafficSourceManager()
    app.state.traffic_source.start()
    notifier.start()
    feed_task = asyncio.create_task(run_feed(app))

    try:
        yield
    finally:
        feed_task.cancel()
        with suppress(asyncio.CancelledError):
            await feed_task
        app.state.traffic_source.stop()
        await notifier.stop()
        await app.state.db.stop()


app = FastAPI(
    title="CyberWatch AI Backend",
    version="1.0.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://[::1]:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

app.include_router(predict_router)
app.include_router(logs_router)
app.include_router(stats_router)
app.include_router(timeline_router)
app.include_router(capture_router)
app.include_router(websocket_router)


@app.get("/")
def healthcheck() -> dict[str, str]:
    return {"status": "online"}
