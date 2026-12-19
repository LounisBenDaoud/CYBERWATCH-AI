from __future__ import annotations

import os

TRUE_VALUES = {"1", "true", "yes", "on"}


def env_flag(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in TRUE_VALUES


PERFORMANCE_MODE = env_flag("PERFORMANCE_MODE", default=False)

# Capping the capture queue prevents long-running sessions from growing memory usage
# when packet processing falls behind live traffic.
CAPTURE_QUEUE_MAXSIZE = 500
# Performance mode samples at most one packet every 200ms to reduce parser churn.
CAPTURE_RATE_LIMIT_SECONDS = 0.2 if PERFORMANCE_MODE else 0.0

# Batched inference amortizes pandas/scikit-learn overhead across multiple packets.
INFERENCE_BATCH_SIZE = 16 if PERFORMANCE_MODE else 32
INFERENCE_BATCH_INTERVAL_SECONDS = 0.5

# Batched SQLite writes reduce commit pressure and fsync overhead on the host.
DATABASE_WRITE_BATCH_SIZE = 50
DATABASE_MAX_ROWS = 10_000
DATABASE_CLEANUP_INTERVAL_SECONDS = 30.0
DATABASE_CACHE_TTL_SECONDS = 1.0

# Alert correlation timeline: events from the same source IP within this many
# minutes are grouped into one attack campaign. Configurable via env var.
TIMELINE_SESSION_GAP_MINUTES = float(os.getenv("CYBERWATCH_TIMELINE_GAP_MINUTES", "10"))
TIMELINE_MAX_EVENTS = 2000

# Throttling websocket pushes keeps per-client network and render work bounded.
WEBSOCKET_CLIENT_THROTTLE_SECONDS = 1.0
