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

# --- Opt-in webhook notifications (disabled unless CYBERWATCH_WEBHOOK_URL is set) ---
# Generic JSON POST endpoint; CYBERWATCH_WEBHOOK_FORMAT=discord switches to
# Discord-compatible embed payloads. Secrets live in the environment only and
# must never be committed.
WEBHOOK_URL = os.getenv("CYBERWATCH_WEBHOOK_URL", "").strip()
WEBHOOK_FORMAT = os.getenv("CYBERWATCH_WEBHOOK_FORMAT", "json").strip().lower()
# Deliver only severity=="high" detections; Normal/Benign are never eligible.
WEBHOOK_MIN_SEVERITY = os.getenv("CYBERWATCH_WEBHOOK_MIN_SEVERITY", "high").strip().lower()
# Bounded queue: when full, oldest pending events are dropped rather than
# blocking capture, inference or logging.
WEBHOOK_QUEUE_MAXSIZE = 64
# Per-request timeout and retry budget. Retries only on connection errors and
# 5xx; 4xx responses are permanent failures (no retry).
WEBHOOK_TIMEOUT_SECONDS = 10.0
WEBHOOK_MAX_ATTEMPTS = 2
WEBHOOK_RETRY_BACKOFF_SECONDS = 2.0
# After this many consecutive failures the notifier pauses deliveries for a
# cooldown instead of hammering a dead endpoint.
WEBHOOK_FAILURE_COOLDOWN_SECONDS = 60.0
# Minimum spacing between deliveries to avoid flooding the receiver.
WEBHOOK_RATE_LIMIT_SECONDS = 5.0
# Deduplication: identical (rule_id/classification, src, dst) within this
# window is suppressed. Bounded store.
WEBHOOK_DEDUP_TTL_SECONDS = 300.0
WEBHOOK_DEDUP_MAX_ENTRIES = 1024
