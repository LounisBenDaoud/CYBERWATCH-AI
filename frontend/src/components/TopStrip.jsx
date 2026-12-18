import { memo, useEffect, useState } from "react";

/*
 * TopStrip — thin full-width status bar at the top of the Command Deck.
 *
 * Three zones:
 *   Left:   "CYBERWATCH AI" title + feed-status indicator dot
 *   Center: local time (mono) + date
 *   Right:  capture mode tag + visibility status
 */

const FEED_DOT = {
  live: { color: "bg-cd-safe", label: "LIVE" },
  connecting: { color: "bg-cd-ice", label: "SYNC" },
  reconnecting: { color: "bg-cd-warning", label: "RECON" },
  error: { color: "bg-cd-critical", label: "OFFLINE" }
};

const CAPTURE_LABELS = {
  live: "NET:LIVE",
  unavailable: "NET:OFF",
  stopped: "NET:OFF",
  initializing: "NET:INIT"
};

const TopStrip = memo(function TopStrip({
  feedStatus = "connecting",
  captureStatus = {},
  isPageVisible = true
}) {
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    if (!isPageVisible) return undefined;
    setNow(new Date());
    const timer = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(timer);
  }, [isPageVisible]);

  const timeLabel = now.toLocaleTimeString("en-GB", { hour12: false });
  const dateLabel = now
    .toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric" })
    .toUpperCase()
    .replace(",", "");

  const captureUnavailable = ["unavailable", "stopped"].includes(captureStatus.mode);
  const feed = captureUnavailable ? { color: "bg-cd-critical", label: "CAPTURE OFF" } : FEED_DOT[feedStatus] ?? FEED_DOT.connecting;
  const captureLabel = CAPTURE_LABELS[captureStatus.mode] ?? "NET:INIT";
  const visLabel = isPageVisible ? "UPD:ACTIVE" : "UPD:PAUSED";

  return (
    <header className="cd-strip cd-brackets flex items-center justify-between px-4 py-2 min-h-[48px]">
      {/* Left — title + feed status */}
      <div className="flex items-center gap-3">
        <h1 className="font-display text-sm font-bold tracking-[0.06em] text-cd-text sm:text-base">
          CYBERWATCH AI
        </h1>
        <div className="cd-divider-v h-4 mx-1 opacity-40" />
        <div className="flex items-center gap-1.5">
          <span className={`inline-block h-2 w-2 rounded-full ${feed.color} ${feedStatus === "live" && !captureUnavailable ? "animate-blip-idle" : ""}`} />
          <span className="text-[9px] font-semibold tracking-[0.12em] text-cd-muted">
            {feed.label}
          </span>
        </div>
      </div>

      {/* Center — clock */}
      <div className="hidden sm:flex items-center gap-2">
        <span className="font-mono text-sm font-medium tracking-wide text-cd-text">
          {timeLabel}
        </span>
        <span className="font-mono text-[9px] tracking-[0.1em] text-cd-dim">
          {dateLabel}
        </span>
      </div>

      {/* Right — capture + visibility */}
      <div className="flex items-center gap-2">
        <span title={captureStatus.detail} className={`cd-tag ${captureUnavailable ? "border-cd-critical/30 text-cd-critical bg-cd-critical/5" : "border-cd-ice/30 text-cd-ice bg-cd-ice/5"}`}>
          {captureLabel}
        </span>
        <span className="cd-tag border-cd-border text-cd-muted bg-cd-surface/50">
          {visLabel}
        </span>
      </div>
    </header>
  );
});

export default TopStrip;
