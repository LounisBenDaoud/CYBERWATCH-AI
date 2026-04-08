import {
  Activity,
  Clock3,
  Eye,
  Network,
  ShieldAlert,
  Sparkles,
  Wifi,
  WifiOff
} from "lucide-react";
import { useEffect, useState } from "react";

const FEED_STATUS_STYLES = {
  live: {
    label: "Live feed connected",
    badgeClass: "border-brand-success/30 bg-brand-successsoft text-brand-success",
    icon: Wifi
  },
  connecting: {
    label: "Connecting to feed",
    badgeClass: "border-brand-info/30 bg-brand-infosoft text-brand-info",
    icon: Activity
  },
  reconnecting: {
    label: "Reconnecting feed",
    badgeClass: "border-brand-accent/30 bg-brand-accentsoft text-brand-accent",
    icon: Activity
  },
  error: {
    label: "Feed offline",
    badgeClass: "border-brand-danger/30 bg-brand-dangersoft text-brand-danger",
    icon: WifiOff
  }
};

const CAPTURE_STATUS_STYLES = {
  live: {
    label: "Real network mode",
    detail: "Monitoring a live network interface.",
    badgeClass: "border-brand-primary/30 bg-brand-primarysoft text-brand-primary"
  },
  simulated: {
    label: "Simulation mode",
    detail: "Using synthetic traffic for safe testing.",
    badgeClass: "border-brand-info/30 bg-brand-infosoft text-brand-info"
  },
  initializing: {
    label: "Source preparing",
    detail: "Preparing the traffic source.",
    badgeClass: "border-brand-accent/30 bg-brand-accentsoft text-brand-accent"
  }
};

function StepCard({ step, title, detail }) {
  return (
    <article className="surface-panel-soft transition-transform duration-300 hover:-translate-y-0.5">
      <div className="inline-flex items-center gap-2 rounded-full border border-brand-border bg-brand-canvas px-2.5 py-1">
        <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted">
          Step
        </span>
        <span className="rounded-full bg-brand-primarysoft px-2 py-0.5 font-mono text-[10px] font-semibold text-brand-primary">
          {step}
        </span>
      </div>
      <h2 className="mt-3 text-base font-semibold text-brand-text">{title}</h2>
      <p className="mt-1 text-sm leading-6 text-brand-muted">{detail}</p>
    </article>
  );
}

function SnapshotMetric({ icon: Icon, label, value, detail }) {
  return (
    <article className="rounded-xl border border-brand-border/80 bg-brand-canvas px-3.5 py-3.5">
      <div className="flex items-center justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted">
            {label}
          </p>
          <p className="mt-1 text-xs leading-5 text-brand-muted">{detail}</p>
        </div>
        <span className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-brand-primary/20 bg-brand-primarysoft text-brand-primary">
          <Icon className="h-4 w-4" strokeWidth={2} />
        </span>
      </div>
      <p className="mt-3 font-display text-2xl font-semibold leading-tight text-brand-text">
        {value}
      </p>
    </article>
  );
}

function Header({
  feedStatus = "connecting",
  captureStatus = {},
  isPageVisible = true,
  totalEvents = 0,
  suspiciousEvents = 0,
  topThreat = "No suspicious pattern"
}) {
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    if (!isPageVisible) {
      return undefined;
    }

    setNow(new Date());
    const timer = setInterval(() => {
      setNow(new Date());
    }, 1000);

    return () => clearInterval(timer);
  }, [isPageVisible]);

  const timeLabel = now.toLocaleTimeString("en-GB", { hour12: false });
  const dateLabel = now
    .toLocaleDateString("en-GB", {
      day: "2-digit",
      month: "short",
      year: "numeric"
    })
    .toUpperCase()
    .replace(",", "");
  const feedState = FEED_STATUS_STYLES[feedStatus] ?? FEED_STATUS_STYLES.connecting;
  const FeedStateIcon = feedState.icon;
  const captureState =
    CAPTURE_STATUS_STYLES[captureStatus.mode] ?? CAPTURE_STATUS_STYLES.initializing;
  const visibilityLabel = isPageVisible
    ? "Updates active in this tab"
    : "Updates paused while tab is hidden";
  const sourceDetail = captureStatus.interface
    ? `Listening on ${captureStatus.interface}.`
    : captureState.detail;

  return (
    <header className="dashboard-shell animate-fade-up">
      <div className="grid gap-6 xl:grid-cols-[minmax(0,1.35fr)_minmax(320px,0.9fr)]">
        <div className="space-y-5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="status-pill border-brand-primary/20 bg-brand-primarysoft text-brand-primary">
              <Sparkles className="h-3.5 w-3.5" strokeWidth={2} />
              Security monitoring made simple
            </span>
            <span className={`status-pill ${feedState.badgeClass}`}>
              <FeedStateIcon
                className={`h-3.5 w-3.5 ${feedStatus === "live" ? "animate-pulse-dot" : ""}`}
                strokeWidth={2}
              />
              {feedState.label}
            </span>
          </div>

          <div className="space-y-3">
            <h1 className="max-w-3xl font-display text-3xl font-semibold leading-tight text-brand-text sm:text-4xl">
              CyberWatch AI Dashboard
            </h1>
            <p className="max-w-3xl text-base leading-7 text-brand-muted">
              View live network traffic, spot suspicious behavior quickly, and verify how confident the model is before taking action.
            </p>
          </div>

          <div className="grid gap-3 md:grid-cols-3">
            <StepCard
              step="01"
              title="Confirm your data source"
              detail="Check feed and source badges first so you know where events are coming from."
            />
            <StepCard
              step="02"
              title="Review suspicious detections"
              detail="Use the alert panel to focus on high-priority activity before scanning all events."
            />
            <StepCard
              step="03"
              title="Validate confidence"
              detail="Compare threat categories with confidence scores to guide investigation decisions."
            />
          </div>
        </div>

        <aside className="surface-panel-soft">
          <div className="flex items-start justify-between gap-3">
            <div>
              <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted">
                Session snapshot
              </p>
              <h2 className="mt-1 text-lg font-semibold text-brand-text">Current monitoring state</h2>
            </div>
            <span className={`status-pill ${captureState.badgeClass}`}>{captureState.label}</span>
          </div>

          <div className="mt-4 rounded-2xl border border-brand-border/80 bg-brand-canvas px-4 py-4">
            <div className="flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted">
              <Clock3 className="h-3.5 w-3.5 text-brand-primary" strokeWidth={2} />
              Local time
            </div>
            <p className="mt-2 font-display text-4xl font-semibold tracking-tight text-brand-primary">
              {timeLabel}
            </p>
            <p className="mt-1 font-mono text-[10px] uppercase tracking-[0.2em] text-brand-muted">
              {dateLabel}
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              <span className={`status-pill ${captureState.badgeClass}`}>
                {captureState.detail}
              </span>
              <span className="status-pill border-brand-border bg-brand-panel text-brand-muted">
                {visibilityLabel}
              </span>
            </div>
          </div>

          <div className="mt-4 grid gap-3">
            <SnapshotMetric
              icon={Network}
              label="Total events"
              value={totalEvents.toLocaleString()}
              detail={sourceDetail}
            />
            <SnapshotMetric
              icon={ShieldAlert}
              label="Suspicious events"
              value={suspiciousEvents.toLocaleString()}
              detail="Events that are not classified as normal traffic."
            />
            <SnapshotMetric
              icon={Eye}
              label="Most frequent threat"
              value={topThreat}
              detail="The suspicious category seen most often so far."
            />
          </div>
        </aside>
      </div>
    </header>
  );
}

export default Header;
