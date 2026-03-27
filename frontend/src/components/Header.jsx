import { useEffect, useState } from "react";

const FEED_STATUS_STYLES = {
  live: {
    label: "Feed Connected",
    tone: "text-cyber-blue/80"
  },
  connecting: {
    label: "Feed Connecting",
    tone: "text-cyber-blue/50"
  },
  reconnecting: {
    label: "Feed Reconnecting",
    tone: "text-cyber-violet/70"
  },
  error: {
    label: "Feed Offline",
    tone: "text-cyber-pink"
  }
};

const CAPTURE_STATUS_STYLES = {
  live: {
    label: "Source Live Capture",
    tone: "text-cyber-blue/80"
  },
  simulated: {
    label: "Source Simulated Traffic",
    tone: "text-cyber-amber"
  },
  initializing: {
    label: "Source Initializing",
    tone: "text-cyber-violet/70"
  }
};

function Header({
  feedStatus = "connecting",
  captureStatus = {},
  isPageVisible = true
}) {
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    if (!isPageVisible) {
      return undefined;
    }

    // Pausing the clock when the tab is hidden removes one more background timer
    // without changing anything the user can actually see.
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
    .toUpperCase();
  const feedLinkState = FEED_STATUS_STYLES[feedStatus] ?? FEED_STATUS_STYLES.connecting;
  const captureLinkState =
    CAPTURE_STATUS_STYLES[captureStatus.mode] ?? CAPTURE_STATUS_STYLES.initializing;

  return (
    <header className="rounded-2xl border border-blue-500/20 bg-white/5 px-4 py-4 shadow-xl backdrop-blur-md">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
        <div className="space-y-2">
          <div className="flex items-end gap-2">
            <h1 className="font-display text-4xl uppercase leading-none tracking-[0.18em] text-white [text-shadow:0_0_16px_rgba(0,180,255,0.42)] sm:text-5xl">
              CYBERWATCH AI
            </h1>
            <span className="mb-1 inline-block font-mono text-2xl leading-none text-cyber-blue animate-blink-cursor">
              {"\u2588"}
            </span>
          </div>
          <p className="font-mono text-[10px] uppercase tracking-[0.25em] text-white/45">
            Real-time CICIDS2017 flow classification across Normal, DoS/DDoS, PortScan, BruteForce, WebAttack, Botnet, and Exploit.
          </p>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] uppercase tracking-[0.28em] text-white/40">
            <span className={`font-mono ${feedLinkState.tone}`}>{feedLinkState.label}</span>
            <span className={`font-mono ${captureLinkState.tone}`}>{captureLinkState.label}</span>
            {captureStatus.interface ? (
              <span className="font-mono text-cyber-violet/55">
                Interface {captureStatus.interface}
              </span>
            ) : null}
          </div>
        </div>

        <div className="flex flex-col items-start gap-3 lg:items-end">
          <div className="flex flex-wrap items-center gap-3 lg:justify-end">
            <div className="inline-flex items-center gap-3 rounded-full border border-cyber-blue/35 bg-cyber-blue/10 px-3 py-1 font-mono text-[10px] uppercase tracking-[0.3em] text-cyber-blue shadow-glow-sm">
              <span className="relative flex h-3 w-3 shrink-0 items-center justify-center">
                <span className="absolute inset-0 inline-flex animate-ping rounded-full border border-cyber-blue/50 bg-cyber-blue/20" />
                <span className="relative inline-flex h-2.5 w-2.5 animate-pulse rounded-full border border-cyber-blue/60 bg-cyber-blue shadow-[0_0_14px_rgba(0,180,255,0.85)]" />
              </span>
              SYSTEM ACTIVE
            </div>
            <div className="text-left lg:text-right">
              <p className="font-mono text-3xl font-bold tracking-[0.14em] text-cyber-blue sm:text-4xl">
                {timeLabel}
              </p>
              <p className="font-mono text-[10px] uppercase tracking-[0.28em] text-cyber-violet/60">
                {dateLabel}
              </p>
            </div>
          </div>
        </div>
      </div>
      <div className="mt-4 h-px bg-gradient-to-r from-cyber-blue/50 via-white/10 to-cyber-violet/50" />
    </header>
  );
}

export default Header;
