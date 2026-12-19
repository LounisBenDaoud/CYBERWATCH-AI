import {
  startTransition,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState
} from "react";
import TopStrip from "./components/TopStrip";
import LeftStrip from "./components/LeftStrip";
import RadarPanel from "./components/RadarPanel";
import RightStrip from "./components/RightStrip";
import BottomStrip from "./components/BottomStrip";
import TimelinePanel from "./components/TimelinePanel";
import { BENIGN_LABEL, THREAT_CATEGORIES } from "./data/threatCategories";

const browserHost = window.location.hostname || "127.0.0.1";
const wsProtocol = window.location.protocol === "https:" ? "wss" : "ws";
const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ?? `http://${browserHost}:8000`;
const WS_FEED_URL =
  import.meta.env.VITE_WS_FEED_URL ?? `${wsProtocol}://${browserHost}:8000/ws/feed`;
const MAX_FEED_ROWS = 200;
const MAX_ALERT_ROWS = 30;
const MAX_PENDING_THREAT_EVENTS = 100;
const RECONNECT_DELAY_MS = 3000;
const configuredDisplayInterval = Number(import.meta.env.VITE_EVENT_DISPLAY_INTERVAL_MS);
const EVENT_DISPLAY_INTERVAL_MS = Number.isFinite(configuredDisplayInterval)
  ? Math.min(Math.max(configuredDisplayInterval, 250), 10000)
  : 2500;

const DEFAULT_CAPTURE_STATUS = {
  mode: "initializing",
  detail: "Preparing traffic source.",
  interface: null,
  performance_mode: false
};

function createEmptyStats() {
  return THREAT_CATEGORIES.reduce((stats, category) => {
    stats[category.label] = { count: 0, avg_confidence: 0 };
    return stats;
  }, {});
}

function formatEventTime(timestamp) {
  if (!timestamp) return "--:--:--";
  if (typeof timestamp === "string" && timestamp.includes("T")) {
    return timestamp.slice(11, 19);
  }
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return String(timestamp);
  return date.toLocaleTimeString("en-GB", { hour12: false });
}

function normalizeConnection(entry) {
  const sourceIp = entry.src_ip ?? entry.sourceIp ?? "unknown-source";
  const destinationIp = entry.dst_ip ?? entry.destinationIp ?? "unknown-target";
  const protocol = (entry.protocol ?? "TCP").toUpperCase();
  const classification =
    entry.classification === "Benign"
      ? BENIGN_LABEL
      : (entry.classification ?? BENIGN_LABEL);
  const confidence = Number(entry.confidence ?? 0);

  return {
    id:
      entry.id?.toString() ??
      entry.event_id?.toString() ??
      `${entry.timestamp}-${sourceIp}-${destinationIp}-${classification}-${protocol}`,
    timestamp: formatEventTime(entry.timestamp),
    sourceIp,
    destinationIp,
    protocol,
    classification,
    confidence,
    detectionSource: entry.detection_source ?? entry.detectionSource ?? "model",
    ruleId: entry.rule_id ?? entry.ruleId ?? null,
    evidence: entry.evidence ?? null,
    attackTechniqueId: entry.attack_technique_id ?? entry.attackTechniqueId ?? null,
    attackTechniqueName: entry.attack_technique_name ?? entry.attackTechniqueName ?? null,
    attackTactic: entry.attack_tactic ?? entry.attackTactic ?? null,
    modelClassification: entry.model_classification ?? null,
    modelConfidence: Number(entry.model_confidence ?? 0)
  };
}



function toAlertEntry(connection) {
  return {
    id: `alert-${connection.id}`,
    timestamp: connection.timestamp,
    classification: connection.classification,
    sourceIp: connection.sourceIp,
    destinationIp: connection.destinationIp,
    confidence: connection.confidence,
    protocol: connection.protocol,
    detectionSource: connection.detectionSource,
    ruleId: connection.ruleId,
    evidence: connection.evidence,
    attackTechniqueId: connection.attackTechniqueId,
    attackTechniqueName: connection.attackTechniqueName,
    attackTactic: connection.attackTactic
  };
}

function updateStatsWithConnection(currentStats, connection) {
  const previous = currentStats[connection.classification] ?? {
    count: 0,
    avg_confidence: 0
  };
  const nextCount = previous.count + 1;
  const nextAverage =
    (previous.avg_confidence * previous.count + connection.confidence) / nextCount;

  return {
    ...currentStats,
    [connection.classification]: {
      count: nextCount,
      avg_confidence: Number(nextAverage.toFixed(1))
    }
  };
}

function isEnvEnabled(value) {
  return ["1", "true", "yes", "on"].includes(String(value).trim().toLowerCase());
}

function getSuspiciousCount(stats) {
  return THREAT_CATEGORIES.filter(c => c.label !== BENIGN_LABEL).reduce(
    (total, c) => total + (stats[c.label]?.count ?? 0), 0
  );
}

function getTopThreatLabel(stats) {
  const top = THREAT_CATEGORIES.filter(c => c.label !== BENIGN_LABEL)
    .map(c => ({ label: c.label, count: stats[c.label]?.count ?? 0 }))
    .sort((a, b) => b.count - a.count)[0];
  return top && top.count > 0 ? top.label : "No suspicious pattern";
}

function getOverallConfidence(stats) {
  return THREAT_CATEGORIES.reduce((acc, c) => {
    const cnt = Number(stats[c.label]?.count ?? 0);
    const conf = Number(stats[c.label]?.avg_confidence ?? 0);
    acc.count += cnt;
    acc.score += cnt * conf;
    return acc;
  }, { count: 0, score: 0 });
}

/* ─────────────────────────────────────────────── */

function App() {
  const [trafficFeed, setTrafficFeed] = useState([]);
  const [summaryStats, setSummaryStats] = useState(() => createEmptyStats());
  const [alertLog, setAlertLog] = useState([]);
  const [feedStatus, setFeedStatus] = useState("connecting");
  const [captureStatus, setCaptureStatus] = useState(DEFAULT_CAPTURE_STATUS);
  const [isPageVisible, setIsPageVisible] = useState(
    () => document.visibilityState === "visible"
  );
  const [timelineOpen, setTimelineOpen] = useState(false);
  const pendingThreatEventsRef = useRef([]);
  const latestNormalEventRef = useRef(null);
  const hasHydratedRef = useRef(false);
  const performanceMode = isEnvEnabled(import.meta.env.PERFORMANCE_MODE);

  /* ─── Load capture state; event counters belong to this browser session ─── */
  const hydrateDashboard = useCallback(async () => {
    const captureRes = await fetch(`${API_BASE_URL}/capture/status`);
    if (!captureRes.ok) {
      throw new Error("Failed to load backend capture state.");
    }
    setCaptureStatus(await captureRes.json());
  }, []);

  /* ─── WebSocket handler ─── */
  const handleSocketPayload = useCallback((payload) => {
    if (payload.capture_status || payload.capture_mode) {
      setCaptureStatus(current => ({
        ...current, ...payload.capture_status,
        mode: payload.capture_status?.mode ?? payload.capture_mode ?? current.mode,
      }));
    }
    const rawItems = Array.isArray(payload?.items) ? payload.items : [payload];
    const connections = rawItems
      .filter(item => item && item.src_ip && item.dst_ip)
      .map(normalizeConnection);

    if (connections.length === 0) return;

    for (const connection of connections) {
      if (connection.classification === BENIGN_LABEL) {
        // Normal traffic can arrive hundreds of times per second. Keep the latest
        // sample visible without delaying higher-priority threat events.
        latestNormalEventRef.current = connection;
      } else {
        pendingThreatEventsRef.current.push(connection);
      }
    }

    if (pendingThreatEventsRef.current.length > MAX_PENDING_THREAT_EVENTS) {
      pendingThreatEventsRef.current.splice(
        0,
        pendingThreatEventsRef.current.length - MAX_PENDING_THREAT_EVENTS
      );
    }

  }, []);

  /* ─── Pace visual events so radar blips and feed entries remain readable ─── */
  useEffect(() => {
    const displayNextEvent = () => {
      const connection = pendingThreatEventsRef.current.shift()
        ?? latestNormalEventRef.current;

      if (!connection) return;
      if (connection === latestNormalEventRef.current) {
        latestNormalEventRef.current = null;
      }

      startTransition(() => {
        setTrafficFeed(cur => [connection, ...cur].slice(0, MAX_FEED_ROWS));
        setSummaryStats(cur => updateStatsWithConnection(cur, connection));
        if (connection.classification !== BENIGN_LABEL) {
          setAlertLog(cur => [...cur, toAlertEntry(connection)].slice(-MAX_ALERT_ROWS));
        }
      });
    };

    const intervalId = window.setInterval(displayNextEvent, EVENT_DISPLAY_INTERVAL_MS);
    return () => window.clearInterval(intervalId);
  }, []);

  /* ─── Visibility ─── */
  useEffect(() => {
    const handler = () => setIsPageVisible(document.visibilityState === "visible");
    document.addEventListener("visibilitychange", handler);
    return () => document.removeEventListener("visibilitychange", handler);
  }, []);

  /* ─── Timeline overlay: close on Escape ─── */
  useEffect(() => {
    if (!timelineOpen) return undefined;
    const handler = (event) => {
      if (event.key === "Escape") setTimelineOpen(false);
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [timelineOpen]);

  useEffect(() => {
    document.documentElement.dataset.reduceMotion =
      performanceMode || !isPageVisible ? "true" : "false";
    return () => { delete document.documentElement.dataset.reduceMotion; };
  }, [isPageVisible, performanceMode]);

  /* ─── Connection lifecycle ─── */
  useEffect(() => {
    let isDisposed = false;
    let reconnectTimerId;
    let socket;

    const clearReconnect = () => {
      if (reconnectTimerId) { window.clearTimeout(reconnectTimerId); reconnectTimerId = null; }
    };
    const closeSocket = () => {
      clearReconnect();
      if (socket) { socket.close(); socket = null; }
    };

    const connectFeed = () => {
      if (isDisposed || !isPageVisible) return;
      setFeedStatus(cur => cur === "live" ? "live" : "connecting");
      socket = new WebSocket(WS_FEED_URL);

      socket.addEventListener("open", () => {
        if (isDisposed) return;
        setFeedStatus("live");
        socket.send("subscribe");
      });
      socket.addEventListener("message", (event) => {
        if (isDisposed || document.visibilityState !== "visible") return;
        handleSocketPayload(JSON.parse(event.data));
      });
      socket.addEventListener("error", () => {
        if (!isDisposed) setFeedStatus("error");
      });
      socket.addEventListener("close", () => {
        socket = null;
        if (isDisposed || !isPageVisible) return;
        setFeedStatus("reconnecting");
        reconnectTimerId = window.setTimeout(connectFeed, RECONNECT_DELAY_MS);
      });
    };

    const bootstrap = async () => {
      if (!hasHydratedRef.current) {
        try {
          await hydrateDashboard();
          hasHydratedRef.current = true;
        } catch (err) {
          console.error("CyberWatch AI failed to hydrate.", err);
          if (!isDisposed) setFeedStatus("error");
        }
      }
      if (!isDisposed && isPageVisible) connectFeed();
    };

    if (isPageVisible) { bootstrap(); } else { closeSocket(); }
    return () => { isDisposed = true; closeSocket(); };
  }, [handleSocketPayload, hydrateDashboard, isPageVisible]);

  /* ─── Derived data ─── */
  const summaryCards = useMemo(() => {
    const total = THREAT_CATEGORIES.reduce(
      (sum, c) => sum + (summaryStats[c.label]?.count ?? 0), 0
    );
    return THREAT_CATEGORIES.map(c => {
      const count = summaryStats[c.label]?.count ?? 0;
      return {
        ...c,
        count,
        avgConfidence: Number(summaryStats[c.label]?.avg_confidence ?? 0),
        share: total === 0 ? 0 : Math.round((count / total) * 100)
      };
    });
  }, [summaryStats]);

  const displayRows = useMemo(() => [...trafficFeed].reverse(), [trafficFeed]);
  const totalConnections = useMemo(
    () => summaryCards.reduce((sum, c) => sum + c.count, 0), [summaryCards]
  );
  const suspiciousConnections = useMemo(
    () => getSuspiciousCount(summaryStats), [summaryStats]
  );
  const topThreatLabel = useMemo(
    () => getTopThreatLabel(summaryStats), [summaryStats]
  );
  const weightedConfidence = useMemo(() => {
    const { count, score } = getOverallConfidence(summaryStats);
    return count > 0 ? score / count : 0;
  }, [summaryStats]);

  /* ─── Recent events for radar blips (last 60) ─── */
  const radarEvents = useMemo(
    () => displayRows.slice(-60),
    [displayRows]
  );

  /* ─────────────────────────────────────────────── */
  /* RENDER — Command Deck Grid Layout               */
  /* ─────────────────────────────────────────────── */
  return (
    <div
      className="h-screen w-screen overflow-hidden bg-cd-base text-cd-text"
      style={{
        display: "grid",
        // minmax(0, 1fr) lets the center row shrink to the available viewport
        // height instead of growing to match the alert rail's content.
        gridTemplateRows: "auto minmax(0, 1fr) auto",
        gridTemplateColumns: "160px 1fr 240px",
        gap: "2px"
      }}
    >
      {/* Row 1: Top Strip (spans all columns) */}
      <div style={{ gridColumn: "1 / -1" }}>
        <TopStrip
          feedStatus={feedStatus}
          captureStatus={captureStatus}
          isPageVisible={isPageVisible}
        />
        {["unavailable", "stopped"].includes(captureStatus.mode) && <div className="capture-unavailable" role="alert">
          <strong>Live capture is unavailable</strong><span>{captureStatus.detail}</span>
        </div>}
      </div>

      {/* Row 2 Col 1: Left KPI Strip */}
      <LeftStrip
        totalConnections={totalConnections}
        suspiciousConnections={suspiciousConnections}
        topThreatLabel={topThreatLabel}
        overallConfidence={weightedConfidence}
      />

      {/* Row 2 Col 2: Central Radar Panel */}
      <div className="relative min-h-0 overflow-hidden bg-cd-base flex items-center justify-center">
        {/* Subtle radial glow behind radar */}
        <div
          aria-hidden
          className="pointer-events-none absolute inset-0"
          style={{
            background: "radial-gradient(circle at center, rgba(63, 169, 245, 0.04) 0%, transparent 60%)"
          }}
        />
        <RadarPanel
          events={radarEvents}
          stats={summaryStats}
          feedStatus={["unavailable", "stopped"].includes(captureStatus.mode) ? "error" : feedStatus}
        />
      </div>

      {/* Row 2 Col 3: Right Alert Strip */}
      <RightStrip alerts={alertLog} monitoringActive={captureStatus.mode === "live" && feedStatus === "live"} />

      {/* Row 3: Bottom Strip (spans all columns) */}
      <div style={{ gridColumn: "1 / -1" }}>
        <BottomStrip
          feedRows={displayRows}
          summaryCards={summaryCards}
          totalConnections={totalConnections}
        />

        {/* Alert correlation timeline — overlay panel toggled from the corner */}
        {timelineOpen && (
          <div
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
            role="dialog"
            aria-label="Attack campaign timeline"
            onClick={() => setTimelineOpen(false)}
          >
            <div
              className="w-full max-w-4xl h-[70vh] bg-cd-surface border border-cd-border shadow-2xl"
              onClick={e => e.stopPropagation()}
            >
              <TimelinePanel apiBaseUrl={API_BASE_URL} />
              <div className="flex justify-end px-3 py-1.5 border-t border-cd-border/50">
                <button
                  type="button"
                  onClick={() => setTimelineOpen(false)}
                  className="cd-tag border-cd-border/60 text-cd-muted text-[8px] hover:text-cd-text"
                >
                  close [esc]
                </button>
              </div>
            </div>
          </div>
        )}
        <button
          type="button"
          onClick={() => setTimelineOpen(true)}
          className="cd-tag fixed bottom-3 right-3 z-40 border border-cd-ice/40 bg-cd-base text-cd-ice text-[9px] font-mono hover:bg-cd-ice hover:text-cd-base"
        >
          ◈ Timeline
        </button>
      </div>
    </div>
  );
}

export default App;
