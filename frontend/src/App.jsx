import {
  Suspense,
  lazy,
  startTransition,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState
} from "react";
import AlertLog from "./components/AlertLog";
import Header from "./components/Header";
import LiveTrafficFeed from "./components/LiveTrafficFeed";
import ThreatSummaryCards from "./components/ThreatSummaryCards";
import { BENIGN_LABEL, THREAT_CATEGORIES } from "./data/mockData";

const browserHost = window.location.hostname || "127.0.0.1";
const wsProtocol = window.location.protocol === "https:" ? "wss" : "ws";
const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ?? `http://${browserHost}:8000`;
const WS_FEED_URL =
  import.meta.env.VITE_WS_FEED_URL ?? `${wsProtocol}://${browserHost}:8000/ws/feed`;
const MAX_FEED_ROWS = 200;
const MAX_ALERT_ROWS = 10;
const CHART_UPDATE_DELAY_MS = 2000;
const RECONNECT_DELAY_MS = 3000;
const ConfidenceChart = lazy(() => import("./components/ConfidenceChart"));

const DEFAULT_CAPTURE_STATUS = {
  mode: "initializing",
  detail: "Preparing traffic source.",
  interface: null,
  performance_mode: false
};

function createEmptyStats() {
  return THREAT_CATEGORIES.reduce((stats, category) => {
    stats[category.label] = {
      count: 0,
      avg_confidence: 0
    };
    return stats;
  }, {});
}

function formatEventTime(timestamp) {
  if (!timestamp) {
    return "--:--:--";
  }

  if (typeof timestamp === "string" && timestamp.includes("T")) {
    return timestamp.slice(11, 19);
  }

  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) {
    return String(timestamp);
  }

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
    confidence
  };
}

function normalizeStats(statsPayload) {
  return THREAT_CATEGORIES.reduce((stats, category) => {
    const categoryStats =
      statsPayload?.[category.label] ??
      (category.label === BENIGN_LABEL ? statsPayload?.Benign : undefined);
    stats[category.label] = {
      count: Number(categoryStats?.count ?? 0),
      avg_confidence: Number(categoryStats?.avg_confidence ?? 0)
    };
    return stats;
  }, {});
}

function toAlertEntry(connection) {
  return {
    id: `alert-${connection.id}`,
    timestamp: connection.timestamp,
    classification: connection.classification,
    sourceIp: connection.sourceIp,
    destinationIp: connection.destinationIp,
    confidence: connection.confidence,
    protocol: connection.protocol
  };
}

function createConfidenceData(stats) {
  return THREAT_CATEGORIES.map((category) => ({
    name: category.label,
    confidence: Number(stats[category.label]?.avg_confidence ?? 0),
    color: category.hex
  }));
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
  return THREAT_CATEGORIES.filter((category) => category.label !== BENIGN_LABEL).reduce(
    (total, category) => total + (stats[category.label]?.count ?? 0),
    0
  );
}

function getTopThreatLabel(stats) {
  const topThreat = THREAT_CATEGORIES.filter((category) => category.label !== BENIGN_LABEL)
    .map((category) => ({
      label: category.label,
      count: stats[category.label]?.count ?? 0
    }))
    .sort((left, right) => right.count - left.count)[0];

  return topThreat && topThreat.count > 0 ? topThreat.label : "No suspicious pattern";
}

function ConfidenceChartFallback() {
  return (
    <section className="dashboard-shell">
      <div className="mb-5 flex flex-col gap-3 border-b border-brand-border/80 pb-5 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted">
            Confidence analysis
          </p>
          <h2 className="mt-2 text-2xl font-semibold text-brand-text sm:text-3xl">
            Model certainty by category
          </h2>
        </div>
      </div>
      <div className="h-[22rem] rounded-2xl border border-brand-border bg-brand-canvas animate-pulse" />
    </section>
  );
}

function App() {
  const [trafficFeed, setTrafficFeed] = useState([]);
  const [summaryStats, setSummaryStats] = useState(() => createEmptyStats());
  const [alertLog, setAlertLog] = useState([]);
  const [newestRowId, setNewestRowId] = useState("");
  const [feedStatus, setFeedStatus] = useState("connecting");
  const [captureStatus, setCaptureStatus] = useState(DEFAULT_CAPTURE_STATUS);
  const [isPageVisible, setIsPageVisible] = useState(
    () => document.visibilityState === "visible"
  );
  const [chartData, setChartData] = useState(() =>
    createConfidenceData(createEmptyStats())
  );
  const chartTimerRef = useRef(null);
  const latestChartDataRef = useRef(chartData);
  const performanceMode = isEnvEnabled(import.meta.env.PERFORMANCE_MODE);

  const hydrateDashboard = useCallback(async () => {
    const [statsResponse, logsResponse, captureResponse] = await Promise.all([
      fetch(`${API_BASE_URL}/stats`),
      fetch(`${API_BASE_URL}/logs?limit=${MAX_FEED_ROWS}&offset=0`),
      fetch(`${API_BASE_URL}/capture/status`)
    ]);

    if (!statsResponse.ok || !logsResponse.ok || !captureResponse.ok) {
      throw new Error("Failed to load backend dashboard state.");
    }

    const statsPayload = await statsResponse.json();
    const logsPayload = await logsResponse.json();
    const capturePayload = await captureResponse.json();

    const nextStats = normalizeStats(statsPayload);
    const newestFirstRows = (logsPayload.items ?? []).map(normalizeConnection).slice(0, MAX_FEED_ROWS);
    const chronologicalRows = [...newestFirstRows].reverse();
    const nextConfidenceData = createConfidenceData(nextStats);

    setSummaryStats(nextStats);
    setTrafficFeed(newestFirstRows);
    setAlertLog(
      chronologicalRows
        .filter((connection) => connection.classification !== BENIGN_LABEL)
        .slice(-MAX_ALERT_ROWS)
        .map(toAlertEntry)
    );
    setNewestRowId(newestFirstRows[0]?.id ?? "");
    setCaptureStatus(capturePayload);
    setChartData(nextConfidenceData);
    latestChartDataRef.current = nextConfidenceData;
  }, []);

  const handleSocketPayload = useCallback((payload) => {
    const rawItems = Array.isArray(payload?.items) ? payload.items : [payload];
    const connections = rawItems
      .filter((item) => item && item.src_ip && item.dst_ip)
      .map(normalizeConnection);

    if (connections.length === 0) {
      return;
    }

    const nextAlerts = connections
      .filter((connection) => connection.classification !== BENIGN_LABEL)
      .map(toAlertEntry);
    const newestConnection = connections.at(-1);

    startTransition(() => {
      setTrafficFeed((currentRows) =>
        connections.reduce(
          (nextRows, connection) => [connection, ...nextRows].slice(0, MAX_FEED_ROWS),
          currentRows
        )
      );
      setSummaryStats((currentStats) =>
        connections.reduce(updateStatsWithConnection, currentStats)
      );
      setNewestRowId(newestConnection?.id ?? "");
      setCaptureStatus((currentStatus) => ({
        ...currentStatus,
        mode: payload.capture_mode ?? currentStatus.mode
      }));

      if (nextAlerts.length > 0) {
        setAlertLog((currentAlerts) =>
          [...currentAlerts, ...nextAlerts].slice(-MAX_ALERT_ROWS)
        );
      }
    });
  }, []);

  useEffect(() => {
    const handleVisibilityChange = () => {
      setIsPageVisible(document.visibilityState === "visible");
    };

    document.addEventListener("visibilitychange", handleVisibilityChange);
    return () => {
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, []);

  useEffect(() => {
    document.documentElement.dataset.reduceMotion =
      performanceMode || !isPageVisible ? "true" : "false";

    return () => {
      delete document.documentElement.dataset.reduceMotion;
    };
  }, [isPageVisible, performanceMode]);

  useEffect(() => {
    if (isPageVisible || chartTimerRef.current === null) {
      return;
    }

    window.clearTimeout(chartTimerRef.current);
    chartTimerRef.current = null;
  }, [isPageVisible]);

  const confidenceSnapshot = useMemo(
    () => createConfidenceData(summaryStats),
    [summaryStats]
  );

  useEffect(() => {
    latestChartDataRef.current = confidenceSnapshot;
    if (!isPageVisible || chartTimerRef.current !== null) {
      return;
    }

    chartTimerRef.current = window.setTimeout(() => {
      chartTimerRef.current = null;
      setChartData(latestChartDataRef.current);
    }, CHART_UPDATE_DELAY_MS);
  }, [confidenceSnapshot, isPageVisible]);

  useEffect(() => {
    return () => {
      if (chartTimerRef.current !== null) {
        window.clearTimeout(chartTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    let isDisposed = false;
    let reconnectTimerId;
    let socket;

    const clearReconnectTimer = () => {
      if (reconnectTimerId) {
        window.clearTimeout(reconnectTimerId);
        reconnectTimerId = null;
      }
    };

    const closeSocket = () => {
      clearReconnectTimer();
      if (socket) {
        socket.close();
        socket = null;
      }
    };

    const connectFeed = () => {
      if (isDisposed || !isPageVisible) {
        return;
      }

      setFeedStatus((currentStatus) =>
        currentStatus === "live" ? "live" : "connecting"
      );

      socket = new WebSocket(WS_FEED_URL);

      socket.addEventListener("open", () => {
        if (isDisposed) {
          return;
        }

        setFeedStatus("live");
        socket.send("subscribe");
      });

      socket.addEventListener("message", (event) => {
        if (isDisposed || document.visibilityState !== "visible") {
          return;
        }

        handleSocketPayload(JSON.parse(event.data));
      });

      socket.addEventListener("error", () => {
        if (!isDisposed) {
          setFeedStatus("error");
        }
      });

      socket.addEventListener("close", () => {
        socket = null;
        if (isDisposed || !isPageVisible) {
          return;
        }

        setFeedStatus("reconnecting");
        reconnectTimerId = window.setTimeout(connectFeed, RECONNECT_DELAY_MS);
      });
    };

    const bootstrap = async () => {
      try {
        await hydrateDashboard();
      } catch (error) {
        console.error("CyberWatch AI failed to hydrate from the backend.", error);
        if (!isDisposed) {
          setFeedStatus("error");
        }
      }

      if (!isDisposed && isPageVisible) {
        connectFeed();
      }
    };

    if (isPageVisible) {
      bootstrap();
    } else {
      closeSocket();
    }

    return () => {
      isDisposed = true;
      closeSocket();
    };
  }, [handleSocketPayload, hydrateDashboard, isPageVisible]);

  const summaryCards = useMemo(() => {
    const totalConnections = THREAT_CATEGORIES.reduce(
      (total, category) => total + (summaryStats[category.label]?.count ?? 0),
      0
    );

    return THREAT_CATEGORIES.map((category) => {
      const count = summaryStats[category.label]?.count ?? 0;
      return {
        ...category,
        count,
        avgConfidence: Number(summaryStats[category.label]?.avg_confidence ?? 0),
        share: totalConnections === 0 ? 0 : Math.round((count / totalConnections) * 100)
      };
    });
  }, [summaryStats]);

  const displayRows = useMemo(() => [...trafficFeed].reverse(), [trafficFeed]);
  const totalConnections = useMemo(
    () => summaryCards.reduce((total, card) => total + card.count, 0),
    [summaryCards]
  );
  const suspiciousConnections = useMemo(
    () => getSuspiciousCount(summaryStats),
    [summaryStats]
  );
  const topThreatLabel = useMemo(
    () => getTopThreatLabel(summaryStats),
    [summaryStats]
  );

  return (
    <div className="relative min-h-screen overflow-hidden bg-brand-mist text-brand-text">
      <div
        aria-hidden
        className="pointer-events-none absolute inset-0"
        style={{
          backgroundImage:
            "radial-gradient(circle at 12% 8%, rgba(15, 118, 110, 0.12), transparent 32%), radial-gradient(circle at 88% 92%, rgba(234, 88, 12, 0.1), transparent 36%)"
        }}
      />
      <div
        aria-hidden
        className="pointer-events-none absolute inset-0 opacity-60"
        style={{
          backgroundImage:
            "linear-gradient(rgba(16, 42, 67, 0.03) 1px, transparent 1px), linear-gradient(90deg, rgba(16, 42, 67, 0.03) 1px, transparent 1px)",
          backgroundSize: "54px 54px"
        }}
      />

      <div className="relative z-10 mx-auto w-full max-w-[1500px] px-4 py-4 sm:px-6 lg:px-8 lg:py-6">
        <Header
          feedStatus={feedStatus}
          captureStatus={captureStatus}
          isPageVisible={isPageVisible}
          totalEvents={totalConnections}
          suspiciousEvents={suspiciousConnections}
          topThreat={topThreatLabel}
        />

        <main className="mt-5 space-y-5">
          <ThreatSummaryCards cards={summaryCards} totalConnections={totalConnections} />
          <div className="grid gap-5 xl:grid-cols-[minmax(0,1.55fr)_minmax(320px,0.85fr)]">
            <LiveTrafficFeed rows={displayRows} newestRowId={newestRowId} />
            <AlertLog alerts={alertLog} />
          </div>
          <Suspense fallback={<ConfidenceChartFallback />}>
            <ConfidenceChart data={chartData} />
          </Suspense>
        </main>

        <p className="mt-5 pb-3 text-center font-mono text-[10px] text-brand-muted">
          Live updates pause while this tab is hidden and resume automatically when visible.
        </p>
      </div>
    </div>
  );
}

export default App;
