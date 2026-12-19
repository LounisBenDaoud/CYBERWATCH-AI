import { memo, useEffect, useMemo, useState } from "react";
import { THREAT_CATEGORIES } from "../data/threatCategories";

/*
 * TimelinePanel — alert correlation timeline.
 *
 * Pulls GET /timeline from the backend and renders, per attacking source IP,
 * the ordered event sequence of each attack campaign with a compact summary
 * (duration, event count, classifications, ATT&CK techniques).
 */

const CATEGORY_COLORS = THREAT_CATEGORIES.reduce((map, cat) => {
  map[cat.label] = cat.hex;
  return map;
}, {});

const FALLBACK_COLOR = "#3FA9F5";

function categoryColor(label) {
  return CATEGORY_COLORS[label] ?? FALLBACK_COLOR;
}

function formatClock(iso) {
  if (!iso) return "--:--:--";
  if (typeof iso === "string" && iso.includes("T")) return iso.slice(11, 19);
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? String(iso) : date.toLocaleTimeString("en-GB", { hour12: false });
}

function formatDuration(seconds) {
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
  const hours = Math.floor(seconds / 3600);
  return `${hours}h ${Math.floor((seconds % 3600) / 60)}m`;
}

const TimelinePanel = memo(function TimelinePanel({ apiBaseUrl }) {
  const [campaigns, setCampaigns] = useState([]);
  const [status, setStatus] = useState("loading");
  const [expandedSrc, setExpandedSrc] = useState(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const [gapMinutes, setGapMinutes] = useState(10);

  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();

    const load = async () => {
      try {
        const params = new URLSearchParams({ minutes: "120", gap_minutes: String(gapMinutes) });
        const res = await fetch(`${apiBaseUrl}/timeline?${params}`, { signal: controller.signal });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const payload = await res.json();
        if (!cancelled) {
          setCampaigns(payload.campaigns ?? []);
          setStatus("live");
        }
      } catch (err) {
        if (!cancelled && err.name !== "AbortError") setStatus("error");
      }
    };

    load();
    const intervalId = window.setInterval(load, 10000);
    return () => {
      cancelled = true;
      controller.abort();
      window.clearInterval(intervalId);
    };
  }, [apiBaseUrl, gapMinutes, refreshTick]);

  /* Newest campaign (by end time) first; collapsed by default except the newest. */
  const orderedCampaigns = useMemo(
    () => [...campaigns].sort((a, b) => (a.ended_at < b.ended_at ? 1 : -1)),
    [campaigns]
  );

  const activeSources = useMemo(
    () => new Set(orderedCampaigns.map(c => c.src_ip)).size,
    [orderedCampaigns]
  );

  const toggleSource = (src) =>
    setExpandedSrc(cur => (cur === src ? null : src));

  return (
    <section className="cd-strip flex min-h-0 h-full flex-col overflow-hidden" aria-label="Alert correlation timeline">
      {/* Header */}
      <div className="flex items-center justify-between px-3 py-2 border-b border-cd-border/50">
        <p className="text-[8px] font-semibold uppercase tracking-[0.14em] text-cd-dim">
          ◆ Attack Campaigns · Timeline
        </p>
        <div className="flex items-center gap-2">
          <label className="flex items-center gap-1 text-[8px] text-cd-dim">
            gap
            <select
              value={gapMinutes}
              onChange={e => setGapMinutes(Number(e.target.value))}
              className="bg-cd-base border border-cd-border/60 text-cd-muted text-[9px] font-mono px-1 py-0.5"
            >
              {[2, 5, 10, 30].map(m => <option key={m} value={m}>{m}m</option>)}
            </select>
          </label>
          <button
            type="button"
            onClick={() => setRefreshTick(t => t + 1)}
            className="cd-tag border-cd-border/60 bg-cd-base text-cd-muted text-[8px] hover:text-cd-text"
          >
            refresh
          </button>
          <span className="cd-tag border-cd-ice/30 bg-cd-ice/5 text-cd-steel text-[8px]">
            {activeSources} src · {orderedCampaigns.length} campaigns
          </span>
        </div>
      </div>

      {/* Body */}
      <div className="min-h-0 flex-1 overflow-y-auto px-3 py-2">
        {status === "loading" && (
          <p className="text-[9px] text-cd-dim text-center py-4">Loading timeline…</p>
        )}
        {status === "error" && (
          <p className="text-[9px] text-cd-critical text-center py-4">
            Timeline unavailable. Check the backend connection.
          </p>
        )}
        {status === "live" && orderedCampaigns.length === 0 && (
          <p className="text-[9px] text-cd-dim text-center py-4">
            No attack campaigns in the last 2 hours.
          </p>
        )}

        <div className="space-y-2">
          {orderedCampaigns.map((campaign) => {
            const isExpanded = expandedSrc === null || expandedSrc === campaign.src_ip;
            return (
              <div key={`${campaign.src_ip}-${campaign.started_at}`} className="border border-cd-border/40 bg-cd-base/40">
                {/* Campaign header — always visible */}
                <button
                  type="button"
                  onClick={() => toggleSource(campaign.src_ip)}
                  className="w-full flex items-center gap-2 px-2 py-1.5 text-left hover:bg-cd-base/80"
                  aria-expanded={isExpanded}
                >
                  <span className="font-mono text-[10px] font-semibold text-cd-text">
                    {campaign.src_ip}
                  </span>
                  <span className="text-[8px] text-cd-dim">
                    {formatClock(campaign.started_at)} → {formatClock(campaign.ended_at)} · {formatDuration(campaign.duration_seconds)}
                  </span>
                  <span className="ml-auto cd-tag border-cd-border/60 text-cd-muted text-[8px]">
                    {campaign.event_count} events
                  </span>
                </button>

                {/* Sequence — collapsed event chain, expandable */}
                <div className="px-2 pb-2">
                  <div className="flex items-center gap-1 overflow-x-auto py-1">
                    {campaign.events.map((event, i) => {
                      const color = categoryColor(event.classification);
                      return (
                        <span key={event.id} className="flex items-center gap-1 flex-shrink-0">
                          {i > 0 && <span className="text-cd-dim text-[8px]">→</span>}
                          <span
                            className="px-1 py-0.5 text-[8px] font-mono border"
                            style={{ color, borderColor: `${color}55`, backgroundColor: `${color}12` }}
                            title={`${formatClock(event.timestamp)} · ${event.dst_ip} · ${event.confidence.toFixed(1)}%${event.attack_technique_id ? ` · ATT&CK ${event.attack_technique_id}` : ""}`}
                          >
                            {event.classification}
                          </span>
                        </span>
                      );
                    })}
                  </div>

                  {isExpanded && (
                    <div className="mt-1 space-y-0.5">
                      {campaign.techniques.length > 0 && (
                        <div className="flex flex-wrap gap-1">
                          {campaign.techniques.map(t => (
                            <span
                              key={t.technique_id}
                              className="font-mono text-[8px] text-cd-steel border border-cd-border/40 px-1 py-0.5"
                              title={`${t.technique_name ?? ""} (${t.tactic ?? ""})`}
                            >
                              ATT&amp;CK {t.technique_id}{t.tactic ? ` · ${t.tactic}` : ""}
                            </span>
                          ))}
                        </div>
                      )}
                      <div className="text-[8px] text-cd-dim font-mono">
                        targets: {campaign.dst_ips.join(", ")} · avg confidence {campaign.avg_confidence.toFixed(1)}%
                      </div>
                      {Object.entries(campaign.classifications).map(([label, count]) => (
                        <div key={label} className="flex items-center gap-1 text-[8px]">
                          <span className="inline-block h-1.5 w-1.5" style={{ backgroundColor: categoryColor(label) }} />
                          <span className="text-cd-muted">{label}</span>
                          <span className="text-cd-dim font-mono">×{count}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
});

export default TimelinePanel;
