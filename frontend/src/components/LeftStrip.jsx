import { memo, useMemo } from "react";
import { BENIGN_LABEL, THREAT_CATEGORIES } from "../data/threatCategories";

/*
 * LeftStrip — narrow vertical KPI rail.
 *
 * 5 stacked KPI readouts:
 *   1. Total Events
 *   2. Suspicious Events
 *   3. Suspicious Rate
 *   4. Top Threat
 *   5. Model Confidence (the one place magenta is used)
 *
 * No card wrappers — just stacked data with thin dividers.
 * Tick-mark ruler along the right edge.
 */

const LeftStrip = memo(function LeftStrip({
  totalConnections = 0,
  suspiciousConnections = 0,
  topThreatLabel = "—",
  overallConfidence = 0
}) {
  const suspiciousRate = totalConnections > 0
    ? ((suspiciousConnections / totalConnections) * 100).toFixed(1)
    : "0.0";

  const kpis = useMemo(() => [
    {
      label: "Total Events",
      value: totalConnections.toLocaleString(),
      color: "text-cd-ice",
      glow: "drop-shadow(0 0 6px rgba(63, 169, 245, 0.2))"
    },
    {
      label: "Suspicious",
      value: suspiciousConnections.toLocaleString(),
      color: "text-cd-critical",
      glow: "drop-shadow(0 0 6px rgba(255, 23, 68, 0.2))"
    },
    {
      label: "Susp. Rate",
      value: `${suspiciousRate}%`,
      color: suspiciousConnections > 0 ? "text-cd-warning" : "text-cd-muted",
      glow: suspiciousConnections > 0
        ? "drop-shadow(0 0 6px rgba(255, 176, 32, 0.2))"
        : "none"
    },
    {
      label: "Top Threat",
      value: topThreatLabel.length > 10 ? topThreatLabel.slice(0, 9) + "…" : topThreatLabel,
      color: topThreatLabel === "No suspicious pattern" ? "text-cd-safe" : "text-cd-critical",
      glow: "none",
      isMono: false
    },
    {
      label: "AI Confidence",
      value: `${overallConfidence.toFixed(1)}%`,
      color: "text-cd-magenta",
      glow: "drop-shadow(0 0 6px rgba(255, 47, 208, 0.15))"
    }
  ], [totalConnections, suspiciousConnections, suspiciousRate, topThreatLabel, overallConfidence]);

  return (
    <aside className="cd-strip cd-ticks-right flex flex-col justify-center px-3 py-3 h-full">
      <p className="text-[8px] font-semibold uppercase tracking-[0.14em] text-cd-dim mb-3 text-center">
        ◆ KPI Rail
      </p>

      {kpis.map((kpi, i) => (
        <div key={kpi.label}>
          {i > 0 && <div className="cd-divider my-2" />}
          <div className="py-1">
            <p className="text-[8px] font-semibold uppercase tracking-[0.12em] text-cd-dim">
              {kpi.label}
            </p>
            <p
              className={`mt-0.5 font-mono text-xl font-medium leading-tight ${kpi.color}`}
              style={{ filter: kpi.glow }}
            >
              {kpi.isMono === false ? (
                <span className="font-sans text-base font-semibold">{kpi.value}</span>
              ) : (
                kpi.value
              )}
            </p>
          </div>
        </div>
      ))}

      {/* Bottom filler — small structural element so the strip never looks empty */}
      <div className="mt-auto pt-4">
        <div className="cd-divider" />
        <p className="mt-2 text-[7px] font-semibold uppercase tracking-[0.12em] text-cd-dim text-center">
          Session Active
        </p>
      </div>
    </aside>
  );
});

export default LeftStrip;
