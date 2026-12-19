import { memo, useEffect, useMemo, useRef } from "react";
import { THREAT_CATEGORIES } from "../data/threatCategories";

/*
 * RightStrip — narrow vertical rail for the Priority Alert Log.
 *
 * Compact scrolling list (NOT stacked cards). Each alert is 2 lines max.
 * When critical alerts are active, the left border pulses crimson.
 */

const CATEGORY_COLORS = THREAT_CATEGORIES.reduce((map, cat) => {
  map[cat.label] = cat.hex;
  return map;
}, {});

const RightStrip = memo(function RightStrip({ alerts = [], monitoringActive = false }) {
  const scrollRef = useRef(null);
  const hasCritical = alerts.some(a =>
    a.classification === "DoS/DDoS" || a.classification === "Exploit"
  );

  /* Auto-scroll to bottom as new alerts arrive */
  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [alerts.length]);

  const displayAlerts = useMemo(() => [...alerts].reverse(), [alerts]);

  return (
    <aside
      className={`cd-strip cd-ticks-left flex min-h-0 h-full flex-col overflow-hidden ${hasCritical ? "animate-critical-pulse" : ""}`}
      style={{
        borderLeftColor: hasCritical ? "rgba(255, 23, 68, 0.4)" : undefined,
        borderLeftWidth: hasCritical ? "2px" : undefined
      }}
    >
      {/* Header */}
      <div className="flex items-center justify-between px-3 py-2 border-b border-cd-border/50">
        <p className="text-[8px] font-semibold uppercase tracking-[0.14em] text-cd-dim">
          ◆ Priority Alerts
        </p>
        <span className="cd-tag border-cd-critical/30 bg-cd-critical/5 text-cd-critical text-[8px]">
          {alerts.length}
        </span>
      </div>

      {/* Scrolling alert list */}
      <div ref={scrollRef} className="min-h-0 flex-1 overflow-y-auto px-3 py-1">
        {displayAlerts.length === 0 ? (
          <div className="flex items-center justify-center h-full">
            <p className="text-[9px] text-cd-dim text-center">
              No alerts.<br />{monitoringActive ? "Waiting for live traffic." : "Live monitoring is not active."}
            </p>
          </div>
        ) : (
          <div className="space-y-0">
            {displayAlerts.map((alert, i) => {
              const color = CATEGORY_COLORS[alert.classification] ?? "#FF1744";
              return (
                <div key={alert.id}>
                  {i > 0 && <div className="cd-divider my-1" />}
                  <div className="py-1.5 group">
                    {/* Line 1: severity dot + classification + confidence */}
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span
                          className="inline-block h-1.5 w-1.5 flex-shrink-0"
                          style={{
                            backgroundColor: color,
                            clipPath: "polygon(50% 0%, 100% 50%, 50% 100%, 0% 50%)"
                          }}
                        />
                        <span
                          className="text-[10px] font-semibold truncate"
                          style={{ color }}
                        >
                          {alert.classification}
                        </span>
                      </div>
                      <span className="font-mono text-[10px] font-medium text-cd-text flex-shrink-0">
                        {alert.confidence.toFixed(1)}%
                      </span>
                    </div>
                    {/* Line 2: IPs + timestamp */}
                    <div className="mt-0.5 flex items-center gap-1 text-[9px]">
                      <span className="font-mono text-cd-muted truncate">
                        {alert.sourceIp}
                      </span>
                      <span className="text-cd-dim">→</span>
                      <span className="font-mono text-cd-muted truncate">
                        {alert.destinationIp}
                      </span>
                      <span className="ml-auto font-mono text-cd-dim flex-shrink-0">
                        {alert.timestamp}
                      </span>
                    </div>
                    {alert.detectionSource === "behavior" && alert.ruleId && (
                      <div className="mt-0.5 truncate font-mono text-[8px] uppercase tracking-wide text-cd-warning">
                        RULE · {alert.ruleId}
                      </div>
                    )}
                    {alert.attackTechniqueId && (
                      <div className="mt-0.5 truncate font-mono text-[8px] text-cd-steel" title={`ATT&CK ${alert.attackTechniqueId} — ${alert.attackTechniqueName} (${alert.attackTactic})`}>
                        ATT&amp;CK · {alert.attackTechniqueId}
                        {alert.attackTactic ? ` · ${alert.attackTactic}` : ""}
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Footer */}
      <div className="px-3 py-1.5 border-t border-cd-border/50">
        <p className="text-[7px] font-semibold uppercase tracking-[0.1em] text-cd-dim text-center">
          Newest First • Auto-scroll
        </p>
      </div>
    </aside>
  );
});

export default RightStrip;
