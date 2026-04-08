import { AlertTriangle, ShieldAlert } from "lucide-react";
import { memo, useMemo } from "react";
import { THREAT_CATEGORIES } from "../data/mockData";

const CATEGORY_COLORS = THREAT_CATEGORIES.reduce((map, category) => {
  map[category.label] = category.hex;
  return map;
}, {});

function withAlpha(hex, alpha) {
  const normalized = hex.replace("#", "");
  if (normalized.length !== 6) {
    return hex;
  }

  const red = Number.parseInt(normalized.slice(0, 2), 16);
  const green = Number.parseInt(normalized.slice(2, 4), 16);
  const blue = Number.parseInt(normalized.slice(4, 6), 16);
  return `rgba(${red}, ${green}, ${blue}, ${alpha})`;
}

const AlertLog = memo(function AlertLog({ alerts }) {
  const displayAlerts = useMemo(() => [...alerts].reverse(), [alerts]);

  return (
    <section className="dashboard-shell animate-fade-up" style={{ animationDelay: "190ms" }}>
      <div className="flex flex-col gap-3 border-b border-brand-border/80 pb-5 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted">
            Priority alert log
          </p>
          <h2 className="mt-2 text-2xl font-semibold text-brand-text sm:text-3xl">
            Suspicious detections only
          </h2>
          <p className="mt-2 max-w-xl text-sm leading-6 text-brand-muted">
            This panel highlights events that are not classified as normal traffic so analysts can prioritize quickly.
          </p>
        </div>
        <div className="status-pill border-brand-danger/30 bg-brand-dangersoft text-brand-danger">
          <ShieldAlert className="h-3.5 w-3.5" strokeWidth={2} />
          {alerts.length} active alerts
        </div>
      </div>

      <div className="pt-4" aria-live="polite">
        {displayAlerts.length === 0 ? (
          <div className="surface-panel-soft border-dashed text-center">
            <p className="text-lg font-semibold text-brand-text">
              No suspicious detections right now
            </p>
            <p className="mt-2 text-sm leading-6 text-brand-muted">
              New entries appear automatically when the model flags non-normal activity.
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            {displayAlerts.map((alert, index) => {
              const accent = CATEGORY_COLORS[alert.classification] ?? "#be123c";
              return (
                <article
                  key={alert.id}
                  className={`surface-panel-soft transition-all duration-300 hover:-translate-y-0.5 ${index === 0 ? "animate-fade-up" : ""
                    }`}
                  style={{
                    borderColor: withAlpha(accent, 0.34),
                    backgroundColor: withAlpha(accent, 0.08),
                    boxShadow:
                      index === 0 ? `0 14px 28px -24px ${withAlpha(accent, 0.75)}` : undefined
                  }}
                >
                  <div className="flex items-start justify-between gap-4">
                    <div>
                      <div
                        className="inline-flex items-center gap-2 rounded-full border px-2.5 py-1 font-mono text-[10px] font-semibold"
                        style={{
                          color: accent,
                          borderColor: withAlpha(accent, 0.38),
                          backgroundColor: withAlpha(accent, 0.12)
                        }}
                      >
                        <span
                          className="h-2 w-2 rounded-full"
                          style={{ backgroundColor: accent }}
                        />
                        {alert.classification}
                      </div>
                      <p className="mt-3 text-sm leading-6 text-brand-muted">
                        <span className="font-mono text-[11px] text-brand-text">{alert.sourceIp}</span>
                        <span className="mx-2 font-semibold text-brand-primary">to</span>
                        <span className="font-mono text-[11px] text-brand-text">{alert.destinationIp}</span>
                      </p>
                    </div>
                    <div className="text-right">
                      <p className="font-display text-2xl font-semibold text-brand-text">
                        {alert.confidence.toFixed(1)}%
                      </p>
                      <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted">
                        confidence
                      </p>
                    </div>
                  </div>
                  <div className="mt-3 flex flex-wrap gap-2 font-mono text-[10px] text-brand-muted">
                    <span className="rounded-full border border-brand-border bg-brand-canvas px-2.5 py-1">
                      Time: {alert.timestamp}
                    </span>
                    <span className="rounded-full border border-brand-border bg-brand-canvas px-2.5 py-1">
                      Protocol: {alert.protocol}
                    </span>
                    <span
                      className="rounded-full border px-2.5 py-1"
                      style={{
                        color: accent,
                        borderColor: withAlpha(accent, 0.38),
                        backgroundColor: withAlpha(accent, 0.12)
                      }}
                    >
                      Needs review
                    </span>
                  </div>
                </article>
              );
            })}
          </div>
        )}
        <div className="mt-4 flex items-center gap-2 border-t border-brand-border/80 pt-3 font-mono text-[10px] text-brand-muted">
          <AlertTriangle className="h-3.5 w-3.5 text-brand-danger" strokeWidth={2} />
          Newest alerts appear first for faster triage.
        </div>
      </div>
    </section>
  );
});

export default AlertLog;
