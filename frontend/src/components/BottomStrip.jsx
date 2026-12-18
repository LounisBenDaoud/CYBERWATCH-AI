import { memo, useMemo } from "react";
import { BENIGN_LABEL, THREAT_CATEGORIES } from "../data/threatCategories";

/*
 * BottomStrip — full-width strip at the bottom of the Command Deck.
 *
 * Two sub-rows:
 *   Top row:    live traffic ticker (horizontal marquee scroll)
 *   Bottom row: threat category breakdown (thin horizontal segmented bar)
 */

const CATEGORY_COLORS = THREAT_CATEGORIES.reduce((map, cat) => {
  map[cat.label] = cat.hex;
  return map;
}, {});

/* Format a single ticker entry */
function tickerEntry(row) {
  const color = CATEGORY_COLORS[row.classification] ?? "#3FA9F5";
  return { ...row, color };
}

const BottomStrip = memo(function BottomStrip({
  feedRows = [],
  summaryCards = [],
  totalConnections = 0
}) {
  const latestTickerItem = useMemo(() => {
    const latestRow = feedRows[feedRows.length - 1];
    return latestRow ? tickerEntry(latestRow) : null;
  }, [feedRows]);

  /* Category bar segments */
  const segments = useMemo(() =>
    summaryCards.filter(card => card.count > 0).map(card => ({
      label: card.shortLabel,
      hex: card.hex,
      pct: totalConnections > 0 ? Math.max((card.count / totalConnections) * 100, 2) : 0,
      count: card.count
    })),
    [summaryCards, totalConnections]
  );

  return (
    <footer className="cd-strip cd-brackets">
      {/* ─── Top row: Live ticker ─── */}
      <div className="relative overflow-hidden border-b border-cd-border/40 h-[36px] flex items-center">
        {/* Label */}
        <div className="absolute left-0 top-0 bottom-0 w-20 bg-gradient-to-r from-cd-surface via-cd-surface/90 to-transparent z-10 flex items-center pl-3">
          <span className="text-[7px] font-semibold uppercase tracking-[0.12em] text-cd-dim">
            Feed ▸
          </span>
        </div>

        {latestTickerItem ? (
          <div
            key={latestTickerItem.id}
            className="flex w-full items-center justify-center gap-3 px-24 animate-fade-in whitespace-nowrap"
          >
            <span
              className="inline-block h-1.5 w-1.5 flex-shrink-0"
              style={{
                backgroundColor: latestTickerItem.color,
                clipPath: "polygon(50% 0%, 100% 50%, 50% 100%, 0% 50%)"
              }}
            />
            <span className="font-mono text-[10px] text-cd-dim">
              {latestTickerItem.timestamp}
            </span>
            <span className="font-mono text-[10px] text-cd-muted">
              {latestTickerItem.sourceIp}
            </span>
            <span className="text-cd-dim text-[9px]">→</span>
            <span className="font-mono text-[10px] text-cd-muted">
              {latestTickerItem.destinationIp}
            </span>
            <span
              className="text-[9px] font-semibold"
              style={{ color: latestTickerItem.color }}
            >
              {latestTickerItem.classification}
            </span>
            <span className="font-mono text-[10px] text-cd-text">
              {latestTickerItem.confidence.toFixed(0)}%
            </span>
            <span className="font-mono text-[8px] uppercase tracking-wider text-cd-dim">
              {latestTickerItem.detectionSource === "behavior"
                ? `RULE:${latestTickerItem.ruleId}`
                : "MODEL"}
            </span>
          </div>
        ) : (
          <div className="flex items-center justify-center w-full">
            <span className="text-[9px] text-cd-dim">Awaiting traffic data…</span>
          </div>
        )}

        {/* Right fade */}
        <div className="absolute right-0 top-0 bottom-0 w-16 bg-gradient-to-l from-cd-surface to-transparent z-10" />
      </div>

      {/* ─── Bottom row: Threat category segmented bar ─── */}
      <div className="h-[36px] flex items-center px-3 gap-2">
        <span className="text-[7px] font-semibold uppercase tracking-[0.12em] text-cd-dim flex-shrink-0 w-16">
          Threat ▸
        </span>

        {segments.length === 0 ? (
          <div className="flex-1 h-3 bg-cd-border/20 rounded-sm" />
        ) : (
          <div className="flex-1 flex h-3 overflow-hidden"
            style={{ clipPath: "polygon(3px 0, calc(100% - 3px) 0, 100% 3px, 100% calc(100% - 3px), calc(100% - 3px) 100%, 3px 100%, 0 calc(100% - 3px), 0 3px)" }}
          >
            {segments.map((seg, i) => (
              <div
                key={seg.label}
                className="relative group flex items-center justify-center transition-all duration-300"
                style={{
                  width: `${seg.pct}%`,
                  backgroundColor: seg.hex,
                  opacity: 0.8,
                  borderRight: i < segments.length - 1 ? "1px solid rgba(6, 10, 16, 0.6)" : "none"
                }}
              >
                {seg.pct > 8 && (
                  <span className="text-[7px] font-semibold text-cd-base tracking-wider">
                    {seg.label}
                  </span>
                )}
                {/* Hover tooltip */}
                <div className="absolute bottom-full left-1/2 -translate-x-1/2 mb-1 px-2 py-1 bg-cd-elevated border border-cd-border text-[8px] text-cd-text whitespace-nowrap opacity-0 group-hover:opacity-100 transition-opacity pointer-events-none z-20"
                  style={{ clipPath: "polygon(4px 0, calc(100% - 4px) 0, 100% 4px, 100% calc(100% - 4px), calc(100% - 4px) 100%, 4px 100%, 0 calc(100% - 4px), 0 4px)" }}
                >
                  <span style={{ color: seg.hex }}>{seg.label}</span>
                  <span className="text-cd-muted"> — </span>
                  <span className="font-mono">{seg.count}</span>
                  <span className="text-cd-muted"> ({seg.pct.toFixed(1)}%)</span>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Total count */}
        <span className="font-mono text-[9px] text-cd-muted flex-shrink-0">
          Σ {totalConnections.toLocaleString()}
        </span>
      </div>
    </footer>
  );
});

export default BottomStrip;
