import { ShieldAlert, ShieldCheck } from "lucide-react";
import { memo, useCallback, useEffect, useMemo, useRef } from "react";
import { FixedSizeList } from "react-window";
import { BENIGN_LABEL, THREAT_CATEGORIES } from "../data/mockData";

const CATEGORY_COLORS = THREAT_CATEGORIES.reduce((map, category) => {
  map[category.label] = category.hex;
  return map;
}, {});

const ROW_HEIGHT = 58;
const VISIBLE_ROW_COUNT = 9;
const GRID_TEMPLATE_COLUMNS =
  "minmax(7rem,0.7fr) minmax(13rem,1.3fr) minmax(13rem,1.3fr) minmax(6rem,0.6fr) minmax(12rem,1fr) minmax(8rem,0.75fr)";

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

const LiveTrafficFeed = memo(function LiveTrafficFeed({ rows, newestRowId }) {
  const listRef = useRef(null);

  useEffect(() => {
    if (rows.length > 0 && listRef.current) {
      listRef.current.scrollToItem(rows.length - 1, "end");
    }
  }, [rows.length]);

  const listHeight = useMemo(
    () => Math.max(Math.min(rows.length, VISIBLE_ROW_COUNT), 1) * ROW_HEIGHT,
    [rows.length]
  );
  const itemData = useMemo(
    () => ({ newestRowId, rows }),
    [newestRowId, rows]
  );

  const renderRow = useCallback(({ data, index, style }) => {
    const row = data.rows[index];
    if (!row) {
      return null;
    }

    const isThreat = row.classification !== BENIGN_LABEL;
    const accent = CATEGORY_COLORS[row.classification] ?? "#be123c";
    const badgeStyle = {
      color: accent,
      borderColor: withAlpha(accent, 0.32),
      backgroundColor: withAlpha(accent, 0.11)
    };

    return (
      <div
        style={style}
        className={`grid transition-colors duration-200 hover:bg-brand-primarysoft/30 ${row.id === data.newestRowId ? "animate-flash-highlight" : ""
          }`}
      >
        <div
          className="grid w-full items-center gap-x-4"
          style={{
            borderLeft: `3px solid ${withAlpha(accent, 0.58)}`,
            gridTemplateColumns: GRID_TEMPLATE_COLUMNS
          }}
        >
          <div className="min-w-0 px-3 py-3 font-mono text-[10px] uppercase tracking-[0.2em] text-brand-muted">
            {row.timestamp}
          </div>
          <div className="min-w-0 truncate px-3 py-3 font-mono text-[11px] tabular-nums text-brand-text">
            {row.sourceIp}
          </div>
          <div className="min-w-0 truncate px-3 py-3 font-mono text-[11px] tabular-nums text-brand-text">
            {row.destinationIp}
          </div>
          <div className="min-w-0 px-3 py-3 font-mono text-[10px] uppercase tracking-[0.2em] text-brand-muted">
            {row.protocol}
          </div>
          <div className="min-w-0 px-3 py-3">
            <span
              className="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[10px] font-semibold"
              style={badgeStyle}
            >
              {isThreat ? (
                <ShieldAlert className="h-3.5 w-3.5" strokeWidth={2} />
              ) : (
                <ShieldCheck className="h-3.5 w-3.5" strokeWidth={2} />
              )}
              {row.classification}
            </span>
          </div>
          <div className="min-w-0 px-3 py-3 text-right font-mono text-[11px] tabular-nums text-brand-text">
            {row.confidence.toFixed(1)}%
          </div>
        </div>
      </div>
    );
  }, []);

  return (
    <section className="dashboard-shell animate-fade-up" style={{ animationDelay: "140ms" }}>
      <div className="flex flex-col gap-3 border-b border-brand-border/80 pb-5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted">
            Live traffic feed
          </p>
          <h2 className="mt-2 text-2xl font-semibold text-brand-text sm:text-3xl">
            Network events stream
          </h2>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-brand-muted">
            Track every connection in near real time. Suspicious rows are highlighted and labeled for quick scanning.
          </p>
        </div>
        <span className="status-pill border-brand-primary/25 bg-brand-primarysoft text-brand-primary">
          <span className="inline-block h-2 w-2 rounded-full bg-brand-primary animate-pulse-dot" />
          {rows.length} recent events loaded
        </span>
      </div>

      <div className="pt-4">
        {rows.length === 0 ? (
          <div className="surface-panel-soft border-dashed text-center">
            <p className="text-lg font-semibold text-brand-text">
              Waiting for traffic data
            </p>
            <p className="mt-2 text-sm leading-6 text-brand-muted">
              New events will appear here with source, destination, classification, and confidence.
            </p>
          </div>
        ) : (
          <div className="relative overflow-x-auto rounded-2xl border border-brand-border bg-brand-canvas">
            <div className="min-w-[980px]">
              <div
                className="grid gap-x-4 border-b border-brand-border/80 bg-brand-panel text-left font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted"
                style={{ gridTemplateColumns: GRID_TEMPLATE_COLUMNS }}
              >
                <div className="px-3 py-2.5 whitespace-nowrap">Time</div>
                <div className="px-3 py-2.5 whitespace-nowrap">Source IP</div>
                <div className="px-3 py-2.5 whitespace-nowrap">Destination IP</div>
                <div className="px-3 py-2.5 whitespace-nowrap">Protocol</div>
                <div className="px-3 py-2.5 whitespace-nowrap">Classification</div>
                <div className="px-3 py-2.5 text-right whitespace-nowrap">Confidence</div>
              </div>
              <FixedSizeList
                ref={listRef}
                className="max-h-[32rem] overflow-auto"
                height={listHeight}
                itemCount={rows.length}
                itemData={itemData}
                itemKey={(index, data) => data.rows[index]?.id ?? index}
                itemSize={ROW_HEIGHT}
                overscanCount={4}
                width="100%"
              >
                {renderRow}
              </FixedSizeList>
            </div>
          </div>
        )}
        <p className="mt-3 font-mono text-[10px] leading-5 text-brand-muted">
          Tip: rows with red, orange, blue, or teal highlights indicate suspicious activity categories.
        </p>
      </div>
    </section>
  );
});

export default LiveTrafficFeed;
