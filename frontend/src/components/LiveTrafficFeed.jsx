import { memo, useCallback, useEffect, useMemo, useRef } from "react";
import { FixedSizeList } from "react-window";
import { BENIGN_LABEL } from "../data/mockData";

const BADGE_CLASSES = {
  [BENIGN_LABEL]:
    "border-cyber-blue/40 bg-cyber-blue/10 text-cyber-blue shadow-glow-sm",
  "DoS/DDoS":
    "border-cyber-pink/40 bg-cyber-pink/10 text-cyber-pink shadow-[0_0_18px_rgba(255,77,109,0.22)]",
  PortScan:
    "border-cyber-violet/40 bg-cyber-violet/10 text-cyber-violet shadow-glow-violet",
  BruteForce:
    "border-cyber-amber/40 bg-cyber-amber/10 text-cyber-amber shadow-[0_0_18px_rgba(255,183,3,0.22)]",
  WebAttack:
    "border-cyber-green/40 bg-cyber-green/10 text-cyber-green shadow-[0_0_18px_rgba(0,245,160,0.22)]",
  Botnet:
    "border-sky-300/40 bg-sky-300/10 text-sky-300 shadow-[0_0_18px_rgba(76,201,240,0.24)]",
  Exploit:
    "border-orange-400/40 bg-orange-400/10 text-orange-400 shadow-[0_0_18px_rgba(251,86,7,0.24)]"
};

const ROW_HEIGHT = 48;
const VISIBLE_ROW_COUNT = 8;
const GRID_TEMPLATE_COLUMNS =
  "minmax(7rem,0.8fr) minmax(12rem,1.35fr) minmax(12rem,1.35fr) minmax(5.5rem,0.65fr) minmax(11rem,1.15fr) minmax(8.5rem,0.95fr)";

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

    return (
      <div
        style={style}
        className={`grid border-b border-white/5 font-mono text-[11px] text-white/75 transition duration-150 hover:bg-blue-500/10 ${
          index % 2 === 0 ? "bg-white/[0.02]" : "bg-transparent"
        } ${row.classification !== BENIGN_LABEL ? "border-l-2 border-cyber-pink/40" : ""} ${row.id === data.newestRowId ? "animate-fade-in-down" : ""}`}
      >
        <div
          className="grid w-full items-center gap-x-4"
          style={{ gridTemplateColumns: GRID_TEMPLATE_COLUMNS }}
        >
          <div className="min-w-0 px-3 py-2 tabular-nums text-white/45">{row.timestamp}</div>
          <div className="min-w-0 truncate px-3 py-2 font-mono tabular-nums text-cyber-blue/80">
            {row.sourceIp}
          </div>
          <div className="min-w-0 truncate px-3 py-2 font-mono tabular-nums text-cyber-blue/80">
            {row.destinationIp}
          </div>
          <div className="min-w-0 px-3 py-2 uppercase text-cyber-violet/75">{row.protocol}</div>
          <div className="min-w-0 px-3 py-2">
            <span className={`inline-flex rounded-full border px-3 py-1 font-mono text-[0.66rem] font-semibold uppercase tracking-[0.18em] ${BADGE_CLASSES[row.classification] ?? BADGE_CLASSES.Exploit}`}>
              {row.classification}
            </span>
          </div>
          <div className="min-w-0 px-3 py-2 text-right tabular-nums text-white/80">
            {row.confidence.toFixed(1)}%
          </div>
        </div>
      </div>
    );
  }, []);

  return (
    <section className="rounded-2xl border border-blue-500/20 bg-white/5 shadow-xl backdrop-blur-md">
      <div className="flex flex-col gap-3 border-b border-white/10 px-4 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="mb-3 border-l-2 border-cyber-blue/40 pl-2 font-mono text-xs uppercase tracking-[0.25em] text-white/60">
            Live Traffic Feed
          </p>
          <h2 className="font-condensed text-2xl uppercase tracking-[0.14em] text-white sm:text-3xl">
            Live Traffic Matrix
          </h2>
        </div>
        <div className="flex items-center gap-2 rounded-full border border-cyber-blue/20 bg-black/20 px-3 py-1 font-mono text-[10px] uppercase tracking-[0.24em] text-cyber-blue/70">
          <span className="inline-block h-2 w-2 rounded-full bg-cyber-blue shadow-glow-sm" />
          Stream Buffer: {rows.length} records
        </div>
      </div>

      <div className="relative overflow-x-auto">
        <div className="min-w-[960px]">
          <div
            className="grid gap-x-4 border-b border-white/10 bg-blue-500/10 text-left font-mono text-xs uppercase tracking-[0.18em] text-cyber-blue"
            style={{ gridTemplateColumns: GRID_TEMPLATE_COLUMNS }}
          >
            <div className="px-3 py-2 font-medium whitespace-nowrap">Timestamp</div>
            <div className="px-3 py-2 font-medium whitespace-nowrap">Source IP</div>
            <div className="px-3 py-2 font-medium whitespace-nowrap">Destination IP</div>
            <div className="px-3 py-2 font-medium whitespace-nowrap">Protocol</div>
            <div className="px-3 py-2 font-medium whitespace-nowrap tracking-[0.14em]">Classification</div>
            <div className="px-3 py-2 text-right font-medium whitespace-nowrap tracking-[0.14em]">Confidence</div>
          </div>
          <FixedSizeList
            ref={listRef}
            className="max-h-[30rem] overflow-auto"
            height={listHeight}
            itemCount={rows.length}
            itemData={itemData}
            itemKey={(index, data) => data.rows[index]?.id ?? index}
            itemSize={ROW_HEIGHT}
            overscanCount={4}
            width="100%"
          >
            {/* Rendering only the visible rows keeps 200 retained records from becoming
                200 mounted DOM nodes and lowers layout/paint work. */}
            {renderRow}
          </FixedSizeList>
        </div>
      </div>
    </section>
  );
});

export default LiveTrafficFeed;
