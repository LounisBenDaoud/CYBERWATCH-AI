import { memo } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from "recharts";
import { BENIGN_LABEL } from "../data/mockData";

const TOOLTIP_TONES = {
  [BENIGN_LABEL]: "text-cyber-blue",
  "DoS/DDoS": "text-cyber-pink",
  PortScan: "text-cyber-violet",
  BruteForce: "text-cyber-amber",
  WebAttack: "text-cyber-green",
  Botnet: "text-sky-300",
  Exploit: "text-orange-400"
};

const CHART_BAR_COLORS = {
  [BENIGN_LABEL]: "rgba(0,180,255,0.95)",
  "DoS/DDoS": "rgba(255,77,109,0.82)",
  PortScan: "rgba(123,47,255,0.9)",
  BruteForce: "rgba(255,183,3,0.82)",
  WebAttack: "rgba(0,245,160,0.78)",
  Botnet: "rgba(76,201,240,0.82)",
  Exploit: "rgba(251,86,7,0.82)"
};

function CustomTooltip({ active, payload, label }) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }

  return (
    <div className="rounded-2xl border border-cyber-blue/30 bg-black/80 px-3 py-2 font-mono text-[10px] text-white shadow-glow backdrop-blur-md">
      <p
        className={`font-mono text-sm font-semibold uppercase tracking-[0.16em] ${TOOLTIP_TONES[label]}`}
      >
        {label}
      </p>
      <p className="mt-1 font-mono text-[10px] uppercase tracking-[0.2em] text-cyber-blue/60">
        Average confidence
      </p>
      <p className="font-mono text-xl tracking-[0.1em] text-white">
        {payload[0].value}%
      </p>
    </div>
  );
}

const ConfidenceChart = memo(function ConfidenceChart({ data }) {
  return (
    <section className="rounded-2xl border border-blue-500/20 bg-white/5 px-4 py-4 shadow-xl backdrop-blur-md">
      <div className="mb-4 flex flex-col gap-2 border-b border-white/10 pb-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="mb-3 border-l-2 border-cyber-blue/40 pl-2 font-mono text-xs uppercase tracking-[0.25em] text-white/60">
            Confidence Matrix
          </p>
          <h2 className="font-condensed text-2xl uppercase tracking-[0.14em] text-white sm:text-3xl">
            Confidence Chart
          </h2>
        </div>
        <p className="font-mono text-xs uppercase tracking-[0.25em] text-cyber-violet/60">
          Rolling model certainty by threat class
        </p>
      </div>

      <div className="h-[22rem] rounded-2xl border border-blue-500/20 bg-black/60 p-3">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data}>
            <CartesianGrid
              stroke="rgba(255,255,255,0.1)"
              strokeDasharray="2 2"
              vertical={false}
            />
            <XAxis
              dataKey="name"
              axisLine={false}
              tickLine={false}
              tick={{ fill: "rgba(255,255,255,0.45)", fontSize: 10, fontFamily: "JetBrains Mono" }}
            />
            <YAxis
              axisLine={false}
              tickLine={false}
              tick={{ fill: "rgba(255,255,255,0.45)", fontSize: 10, fontFamily: "JetBrains Mono" }}
              domain={[0, 100]}
            />
            <Tooltip cursor={false} content={<CustomTooltip />} />
            <Bar
              dataKey="confidence"
              radius={[0, 0, 0, 0]}
              barSize={34}
              stroke="rgba(0,180,255,0.22)"
              style={{ filter: "drop-shadow(0 0 10px rgba(0,180,255,0.35))" }}
              strokeWidth={1}
            >
              {data.map((entry) => (
                <Cell
                  key={entry.name}
                  fill={CHART_BAR_COLORS[entry.name] ?? CHART_BAR_COLORS["DoS/DDoS"]}
                />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
});

export default ConfidenceChart;
