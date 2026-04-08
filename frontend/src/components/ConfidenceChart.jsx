import { memo, useMemo } from "react";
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

function CustomTooltip({ active, payload, label }) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }

  const point = payload[0]?.payload;
  const color = point?.color ?? "#0f766e";

  return (
    <div className="rounded-xl border border-brand-border bg-brand-canvas px-3.5 py-3 shadow-card">
      <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted">
        Category
      </p>
      <p className="mt-1 text-base font-semibold" style={{ color }}>
        {label}
      </p>
      <div className="mt-2 border-t border-brand-border/70 pt-2">
        <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted">
          Average confidence
        </p>
        <p className="mt-1 text-2xl font-semibold text-brand-text">
          {payload[0].value}%
        </p>
      </div>
    </div>
  );
}

const ConfidenceChart = memo(function ConfidenceChart({ data }) {
  const sortedData = useMemo(
    () => [...data].sort((left, right) => right.confidence - left.confidence),
    [data]
  );

  return (
    <section className="dashboard-shell animate-fade-up" style={{ animationDelay: "240ms" }}>
      <div className="mb-5 flex flex-col gap-3 border-b border-brand-border/80 pb-5 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted">
            Confidence analysis
          </p>
          <h2 className="mt-2 text-2xl font-semibold text-brand-text sm:text-3xl">
            Model certainty by category
          </h2>
        </div>
        <p className="max-w-md text-sm leading-6 text-brand-muted">
          Higher values indicate stronger confidence in the model prediction for that category.
        </p>
      </div>

      <div className="h-[24rem] rounded-2xl border border-brand-border bg-brand-canvas p-4">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart
            data={sortedData}
            layout="vertical"
            margin={{ top: 4, right: 16, left: 8, bottom: 4 }}
          >
            <CartesianGrid
              stroke="rgba(72, 101, 129, 0.2)"
              strokeDasharray="3 5"
              horizontal={false}
            />
            <XAxis
              type="number"
              axisLine={false}
              tickLine={false}
              tickFormatter={(value) => `${value}%`}
              tick={{
                fill: "#486581",
                fontSize: 10,
                fontFamily: "JetBrains Mono, monospace"
              }}
              domain={[0, 100]}
            />
            <YAxis
              dataKey="name"
              type="category"
              axisLine={false}
              tickLine={false}
              width={110}
              tick={{
                fill: "#102a43",
                fontSize: 11,
                fontFamily: "JetBrains Mono, monospace"
              }}
            />
            <Tooltip
              cursor={{ fill: "rgba(15, 118, 110, 0.08)" }}
              content={<CustomTooltip />}
            />
            <Bar
              dataKey="confidence"
              radius={[4, 4, 4, 4]}
              barSize={18}
              stroke="rgba(72, 101, 129, 0.22)"
              strokeWidth={0.9}
            >
              {sortedData.map((entry) => (
                <Cell
                  key={entry.name}
                  fill={entry.color}
                  style={{
                    filter: `drop-shadow(0 8px 12px ${withAlpha(entry.color, 0.2)})`
                  }}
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
