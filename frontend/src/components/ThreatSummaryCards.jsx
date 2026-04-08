import { memo } from "react";
import { Bot, Flame, Globe, Lock, Search, ShieldAlert, ShieldCheck } from "lucide-react";
import { BENIGN_LABEL } from "../data/mockData";

const ICONS = {
  benign: ShieldCheck,
  dos: ShieldAlert,
  portscan: Search,
  bruteforce: Lock,
  webattack: Globe,
  botnet: Bot,
  exploit: Flame
};

const CATEGORY_NOTES = {
  [BENIGN_LABEL]: "Expected network behavior with no threat signature.",
  "DoS/DDoS": "Traffic flood pattern that may impact service availability.",
  PortScan: "Sequential probing suggests reconnaissance activity.",
  BruteForce: "Repeated authentication attempts against protected endpoints.",
  WebAttack: "Suspicious web-layer requests that may target app vulnerabilities.",
  Botnet: "Potential command-and-control or coordinated bot traffic.",
  Exploit: "Exploit-like behavior that needs immediate review."
};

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

const ThreatSummaryCards = memo(function ThreatSummaryCards({
  cards,
  totalConnections = 0
}) {
  return (
    <section className="dashboard-shell animate-fade-up" style={{ animationDelay: "90ms" }}>
      <div className="flex flex-col gap-3 border-b border-brand-border/80 pb-5 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted">
            Threat overview
          </p>
          <h2 className="mt-2 text-2xl font-semibold text-brand-text sm:text-3xl">
            Classification by category
          </h2>
          <p className="mt-2 max-w-3xl text-sm leading-6 text-brand-muted">
            Each card shows how often a category appeared, what share of traffic it represents, and average confidence.
          </p>
        </div>
        <span className="status-pill border-brand-primary/20 bg-brand-primarysoft text-brand-primary">
          {totalConnections.toLocaleString()} events observed
        </span>
      </div>

      <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {cards.map((card) => {
          const Icon = ICONS[card.iconKey];
          const tintedSurface = withAlpha(card.hex, 0.09);
          const tintedBorder = withAlpha(card.hex, 0.34);
          const progressWidth = Math.max(card.share, card.count > 0 ? 6 : 0);

          return (
            <article
              key={card.label}
              className="surface-panel-soft transition-transform duration-300 hover:-translate-y-0.5"
              style={{
                borderColor: tintedBorder,
                backgroundColor: tintedSurface
              }}
            >
              <div className="flex items-start justify-between gap-4">
                <div>
                  <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted">
                    Category
                  </p>
                  <h3 className="mt-1 text-lg font-semibold text-brand-text" style={{ color: card.hex }}>
                    {card.label}
                  </h3>
                  <p className="mt-2 text-sm leading-6 text-brand-muted">
                    {CATEGORY_NOTES[card.label]}
                  </p>
                </div>
                <span
                  className="inline-flex rounded-xl border p-2.5"
                  style={{
                    backgroundColor: withAlpha(card.hex, 0.13),
                    borderColor: withAlpha(card.hex, 0.32),
                    color: card.hex
                  }}
                >
                  <Icon className="h-4 w-4" strokeWidth={2.1} />
                </span>
              </div>

              <div className="mt-5 flex items-end justify-between gap-5">
                <div>
                  <p className="font-display text-3xl font-semibold leading-none text-brand-text sm:text-4xl">
                    {card.count}
                  </p>
                  <p className="mt-1 font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-muted">
                    events
                  </p>
                </div>
                <div className="text-right">
                  <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-brand-muted">
                    {card.share}% of traffic
                  </p>
                  <p className="mt-0.5 font-mono text-[10px] text-brand-muted">
                    {card.avgConfidence.toFixed(1)}% avg confidence
                  </p>
                </div>
              </div>

              <div className="mt-4">
                <div className="h-1.5 rounded-full bg-brand-border/70">
                  <div
                    className="h-1.5 rounded-full transition-all duration-500"
                    style={{
                      width: `${progressWidth}%`,
                      backgroundColor: card.hex
                    }}
                  />
                </div>
              </div>
            </article>
          );
        })}
      </div>
    </section>
  );
});

export default ThreatSummaryCards;
