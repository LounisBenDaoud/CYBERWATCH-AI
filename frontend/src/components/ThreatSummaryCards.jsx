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

const CARD_TONES = {
  [BENIGN_LABEL]: "text-cyber-blue",
  "DoS/DDoS": "text-cyber-pink",
  PortScan: "text-cyber-violet",
  BruteForce: "text-cyber-amber",
  WebAttack: "text-cyber-green",
  Botnet: "text-sky-300",
  Exploit: "text-orange-400"
};

const CARD_BORDER_TONES = {
  [BENIGN_LABEL]: "border-b-cyber-blue",
  "DoS/DDoS": "border-b-cyber-pink",
  PortScan: "border-b-cyber-violet",
  BruteForce: "border-b-cyber-amber",
  WebAttack: "border-b-cyber-green",
  Botnet: "border-b-sky-300",
  Exploit: "border-b-orange-400"
};

const ICON_TONES = {
  [BENIGN_LABEL]: "text-cyber-blue shadow-glow-sm",
  "DoS/DDoS": "text-cyber-pink shadow-[0_0_18px_rgba(255,77,109,0.25)]",
  PortScan: "text-cyber-violet shadow-glow-violet",
  BruteForce: "text-cyber-amber shadow-[0_0_18px_rgba(255,183,3,0.22)]",
  WebAttack: "text-cyber-green shadow-[0_0_18px_rgba(0,245,160,0.22)]",
  Botnet: "text-sky-300 shadow-[0_0_18px_rgba(76,201,240,0.24)]",
  Exploit: "text-orange-400 shadow-[0_0_18px_rgba(251,86,7,0.24)]"
};

const ThreatSummaryCards = memo(function ThreatSummaryCards({ cards }) {
  return (
    <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-5">
      {cards.map((card) => (
        (() => {
          const Icon = ICONS[card.iconKey];
          return (
            <article
              key={card.label}
              className={`rounded-2xl border border-blue-500/20 border-b-2 bg-white/5 p-4 shadow-xl backdrop-blur-md transition duration-300 hover:-translate-y-1 hover:bg-white/[0.07] hover:shadow-[0_0_24px_rgba(0,180,255,0.35)] ${CARD_BORDER_TONES[card.label]}`}
            >
              <div className="mb-4 flex items-start justify-between gap-3">
                <p className={`font-mono text-xs uppercase tracking-[0.25em] ${CARD_TONES[card.label]}`}>
                  {card.label}
                </p>
                <span className={`inline-flex rounded-xl border border-white/10 bg-black/30 p-2.5 ${ICON_TONES[card.label]}`}>
                  <Icon className="h-5 w-5" strokeWidth={1.8} />
                </span>
              </div>

              <p className={`font-display text-5xl leading-none text-white ${CARD_TONES[card.label]}`}>
                {card.count}
              </p>
              <p className="mt-2 font-mono text-[10px] uppercase tracking-[0.25em] text-white/45">
                Live classified sessions
              </p>
            </article>
          );
        })()
      ))}
    </section>
  );
});

export default ThreatSummaryCards;
