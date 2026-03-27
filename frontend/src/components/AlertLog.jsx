import { memo, useEffect, useRef } from "react";
import { BENIGN_LABEL } from "../data/mockData";

const ALERT_TONES = {
  [BENIGN_LABEL]: "text-cyber-blue",
  "DoS/DDoS": "text-cyber-pink",
  PortScan: "text-[#c084fc]",
  BruteForce: "text-cyber-amber",
  WebAttack: "text-cyber-green",
  Botnet: "text-sky-300",
  Exploit: "text-orange-400"
};

const AlertLog = memo(function AlertLog({ alerts }) {
  const scrollRef = useRef(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [alerts.length]);

  return (
    <section className="rounded-2xl border border-blue-500/20 bg-white/5 shadow-xl backdrop-blur-md">
      <div className="flex flex-col gap-3 border-b border-white/10 px-4 py-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="mb-3 border-l-2 border-cyber-blue/40 pl-2 font-mono text-xs uppercase tracking-[0.25em] text-white/60">
            Alert Log
          </p>
          <h2 className="font-condensed text-2xl uppercase tracking-[0.14em] text-white sm:text-3xl">
            Alert Log
          </h2>
        </div>
        <p className="font-mono text-xs uppercase tracking-[0.25em] text-cyber-violet/60">
          Last 10 escalated detections
        </p>
      </div>

      <div
        ref={scrollRef}
        className="max-h-[30rem] overflow-auto rounded-2xl border border-white/10 bg-black/60 px-4 py-4 font-mono text-xs"
      >
        {alerts.length === 0 ? (
          <div className="rounded-xl border border-dashed border-white/10 bg-black/20 px-3 py-4 text-[10px] uppercase tracking-[0.22em] text-white/35">
            [Awaiting elevated detections from the live classifier feed]
          </div>
        ) : (
          <div className="space-y-1">
            {alerts.map((alert, index) => (
              <div
                key={alert.id}
                className={`rounded-xl border border-white/5 bg-black/30 px-3 py-2 leading-5 ${ALERT_TONES[alert.classification] ?? ALERT_TONES.Exploit} ${index === alerts.length - 1 ? "animate-fade-in-down" : ""}`}
              >
                <span className="text-white/35">
                  [{alert.classification === BENIGN_LABEL ? "OK" : "THREAT"}]
                </span>{" "}
                <span className="text-white/35">{alert.timestamp}</span>{" "}
                <span className="text-white/20">{"\u203a"}</span>{" "}
                <span className="font-semibold">{alert.classification.toUpperCase()}</span>{" "}
                <span className="text-white/20">{"\u203a"}</span>{" "}
                <span>{alert.sourceIp}</span>{" "}
                <span className="text-white/20">{"\u2192"}</span>{" "}
                <span>{alert.destinationIp}</span>{" "}
                <span className="text-white/20">{"\u203a"}</span>{" "}
                <span>{alert.protocol}</span>{" "}
                <span className="text-white/20">{"\u203a"}</span>{" "}
                <span>{alert.confidence.toFixed(1)}%</span>
              </div>
            ))}
          </div>
        )}
        <div className="mt-4 flex items-center gap-2 border-t border-white/10 pt-3 font-mono text-[10px] uppercase tracking-[0.24em] text-cyber-blue/55">
          <span className="animate-blink-cursor text-cyber-blue">{"\u258c"}</span>
          Comms channel open
        </div>
      </div>
    </section>
  );
});

export default AlertLog;
