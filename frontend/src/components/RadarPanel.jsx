import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BENIGN_LABEL, THREAT_CATEGORIES } from "../data/mockData";

/*
 * RadarPanel — the central hero visualization.
 *
 * Pure SVG: concentric range rings, crosshair, rotating phosphor-green
 * sweep beam with fading trail, and live event blips positioned by
 * category (angle) and confidence (radius).
 *
 * Props:
 *   events     — array of { id, classification, confidence, timestamp }
 *   stats      — current summary stats keyed by category label
 *   feedStatus — "live" | "connecting" | "error" | "reconnecting"
 */

const RADAR_SIZE = 400;
const CENTER = RADAR_SIZE / 2;
const RINGS = [60, 100, 140, 175];
const OUTER_RING = RINGS[RINGS.length - 1];
const MAX_BLIPS = 60;
const BLIP_LIFETIME_MS = 12000;

/* Map category label → fixed angle sector (from mockData) */
const CATEGORY_ANGLE_MAP = THREAT_CATEGORIES.reduce((map, cat) => {
  map[cat.label] = cat.angle;
  return map;
}, {});

const CATEGORY_COLOR_MAP = THREAT_CATEGORIES.reduce((map, cat) => {
  map[cat.label] = cat.hex;
  return map;
}, {});

/* Deterministic-ish spread within a sector so blips don't stack */
function hashToOffset(id) {
  let h = 0;
  for (let i = 0; i < id.length; i++) {
    h = ((h << 5) - h + id.charCodeAt(i)) | 0;
  }
  return (Math.abs(h) % 1000) / 1000;
}

function blipPosition(event) {
  const baseAngle = CATEGORY_ANGLE_MAP[event.classification] ?? 0;
  const spread = hashToOffset(event.id) * 40 - 20; // ±20° within sector
  const angleDeg = baseAngle + spread;
  const angleRad = (angleDeg - 90) * (Math.PI / 180);

  /* Confidence maps to radius: higher confidence → closer to center (more severe) */
  const confNorm = Math.max(0.1, Math.min(1, event.confidence / 100));
  const radius = OUTER_RING - confNorm * (OUTER_RING - RINGS[0]) * 0.85
    + hashToOffset(event.id + "r") * 20 - 10;

  return {
    x: CENTER + Math.cos(angleRad) * radius,
    y: CENTER + Math.sin(angleRad) * radius
  };
}

const RadarPanel = memo(function RadarPanel({ events = [], stats = {}, feedStatus = "connecting" }) {
  const [blips, setBlips] = useState([]);
  const blipTimeoutsRef = useRef([]);
  const prevEventIdsRef = useRef(new Set());

  /* Add new blips as events arrive */
  useEffect(() => {
    const newEvents = events.filter(e => !prevEventIdsRef.current.has(e.id));
    if (newEvents.length === 0) return;

    const now = Date.now();
    const newBlips = newEvents.map(e => ({
      ...e,
      ...blipPosition(e),
      color: CATEGORY_COLOR_MAP[e.classification] ?? "#3FA9F5",
      birthTime: now,
      isBenign: e.classification === BENIGN_LABEL
    }));

    setBlips(prev => [...prev, ...newBlips].slice(-MAX_BLIPS));

    /* Track seen IDs */
    const nextIds = new Set(prevEventIdsRef.current);
    newEvents.forEach(e => nextIds.add(e.id));
    /* Keep set bounded */
    if (nextIds.size > 500) {
      const arr = [...nextIds];
      prevEventIdsRef.current = new Set(arr.slice(arr.length - 300));
    } else {
      prevEventIdsRef.current = nextIds;
    }
  }, [events]);

  /* Expire old blips */
  useEffect(() => {
    const interval = setInterval(() => {
      const cutoff = Date.now() - BLIP_LIFETIME_MS;
      setBlips(prev => {
        const next = prev.filter(b => b.birthTime > cutoff);
        return next.length === prev.length ? prev : next;
      });
    }, 2000);
    return () => clearInterval(interval);
  }, []);

  /* Category labels around the perimeter */
  const categoryLabels = useMemo(() =>
    THREAT_CATEGORIES.map(cat => {
      const angleRad = (cat.angle - 90) * (Math.PI / 180);
      const labelRadius = OUTER_RING + 18;
      return {
        label: cat.shortLabel,
        x: CENTER + Math.cos(angleRad) * labelRadius,
        y: CENTER + Math.sin(angleRad) * labelRadius,
        color: cat.hex
      };
    }), []);

  /* Total events for center display */
  const totalEvents = useMemo(() =>
    THREAT_CATEGORIES.reduce((sum, cat) => sum + (stats[cat.label]?.count ?? 0), 0),
    [stats]
  );

  const isLive = feedStatus === "live";

  return (
    <div className="relative flex items-center justify-center w-full h-full cd-brackets">
      {/* Extra brackets (top-right + bottom-left) */}
      <div className="cd-brackets-extra absolute inset-0 pointer-events-none" />

      <svg
        viewBox={`0 0 ${RADAR_SIZE} ${RADAR_SIZE}`}
        className="w-full h-full max-w-[520px] max-h-[520px]"
        aria-label="Radar visualization showing live network events by threat category and severity"
        role="img"
      >
        <defs>
          {/* Sweep trail gradient */}
          <linearGradient id="sweep-trail" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#39FF6A" stopOpacity="0" />
            <stop offset="100%" stopColor="#39FF6A" stopOpacity="0.6" />
          </linearGradient>

          {/* Radial glow for center */}
          <radialGradient id="center-glow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#3FA9F5" stopOpacity="0.12" />
            <stop offset="100%" stopColor="#3FA9F5" stopOpacity="0" />
          </radialGradient>

          {/* Blip glow filter */}
          <filter id="blip-glow" x="-100%" y="-100%" width="300%" height="300%">
            <feGaussianBlur in="SourceGraphic" stdDeviation="2" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>

          {/* Sweep cone — a 30° wedge trailing behind the beam */}
          <clipPath id="radar-clip">
            <circle cx={CENTER} cy={CENTER} r={OUTER_RING + 2} />
          </clipPath>
        </defs>

        {/* Background glow at center */}
        <circle cx={CENTER} cy={CENTER} r={OUTER_RING} fill="url(#center-glow)" />

        {/* Range rings */}
        {RINGS.map((r, i) => (
          <circle
            key={r}
            cx={CENTER}
            cy={CENTER}
            r={r}
            fill="none"
            stroke="rgba(63, 169, 245, 0.12)"
            strokeWidth={i === RINGS.length - 1 ? 1.2 : 0.7}
            strokeDasharray={i < RINGS.length - 1 ? "2 4" : "none"}
          />
        ))}

        {/* Sector divider lines (one per category) */}
        {THREAT_CATEGORIES.map(cat => {
          const rad = (cat.angle - 90) * (Math.PI / 180);
          return (
            <line
              key={cat.label}
              x1={CENTER}
              y1={CENTER}
              x2={CENTER + Math.cos(rad) * OUTER_RING}
              y2={CENTER + Math.sin(rad) * OUTER_RING}
              stroke="rgba(30, 42, 58, 0.5)"
              strokeWidth="0.5"
              strokeDasharray="3 6"
            />
          );
        })}

        {/* Crosshair */}
        <line x1={CENTER} y1={CENTER - OUTER_RING} x2={CENTER} y2={CENTER + OUTER_RING}
          stroke="rgba(30, 42, 58, 0.6)" strokeWidth="0.5" />
        <line x1={CENTER - OUTER_RING} y1={CENTER} x2={CENTER + OUTER_RING} y2={CENTER}
          stroke="rgba(30, 42, 58, 0.6)" strokeWidth="0.5" />

        {/* Small crosshair ticks at center */}
        <line x1={CENTER - 8} y1={CENTER} x2={CENTER - 3} y2={CENTER}
          stroke="rgba(63, 169, 245, 0.5)" strokeWidth="1" />
        <line x1={CENTER + 3} y1={CENTER} x2={CENTER + 8} y2={CENTER}
          stroke="rgba(63, 169, 245, 0.5)" strokeWidth="1" />
        <line x1={CENTER} y1={CENTER - 8} x2={CENTER} y2={CENTER - 3}
          stroke="rgba(63, 169, 245, 0.5)" strokeWidth="1" />
        <line x1={CENTER} y1={CENTER + 3} x2={CENTER} y2={CENTER + 8}
          stroke="rgba(63, 169, 245, 0.5)" strokeWidth="1" />

        {/* Sweep beam + trail (rotates) */}
        <g
          clipPath="url(#radar-clip)"
          style={{
            transformOrigin: `${CENTER}px ${CENTER}px`,
            animation: isLive ? "radar-sweep 4s linear infinite" : "none"
          }}
        >
          {/* Trailing phosphor cone (30° wedge) */}
          <path
            d={`M${CENTER},${CENTER} L${CENTER},${CENTER - OUTER_RING} A${OUTER_RING},${OUTER_RING} 0 0,0 ${CENTER + OUTER_RING * Math.sin(-30 * Math.PI / 180)},${CENTER - OUTER_RING * Math.cos(-30 * Math.PI / 180)} Z`}
            fill="rgba(57, 255, 106, 0.04)"
          />
          {/* Narrower inner trail */}
          <path
            d={`M${CENTER},${CENTER} L${CENTER},${CENTER - OUTER_RING} A${OUTER_RING},${OUTER_RING} 0 0,0 ${CENTER + OUTER_RING * Math.sin(-12 * Math.PI / 180)},${CENTER - OUTER_RING * Math.cos(-12 * Math.PI / 180)} Z`}
            fill="rgba(57, 255, 106, 0.07)"
          />
          {/* Beam line */}
          <line
            x1={CENTER}
            y1={CENTER}
            x2={CENTER}
            y2={CENTER - OUTER_RING}
            stroke="#39FF6A"
            strokeWidth="1.5"
            opacity="0.8"
          />
        </g>

        {/* Event blips */}
        <g filter="url(#blip-glow)">
          {blips.map(blip => {
            const age = (Date.now() - blip.birthTime) / BLIP_LIFETIME_MS;
            const opacity = Math.max(0.2, 1 - age * 0.8);
            const size = blip.isBenign ? 2.5 : 3.5;
            return (
              <g key={blip.id}>
                {/* Ping ripple (only on fresh blips) */}
                {age < 0.15 && (
                  <circle
                    cx={blip.x}
                    cy={blip.y}
                    r="3"
                    fill="none"
                    stroke={blip.color}
                    strokeWidth="1"
                    opacity="0.6"
                    style={{ animation: "blip-ping 1s ease-out forwards" }}
                  />
                )}
                {/* Blip dot */}
                <circle
                  cx={blip.x}
                  cy={blip.y}
                  r={size}
                  fill={blip.color}
                  opacity={opacity}
                  style={{ animation: age > 0.15 ? "blip-idle 2s ease-in-out infinite" : "none" }}
                />
              </g>
            );
          })}
        </g>

        {/* Category labels around perimeter */}
        {categoryLabels.map(label => (
          <text
            key={label.label}
            x={label.x}
            y={label.y}
            fill={label.color}
            fontSize="8"
            fontFamily="Space Grotesk, sans-serif"
            fontWeight="600"
            textAnchor="middle"
            dominantBaseline="central"
            opacity="0.7"
          >
            {label.label}
          </text>
        ))}

        {/* Center data readout */}
        <text
          x={CENTER}
          y={CENTER - 6}
          fill="#EAF0FA"
          fontSize="18"
          fontFamily="JetBrains Mono, monospace"
          fontWeight="500"
          textAnchor="middle"
          dominantBaseline="central"
        >
          {totalEvents.toLocaleString()}
        </text>
        <text
          x={CENTER}
          y={CENTER + 10}
          fill="#7C8AA0"
          fontSize="7"
          fontFamily="Space Grotesk, sans-serif"
          fontWeight="600"
          textAnchor="middle"
          dominantBaseline="central"
          letterSpacing="0.12em"
        >
          EVENTS
        </text>

        {/* Ring distance labels */}
        {RINGS.map((r, i) => (
          <text
            key={`ring-${r}`}
            x={CENTER + 4}
            y={CENTER - r + 3}
            fill="#4A5568"
            fontSize="6"
            fontFamily="JetBrains Mono, monospace"
          >
            {["R1", "R2", "R3", "R4"][i]}
          </text>
        ))}
      </svg>

      {/* Radar status indicator */}
      <div className="absolute bottom-2 left-1/2 -translate-x-1/2 flex items-center gap-1.5">
        <span
          className={`inline-block h-1.5 w-1.5 rounded-full ${isLive
              ? "bg-cd-phosphor animate-blip-idle"
              : feedStatus === "error"
                ? "bg-cd-critical"
                : "bg-cd-warning"
            }`}
        />
        <span className="text-[9px] font-semibold uppercase tracking-[0.12em] text-cd-muted">
          {isLive ? "Sweep active" : feedStatus === "error" ? "Offline" : "Acquiring"}
        </span>
      </div>
    </div>
  );
});

export default RadarPanel;
