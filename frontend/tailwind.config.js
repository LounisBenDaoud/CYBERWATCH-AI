/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        cd: {
          base: "rgb(var(--cd-base) / <alpha-value>)",
          surface: "rgb(var(--cd-surface) / <alpha-value>)",
          elevated: "rgb(var(--cd-elevated) / <alpha-value>)",
          border: "rgb(var(--cd-border) / <alpha-value>)",
          ice: "rgb(var(--cd-ice) / <alpha-value>)",
          steel: "rgb(var(--cd-steel) / <alpha-value>)",
          phosphor: "rgb(var(--cd-phosphor) / <alpha-value>)",
          critical: "rgb(var(--cd-critical) / <alpha-value>)",
          warning: "rgb(var(--cd-warning) / <alpha-value>)",
          safe: "rgb(var(--cd-safe) / <alpha-value>)",
          magenta: "rgb(var(--cd-magenta) / <alpha-value>)",
          text: "rgb(var(--cd-text) / <alpha-value>)",
          muted: "rgb(var(--cd-muted) / <alpha-value>)",
          dim: "rgb(var(--cd-dim) / <alpha-value>)"
        }
      },
      fontFamily: {
        sans: ["Space Grotesk", "sans-serif"],
        display: ["Chakra Petch", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"]
      },
      boxShadow: {
        "glow-ice": "0 0 12px rgba(63, 169, 245, 0.15), 0 0 24px rgba(63, 169, 245, 0.06)",
        "glow-critical": "0 0 12px rgba(255, 23, 68, 0.2), 0 0 24px rgba(255, 23, 68, 0.08)",
        "glow-phosphor": "0 0 10px rgba(57, 255, 106, 0.15), 0 0 20px rgba(57, 255, 106, 0.06)"
      },
      keyframes: {
        "radar-sweep": {
          "0%": { transform: "rotate(0deg)" },
          "100%": { transform: "rotate(360deg)" }
        },
        "blip-ping": {
          "0%": { transform: "scale(1)", opacity: "1" },
          "70%": { transform: "scale(2.5)", opacity: "0" },
          "100%": { transform: "scale(2.5)", opacity: "0" }
        },
        "blip-idle": {
          "0%, 100%": { opacity: "0.7" },
          "50%": { opacity: "1" }
        },
        "critical-pulse": {
          "0%, 100%": {
            boxShadow: "inset 3px 0 8px rgba(255, 23, 68, 0.15), 0 0 8px rgba(255, 23, 68, 0.1)"
          },
          "50%": {
            boxShadow: "inset 3px 0 16px rgba(255, 23, 68, 0.3), 0 0 20px rgba(255, 23, 68, 0.15)"
          }
        },
        "ticker-scroll": {
          "0%": { transform: "translateX(0)" },
          "100%": { transform: "translateX(-50%)" }
        },
        "fade-in": {
          "0%": { opacity: "0" },
          "100%": { opacity: "1" }
        }
      },
      animation: {
        "radar-sweep": "radar-sweep 4s linear infinite",
        "blip-ping": "blip-ping 1s ease-out forwards",
        "blip-idle": "blip-idle 2s ease-in-out infinite",
        "critical-pulse": "critical-pulse 2s ease-in-out infinite",
        "ticker-scroll": "ticker-scroll 30s linear infinite",
        "fade-in": "fade-in 300ms ease-out forwards"
      }
    }
  },
  plugins: []
};
