/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        brand: {
          mist: "#f2f7f7",
          canvas: "#ffffff",
          panel: "#f8fbfc",
          border: "#d7e3e8",
          text: "#102a43",
          muted: "#486581",
          primary: "#0f766e",
          primarysoft: "#dff8f6",
          accent: "#ea580c",
          accentsoft: "#ffedd5",
          success: "#15803d",
          successsoft: "#dcfce7",
          info: "#2563eb",
          infosoft: "#dbeafe",
          danger: "#dc2626",
          dangersoft: "#fee2e2"
        }
      },
      fontFamily: {
        sans: ["IBM Plex Sans", "sans-serif"],
        display: ["Sora", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"]
      },
      boxShadow: {
        panel: "0 22px 44px -30px rgba(16, 42, 67, 0.45)",
        card: "0 14px 30px -24px rgba(16, 42, 67, 0.38)"
      },
      keyframes: {
        "fade-up": {
          "0%": { opacity: "0", transform: "translateY(14px)" },
          "100%": { opacity: "1", transform: "translateY(0)" }
        },
        "pulse-dot": {
          "0%, 100%": { transform: "scale(1)", opacity: "0.55" },
          "50%": { transform: "scale(1.35)", opacity: "1" }
        },
        "flash-highlight": {
          "0%": { backgroundColor: "rgba(15, 118, 110, 0.16)" },
          "100%": { backgroundColor: "rgba(255, 255, 255, 0)" }
        }
      },
      animation: {
        "fade-up": "fade-up 340ms ease-out forwards",
        "pulse-dot": "pulse-dot 1.4s ease-in-out infinite",
        "flash-highlight": "flash-highlight 900ms ease-out"
      }
    }
  },
  plugins: []
};

