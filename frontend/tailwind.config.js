/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        "cyber-black": "#050508",
        "cyber-black-soft": "#0a0a12",
        "cyber-blue": "#00b4ff",
        "cyber-violet": "#7b2fff",
        "cyber-pink": "#ff4d6d",
        "cyber-amber": "#ffb703",
        "cyber-green": "#00f5a0"
      },
      fontFamily: {
        display: ['"Orbitron"', '"Share Tech Mono"', "sans-serif"],
        condensed: ['"Share Tech Mono"', '"Orbitron"', "sans-serif"],
        mono: ['"JetBrains Mono"', "monospace"]
      },
      boxShadow: {
        glow: "0 0 20px rgba(0, 180, 255, 0.4), 0 0 60px rgba(0, 180, 255, 0.15)",
        "glow-violet": "0 0 22px rgba(123, 47, 255, 0.32)",
        "glow-sm": "0 0 10px rgba(0, 180, 255, 0.2)"
      },
      keyframes: {
        "blink-cursor": {
          "0%, 100%": { opacity: "1" },
          "50%": { opacity: "0" }
        },
        "fade-in-down": {
          "0%": { opacity: "0", transform: "translateY(-6px)" },
          "100%": { opacity: "1", transform: "translateY(0)" }
        }
      },
      animation: {
        "blink-cursor": "blink-cursor 1s step-end infinite",
        "fade-in-down": "fade-in-down 180ms ease-out"
      }
    }
  },
  plugins: []
};
