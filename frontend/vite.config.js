import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true
  },
  // Exposing PERFORMANCE_MODE at build time lets the frontend disable non-critical
  // work without adding another configuration surface.
  define: {
    "import.meta.env.PERFORMANCE_MODE": JSON.stringify(
      process.env.PERFORMANCE_MODE ?? ""
    )
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          react: ["react", "react-dom"],
          charts: ["recharts"]
        }
      }
    }
  }
});
