import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In dev, /api and /health are proxied to FastAPI, so the browser sees one origin (no CORS).
const backend = process.env.BACKEND_URL ?? "http://localhost:8000";

export default defineConfig({
  plugins: [react()],
  server: {
    host: true,
    port: 8501,
    proxy: { "/api": backend, "/health": backend },
  },
});
