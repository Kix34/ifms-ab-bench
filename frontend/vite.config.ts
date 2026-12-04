import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// gRPC-Web calls go to the same origin under /ifms.v1.<Service>/<Method>.
// In development Vite proxies them to the Tonic server (no CORS needed);
// in Docker nginx does the same.
const backend = process.env.IFMS_BACKEND_URL ?? "http://127.0.0.1:15051";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      "/ifms.v1.": { target: backend, changeOrigin: false },
    },
  },
  build: { sourcemap: false },
});
