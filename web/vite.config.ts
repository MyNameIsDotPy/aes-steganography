import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development the API runs separately (cargo run -p stego-server);
// in the containers nginx proxies /api to it.
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: { "/api": process.env.API_URL ?? "http://127.0.0.1:8080" },
  },
  build: {
    target: "es2022",
    cssCodeSplit: true,
    reportCompressedSize: false,
  },
});
