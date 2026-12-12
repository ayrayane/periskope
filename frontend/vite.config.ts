import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // Fonts as files, never inlined as data: URIs, which the nginx Content-Security-Policy (default-src 'self') refuses.
  build: { assetsInlineLimit: (file) => (file.endsWith(".woff2") || file.endsWith(".woff") ? false : undefined) },
  server: { proxy: { "/api": process.env.PERISKOPE_API ?? "http://localhost:8000" } },
  test: { environment: "jsdom" },
});
