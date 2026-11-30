import { defineConfig } from "vite";

export default defineConfig({
  server: {
    port: 5173,
    // The dashboard imports the shared locale catalogs from ../backend.
    fs: { allow: [".."] },
    proxy: { "/api": "http://127.0.0.1:8000" },
  },
  build: { outDir: "dist", emptyOutDir: true },
});
