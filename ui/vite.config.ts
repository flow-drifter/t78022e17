/// <reference types="vitest/config" />
import path from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { picketDemo } from "./demo/plugin";
import { coreProxy, coreTarget } from "./dev/core-proxy";

// `npm run dev` proxies the API (and the UI WebSocket) to a running picket-core
// (dev/core-proxy.ts). `npm run demo` (mode "demo") serves seeded data instead
// (demo/plugin.ts). Builds and tests don't read PICKET_CORE_DEV_URL.
export default defineConfig(({ command, mode }) => ({
  plugins: [react(), tailwindcss(), ...(mode === "demo" ? [picketDemo()] : [])],
  resolve: {
    alias: { "@": path.resolve(__dirname, "src") },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // Never inline assets as data: URIs: the CSP (core.md §12) allows data: only for images,
    // and fonts or other assets would fall under default-src 'self'.
    assetsInlineLimit: 0,
    chunkSizeWarningLimit: 1500,
    sourcemap: false,
  },
  server:
    command === "serve" && mode !== "demo" && mode !== "test"
      ? { proxy: coreProxy(coreTarget(process.env.PICKET_CORE_DEV_URL)) }
      : {},
  test: {
    environment: "jsdom",
    globals: false,
    setupFiles: ["./src/test/setup.ts"],
    css: false,
    restoreMocks: true,
    include: ["src/**/*.test.{ts,tsx}", "demo/**/*.test.ts", "dev/**/*.test.ts"],
    // Whole-app tests wait up to 8 s per step under a loaded machine; CI's shared runner (the Rust
    // job runs beside this one) took over 15 s for the longest flows.
    testTimeout: 45_000,
    // `npm test -- --coverage` writes coverage/cobertura-coverage.xml, which the coverage workflow
    // uploads. Its paths are relative to the repository root, as GitHub shows them.
    coverage: {
      provider: "v8",
      include: ["src/**/*.{ts,tsx}"],
      exclude: ["src/**/*.test.{ts,tsx}", "src/**/testing.ts", "src/test/**"],
      reporter: [["cobertura", { projectRoot: path.resolve(__dirname, "..") }], "text-summary"],
    },
  },
}));
