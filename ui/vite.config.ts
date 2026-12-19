/// <reference types="vitest/config" />
import path from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { consoleFixtures, consoleTestFixtures } from "./demo/console.ts";

// Until #993 lands, both entry points use local data. Never proxy a demo edit to Core.
export default defineConfig(({ mode }) => ({
  plugins: [react(), mode === "test" ? consoleTestFixtures : consoleFixtures],
  resolve: {
    alias: { "@": path.resolve(import.meta.dirname, "src") },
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
  test: {
    environment: "jsdom",
    globals: false,
    setupFiles: ["./src/test/setup.ts"],
    css: false,
    restoreMocks: true,
    include: ["src/**/*.test.{ts,tsx}", "console/**/*.test.{ts,tsx}", "demo/**/*.test.ts", "dev/**/*.test.ts"],
    // Whole-app tests wait up to 8 s per step under a loaded machine; CI's shared runner (the Rust
    // job runs beside this one) took over 15 s for the longest flows.
    testTimeout: 45_000,
    // `npm test -- --coverage` writes coverage/cobertura-coverage.xml, which the coverage workflow
    // uploads. Its paths are relative to the repository root, as GitHub shows them.
    coverage: {
      provider: "v8",
      include: ["src/**/*.{ts,tsx}", "console/**/*.{ts,tsx}"],
      exclude: ["src/**/*.test.{ts,tsx}", "console/**/*.test.{ts,tsx}", "src/**/testing.ts", "src/test/**"],
      reporter: [["cobertura", { projectRoot: path.resolve(import.meta.dirname, "..") }], "text-summary"],
    },
  },
}));
