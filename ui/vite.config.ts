/// <reference types="vitest/config" />
import path from "node:path";
import { defineConfig, normalizePath, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { schemaDefaults } from "./build/schema-defaults.ts";
import { consoleFixtures, consoleTestFixtures } from "./demo/console.ts";
import { coreProxy, coreTarget } from "./dev/core-proxy.ts";

const demoHtmlEntry: Plugin = {
  name: "demo-html-entry",
  transformIndexHtml: {
    order: "pre",
    handler(html) {
      return html
        .replace("<title>Picket</title>", "<title>Picket · Demo</title>")
        .replace('src="/src/main.tsx"', 'src="/console/app.tsx"');
    },
  },
};

const liveIsolation: Plugin = {
  name: "live-isolation",
  enforce: "post",
  buildEnd() {
    const root = normalizePath(import.meta.dirname);
    for (const id of this.getModuleIds()) {
      const file = normalizePath(id).split("?", 1)[0] ?? "";
      if (
        file.startsWith(root + "/src/test/") ||
        file.startsWith(root + "/dev/") ||
        file === root + "/src/api/openapi.json" ||
        /\/demo\/|\/console\/(model|catalog)\.ts$|\/console\/app\.tsx$|\/test\/fixtures\/|virtual:review-data/.test(
          file,
        )
      ) {
        this.error("Non-production module leaked into the live Core bundle: " + id);
      }
    }
  },
};

export default defineConfig(({ command, mode, isPreview }) => {
  const isDemo = mode === "demo";
  const isTest = mode === "test";
  const isLive = !isDemo && !isTest;
  const plugins = [
    react(),
    schemaDefaults,
    ...(isDemo ? [consoleFixtures, demoHtmlEntry] : []),
    ...(isTest ? [consoleTestFixtures] : []),
    ...(isLive ? [liveIsolation] : []),
  ];
  return {
    plugins,
    resolve: {
      alias: { "@": path.resolve(import.meta.dirname, "src") },
    },
    ...(isLive && command === "serve" && !isPreview
      ? { server: { proxy: coreProxy(coreTarget(process.env.PICKET_CORE_DEV_URL)) } }
      : {}),
    build: {
      outDir: isDemo ? "dist-demo" : "dist",
      emptyOutDir: true,
      // Never inline assets as data: URIs: the CSP allows data: only for images,
      // and fonts or other assets would fall under default-src 'self'.
      assetsInlineLimit: 0,
      chunkSizeWarningLimit: 1500,
      sourcemap: false,
    },
    test: {
      environment: "jsdom",
      globals: false,
      setupFiles: ["./src/test/setup.ts"],
      // Expected texts hold times of day, also on a machine in another time zone.
      env: { TZ: "UTC" },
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
  };
});
