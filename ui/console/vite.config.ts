import fs from "node:fs";
import path from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { schemaDefaults } from "../build/schema-defaults.ts";
import { consoleFixtures } from "../demo/console.ts";

export default defineConfig({
  resolve: { alias: { "@": path.resolve("src") } },
  plugins: [
    react(),
    schemaDefaults,
    consoleFixtures,
    {
      name: "review-html",
      enforce: "post",
      buildEnd() {
        // Check the import graph, including dependencies eliminated by tree shaking.
        for (const id of this.getModuleIds()) {
          if (/\/src\/(components\/|api\/openapi\.json$)|\/node_modules\/(radix-ui|@radix-ui|class-variance-authority|clsx|tailwind-merge|sonner|@tanstack|recharts|@codemirror)\//.test(id))
            this.error("Legacy UI dependency in the offline console: " + id);
        }
      },
      generateBundle(_, outputs) {
        const assets = Object.values(outputs);
        const css = assets.find((a) => a.type === "asset" && a.fileName.endsWith(".css"));
        const script = assets.find((a) => a.type === "chunk");
        if (!script || css?.type !== "asset") throw new Error("Missing review assets");
        const license = fs.readFileSync(path.resolve("public/Inter-LICENSE.txt"), "utf8");
        const icon = fs.readFileSync(path.resolve("console/favicon.svg")).toString("base64");
        const favicon = `<link rel="icon" type="image/svg+xml" sizes="any" href="data:image/svg+xml;base64,${icon}">`;
        const styleText = typeof css.source === "string" ? css.source : new TextDecoder().decode(css.source);
        const scriptCode = script.code.replace(/<\/script/gi, String.raw`<\/script`);
        const doc = `<!doctype html><html lang="en" data-theme="dark"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">${favicon}<title>Picket · DNS console</title><style>/* ${license} */${styleText}</style></head><body><div id="root"></div><script>${scriptCode}</script></body></html>`;
        this.emitFile({ type: "asset", fileName: "Picket.html", source: doc });
      },
    },
  ],
  define: { "process.env.NODE_ENV": JSON.stringify("production") },
  publicDir: false,
  build: {
    lib: { entry: "console/app.tsx", name: "Picket", formats: ["iife"] },
    outDir: "../target/console",
    emptyOutDir: true,
  },
});
