// The demo as one HTML file that works from disk (`npm run build:console`): script, styles, font and icon are inside.
import { readFileSync } from "node:fs";
import path from "node:path";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";
import { schemaDefaults } from "../build/schema-defaults.ts";

const ui = path.resolve(import.meta.dirname, "..");

const oneFile: Plugin = {
  name: "one-file",
  enforce: "post",
  generateBundle(_, outputs) {
    const files = Object.values(outputs);
    const css = files.find((file) => file.type === "asset" && file.fileName.endsWith(".css"));
    const scripts = files.filter((file) => file.type === "chunk");
    const script = scripts[0];
    if (!script || scripts.length > 1 || css?.type !== "asset") throw new Error("The offline file needs one script and one style sheet");
    const licence = readFileSync(path.join(ui, "public/Inter-LICENSE.txt"), "utf8");
    const icon = readFileSync(path.join(ui, "src/shared/favicon.svg")).toString("base64");
    const styles = typeof css.source === "string" ? css.source : new TextDecoder().decode(css.source);
    const code = script.code.replace(/<\/script/gi, String.raw`<\/script`);
    const source = `<!doctype html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><meta name="color-scheme" content="light dark"><link rel="icon" type="image/svg+xml" sizes="any" href="data:image/svg+xml;base64,${icon}"><title>Picket · Demo</title><style>/* ${licence} */${styles}</style></head><body><div id="root"></div><script>${code}</script></body></html>`;
    for (const name of Object.keys(outputs)) Reflect.deleteProperty(outputs, name);
    this.emitFile({ type: "asset", fileName: "Picket.html", source });
  },
};

export default defineConfig({
  root: ui,
  resolve: { alias: { "@": path.join(ui, "src") } },
  plugins: [react(), schemaDefaults, oneFile],
  define: { "process.env.NODE_ENV": JSON.stringify("production") },
  publicDir: false,
  build: {
    lib: { entry: "simulator/main.tsx", name: "Picket", formats: ["iife"] },
    outDir: "../target/console",
    emptyOutDir: true,
    chunkSizeWarningLimit: 4000,
  },
});
