// Vitest can succeed after silently omitting unexecuted sources it could not transform.
// Check file presence independently of hit counts, before CI publishes the report.
import { globSync, readFileSync } from "node:fs";
import { JSDOM } from "jsdom";

const xml = readFileSync("coverage/cobertura-coverage.xml", "utf8");
const { document } = new JSDOM(xml, { contentType: "application/xml" }).window;
const reported = new Set([...document.querySelectorAll("class[filename]")].map((entry) => entry.getAttribute("filename")));
const sources = globSync("console/**/*.{ts,tsx}", {
  exclude: ["console/**/*.test.{ts,tsx}", "console/**/*.d.ts"],
});
if (!sources.length) throw new Error("No console sources found. Run this check from ui/.");
const missing = sources.map((path) => "ui/" + path.replaceAll("\\", "/")).filter((path) => !reported.has(path));
if (missing.length) throw new Error("Missing console files in Cobertura report:\n" + missing.sort().join("\n"));
