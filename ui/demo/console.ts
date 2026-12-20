import { certificateSummary } from "./certificate-summary.ts";
import { HOME_CA_PEM } from "./home-ca.ts";
import path from "node:path";
import type { Plugin } from "vite";
import api from "../src/api/openapi.json" with { type: "json" };
import core from "../src/test/fixtures/core.json" with { type: "json" };
import wave from "../src/test/fixtures/w5.json" with { type: "json" };
import kinds from "../src/test/fixtures/alert-kinds.json" with { type: "json" };
import { packagedBuilds, placeholderBuilds } from "./extension.ts";

// The settings simulator reads schema defaults; profiles read theirs from virtual:schema-defaults.
function reviewSchemas() {
  const all: Record<string, unknown> = api.components.schemas;
  const schemas: Record<string, unknown> = {};
  const needed = new Set(["Settings"]);
  function collect(value: unknown) {
    if (!value || typeof value !== "object") return;
    for (const [key, child] of Object.entries(value)) {
      if (key === "$ref" && typeof child === "string") needed.add(child.replace("#/components/schemas/", ""));
      else collect(child);
    }
  }
  for (const name of needed) {
    if (!Object.hasOwn(all, name)) throw new Error("Missing review schema " + name);
    schemas[name] = all[name];
    collect(all[name]);
  }
  return { components: { schemas } };
}

// Include only the fixtures read by the simulated console.
function fixtures() {
  const source: Record<string, unknown> = { ...wave, ...core, "/settings": wave["/settings (fresh)"], "/alert-kinds": kinds };
  const paths = [
    "/alert-kinds",
    "/edges",
    "/identity",
    "/profiles",
    "/lookup-modules",
    "/lookup-providers/q9",
    "/upstream-groups",
    "/feed-presets",
    "/upstream-presets",
    "/upstream-group-presets",
    "POST /lookup-providers/resolve (dns)",
    "POST /lookup-providers/resolve (quad9)",
    "/feeds",
    "/bundles",
    "/bundle-status",
    "/feed-status",
    "/feeds/manual-block/status",
    "/feeds/manual-block/runs",
    "/feed-providers/hagezi",
    "/settings",
    "/alerts/{wire_mismatch}/evidence",
  ];
  return Object.fromEntries(paths.map((key) => [key, source[key]]));
}

function reviewDataModule() {
  const empty = placeholderBuilds()[0]?.view.sha256;
  const certificates = Object.fromEntries(
    [...HOME_CA_PEM.matchAll(/-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----/g)]
      .map(([pem, body = ""]) => [body.replace(/\s/g, ""), certificateSummary(pem)]),
  );
  const extensions = packagedBuilds(path.resolve("../browser-extension/dist")).map(({ view, body }) => ({
    ...view,
    href: view.sha256 === empty ? null : "data:application/octet-stream;base64," + body.toString("base64"),
  }));
  return `export const certificates = ${JSON.stringify(certificates)}; export const extensions = ${JSON.stringify(extensions)}; export default ${JSON.stringify(fixtures())}`;
}

export const consoleTestFixtures: Plugin = {
  name: "review-test-fixtures",
  enforce: "pre",
  resolveId(id) {
    if (id === "virtual:review-data") return "\0review-data";
  },
  load(id) {
    if (id === "\0review-data") return reviewDataModule();
  },
};

export const consoleFixtures: Plugin = {
  name: "review-fixtures",
  enforce: "pre",
  // The demo uses Node's Buffer only to encode ASCII log IDs and sample answer text in these modules.
  transform(code, id) {
    if (!/\/demo\/(seed|investigate)\.ts$/.test(id)) return;
    return `const Buffer = {from: text => ({toString: format => format === "base64url"
      ? btoa(text).replaceAll("+","-").replaceAll("/","_").replaceAll("=","") : btoa(text)})};
      ${code}`;
  },
  resolveId(id, importer) {
    // The build embeds available packages. The browser needs no filesystem or certificate service.
    // Keep the filesystem and Node crypto dependencies out of the browser.
    if (id === "./extension" && importer?.endsWith("/demo/seed.ts")) return "\0no-archives";
    if (id === "./network" && importer?.endsWith("/demo/api.ts")) return "\0no-certificates";
    if (id.endsWith("/api/openapi.json")) return "\0review-schemas";
    if (id === "virtual:review-data") return "\0review-data";
  },
  load(id) {
    if (id === "\0review-schemas") return "export default " + JSON.stringify(reviewSchemas());
    if (id === "\0no-archives") return "export const placeholderBuilds=()=>[]";
    if (id === "\0no-certificates") return "export const withNetwork=inner=>inner";
    if (id === "\0review-data") return reviewDataModule();
  },
};
