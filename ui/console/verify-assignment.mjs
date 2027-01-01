import { EDGE_HOME } from "../demo/ids.ts";
// Simulate Core retaining an inventory snapshot while withholding its assignment.
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { chromium, firefox } from "playwright-core";
import { build } from "vite";

const result = await build({
  configFile: "console/vite.config.ts",
  logLevel: "error",
  build: { write: false },
  plugins: [{
    name: "withheld-assignment",
    enforce: "pre",
    resolveId(id, importer) {
      if (id === "../demo/unifi" && importer?.endsWith("/console/model.ts")) return "\0inventory";
    },
    load(id) {
      if (id !== "\0inventory") return;
      const source = JSON.stringify(resolve("demo/unifi.ts"));
      return `
        export * from ${source};
        import { uniFi as request } from ${source};
        export function uniFi(...args) {
          const response = request(...args);
          if (["clients", "devices"].includes(args[2][1])) {
            for (const row of response.body) if (row.edge === "${EDGE_HOME}") row.effective = [];
          }
          return response;
        }`;
    },
  }],
});
const html = [result].flat()[0].output.find((file) => file.fileName === "Picket.html").source;
const dir = await mkdtemp(join(tmpdir(), "picket-assignment-"));
try {
  const file = pathToFileURL(join(dir, "NoAssignment.html"));
  await writeFile(file, html);
  const engine = process.argv.includes("--firefox") ? firefox : chromium;
  const browser = await engine.launch();
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(4000);
    for (const [list, name] of [["client-devices", "Family tablet"], ["unifi-devices", "Office switch"]]) {
      await page.goto(file.href + "#" + list);
      const row = page.getByRole("row").filter({ hasText: name });
      await row.getByRole("button", { name: "No assignment" }).waitFor();
      assert.equal(await row.locator(".profile").count(), 0);
      await page.getByRole("button", { name: /Needs attention/ }).click();
      await row.getByRole("link", { name }).click();
      const panel = page.locator(".inspector");
      await panel.getByText("No assignment", { exact: true }).waitFor();
      assert.doesNotMatch(await panel.innerText(), /Effective protection|DNS is refused/);
      await panel.getByRole("link", { name: "View logs" }).click();
      assert.ok(page.url().includes(`#diagnostics?q=${EDGE_HOME}`));
    }
    console.log(engine.name(), "Both inventories retain devices without an assignment.");
  } finally {
    await browser.close();
  }
} finally {
  await rm(dir, { recursive: true, force: true });
}
