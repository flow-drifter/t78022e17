// Exercise dense inventories without adding data or test hooks to the normal demo.
import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { chromium, firefox } from "playwright-core";
import { build } from "vite";

const result = await build({
  configFile: "console/vite.config.ts",
  logLevel: "error",
  build: { write: false },
  plugins: [{
    name: "large-inventory",
    enforce: "pre",
    resolveId(id, importer) {
      if (id === "../demo/seed" && importer?.endsWith("/console/model.ts")) return "\0large-inventory";
    },
    load(id) {
      if (id !== "\0large-inventory") return;
      const source = JSON.stringify(resolve("demo/seed.ts"));
      return `
        export * from ${source};
        import { seed as initial } from ${source};
        export function seed(...args) {
          const state = initial(...args);
          const profile = state.profiles.find(p => p.id === "default");
          const feed = state.feeds.find(f => f.id === "manual-block");
          for (let n = 1; n <= 60; n++) {
            const id = "office-" + String(n).padStart(3, "0");
            state.profiles.push({ ...structuredClone(profile), id, name: "Office DNS profile " + id, dns_name: id });
          }
          for (let n = 1; n <= 250; n++) {
            const id = "list-" + String(n).padStart(3, "0");
            state.feeds.push({ ...structuredClone(feed), id, name: "Supplementary manual feed " + id });
          }
          return state;
        }`;
    },
  }],
});
const file = new URL("../../target/console/Volume.html", import.meta.url);
await writeFile(file, [result].flat()[0].output.find((f) => f.fileName === "Picket.html").source);
const engine = process.argv.includes("--firefox") ? firefox : chromium;
const browser = await engine.launch();
try {
  for (const width of [320, 1280]) {
    const page = await browser.newPage({ viewport: { width, height: 780 }, hasTouch: width === 320 });
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    page.setDefaultTimeout(5000);
    for (const route of ["profiles", "feeds", "unifi", "lookups"]) {
      await page.goto(file.href + "#" + route);
      const heading = page.locator(".page-heading");
      const create = heading.getByRole("link", { name: /^New / });
      assert.equal((await create.innerText()).trim(), width === 320 ? "New" : await create.getAttribute("aria-label"));
      assert.ok((await heading.boundingBox()).height < 84);
      if (route === "profiles" || route === "feeds") {
        const next = page.locator(".workspace").getByRole("button", { name: "Next page" });
        const pages = route === "profiles" ? 2 : 6;
        for (let n = 1; n < pages; n++) await next.click();
        assert.ok(await next.isDisabled());
        await page.locator("tbody").getByText(route === "profiles" ? /office-060/ : /list-250/).first().waitFor();
      }
    }
    for (const [route, title] of [["groups/cloudflare", "Usage"], ["bundles/block-common", "Profiles using this bundle"]]) {
      await page.goto(file.href + "#" + route);
      const panel = page.locator(".section").filter({ has: page.getByRole("heading", { name: title, exact: true }) });
      await panel.getByText(/Showing 1–8 of/).waitFor();
      const next = panel.getByRole("button", { name: "Next page" });
      for (let n = 1; n < 8; n++) await next.click();
      assert.ok(await next.isDisabled());
      const last = panel.getByRole("link", { name: /office-060/ });
      await last.click();
      await page.waitForURL(/#profiles\/office-060/);
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    }
    await page.goto(file.href + "#bundles/block-kids/settings");
    const feeds = page.locator('.multi-choice[data-label="Source feeds"] .multi-trigger');
    await feeds.press("Enter");
    const options = page.locator(".multi-options [role=listbox]");
    await options.getByRole("option").first().waitFor();
    assert.equal(await options.evaluate((el) => el.scrollTop), 0);
    assert.equal(await options.getByRole("option").first().getAttribute("aria-selected"), "true");
    const search = page.getByLabel("Search source feeds");
    await search.fill("list-24");
    for (const id of ["list-248", "list-249"]) {
      await options.getByRole("option", { name: new RegExp(id) }).click();
      assert.equal(await search.inputValue(), "list-24");
    }
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: "Cancel", exact: true }).click();
    await page.goto(file.href + "#feeds");
    await page.getByRole("button", { name: "Filter", exact: true }).click();
    await page.getByLabel("Search feeds", { exact: true }).fill("list-250");
    await page.locator("tbody").getByText(/list-250/).waitFor();
    assert.equal(await page.locator("tbody tr").count(), 1);
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: "Search Picket" }).first().click();
    await page.getByLabel("Search everywhere").fill("Office DNS profile");
    await page.getByRole("link", { name: /Show matches in Profiles/ }).click();
    await page.locator(".list-foot").getByText(/of 60 profiles/).waitFor();
    assert.deepEqual(errors, []);
    await page.close();
  }
  console.log(engine.name(), "Large inventories, related records and narrow page headers passed");
} finally {
  await browser.close();
}
