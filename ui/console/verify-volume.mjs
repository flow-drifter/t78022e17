import { KIDS_BUNDLE } from "../demo/ids.ts";
// The Full demo data: long inventories, related records and narrow pages.
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { chromium, firefox } from "playwright-core";
import { build } from "vite";

const result = await build({ configFile: "console/vite.config.ts", logLevel: "error", build: { write: false } });
const html = [result].flat()[0].output.find((f) => f.fileName === "Picket.html").source;
const dir = await mkdtemp(join(tmpdir(), "picket-volume-"));
try {
  const file = pathToFileURL(join(dir, "Volume.html"));
  await writeFile(file, html);
  const engine = process.argv.includes("--firefox") ? firefox : chromium;
  const browser = await engine.launch();
  try {
    for (const width of [320, 1280]) {
      const page = await browser.newPage({ viewport: { width, height: 780 }, hasTouch: width === 320 });
      const errors = [];
      page.on("pageerror", (error) => errors.push(error.message));
      page.setDefaultTimeout(5000);
      // Basic is the default. Full stays chosen after a reload and a reset.
      const choose = async (label) => {
        await page.getByRole("button", { name: "Account menu" }).click();
        await page.getByRole(label === "Reset demo data" ? "menuitem" : "menuitemradio", { name: label }).click();
      };
      const profiles = page.locator(".list-foot").getByText(/of 63 profiles/);
      await page.goto(file.href + "#profiles");
      await page.locator("tbody tr").first().waitFor();
      assert.equal(await profiles.count(), 0);
      await choose("Full demo data");
      await profiles.waitFor();
      await page.reload();
      await profiles.waitFor();
      await choose("Reset demo data");
      await page.getByText("Demo data restored").waitFor();
      await profiles.waitFor();
      for (const route of ["profiles", "feeds", "unifi-devices", "lookup-providers"]) {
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
          if (route === "profiles") {
            await create.click();
            await page.waitForURL(/#profiles\/new\?page=2/);
            await page.getByRole("button", { name: "Cancel", exact: true }).click();
            await page.waitForURL(/#profiles\?page=2/);
            await page.locator("tbody").getByText(/office-060/).first().waitFor();
            await page.locator("tbody a").filter({ hasText: /office-060/ }).first().click();
            await page.waitForURL(/#profiles\/office-060\?page=2/);
            await page.getByRole("tab", { name: "Settings" }).click();
            await page.getByRole("link", { name: "Duplicate profile" }).click();
            await page.waitForURL(/#profiles\/office-060\/duplicate\?page=2/);
            await page.getByRole("button", { name: "Cancel", exact: true }).click();
            await page.waitForURL(/#profiles\/office-060\/settings\?page=2/);
          }
        }
      }
      for (const [route, title] of [["upstream-groups/cloudflare", "Usage"], ["bundles/block-common", "Profiles using this bundle"]]) {
        await page.goto(file.href + "#" + route);
        const panel = page.locator(".section").filter({ has: page.getByRole("heading", { name: title, exact: true }) });
        await panel.getByText(/Showing 1–8 of/).waitFor();
        const next = panel.getByRole("button", { name: "Next page" });
        while (await next.isEnabled()) await next.click();
        const last = panel.getByRole("link", { name: /office-060/ });
        await last.click();
        await page.waitForURL(/#profiles\/office-060/);
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
      }
      await page.goto(file.href + `#bundles/${KIDS_BUNDLE}/settings`);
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
      await search.fill("list-250");
      await search.press("Enter");
      assert.equal(await options.getByRole("option", { name: /list-250/ }).getAttribute("aria-selected"), "true");
      await search.fill("list-24");
      const filteredOptions = options.getByRole("option");
      const firstOption = await filteredOptions.first().getAttribute("aria-label");
      const lastOption = await filteredOptions.last().getAttribute("aria-label");
      const filteredCount = await filteredOptions.count();
      for (let i = 1; i < filteredCount; i++) await search.press("ArrowDown");
      assert.equal(await options.locator("[role=option][data-highlighted]").getAttribute("aria-label"), lastOption);
      await search.press("ArrowDown");
      assert.equal(await options.locator("[role=option][data-highlighted]").getAttribute("aria-label"), firstOption);
      await page.keyboard.press("Escape");
      await page.getByRole("button", { name: "Cancel", exact: true }).click();
      // Exercise consolidated ProfileList overflow popover on 50+ profiles.
      await page.goto(file.href + "#client-devices");
      const tvRow = page.locator("tbody tr").filter({ hasText: "Living room TV" });
      await tvRow.getByRole("button", { name: /^\+\d{1,3} more/ }).click();
      const filterProfiles = page.getByLabel("Filter profiles", { exact: true });
      await filterProfiles.click();
      assert.equal(await page.locator(".inspector").count(), 0);
      await filterProfiles.fill("office-012");
      await page.locator(".pop .profile").filter({ hasText: "Office DNS profile office-012" }).waitFor();
      assert.equal(await page.locator(".inspector").count(), 0);
      await page.keyboard.press("Escape");
      await tvRow.locator("a").first().click();
      await page.locator(".inspector").getByRole("button", { name: /^\d{1,3} profiles/ }).first().click();
      await page.getByLabel("Filter profiles", { exact: true }).fill("office-012");
      await page.locator(".pop a").filter({ hasText: "Office DNS profile office-012" }).click();
      await page.waitForURL(/#profiles\/office-012/);
      await page.goto(file.href + "#feeds");
      await page.getByRole("button", { name: "Filter", exact: true }).click();
      await page.getByLabel("Search feeds", { exact: true }).fill("list-250");
      await page.locator("tbody").getByText(/list-250/).waitFor();
      assert.equal(await page.locator("tbody tr").count(), 1);
      await page.keyboard.press("Escape");
      await page.getByRole("button", { name: "Search Picket" }).first().click();
      await page.getByLabel("Search everywhere").fill("Office DNS profile");
      // Global search keeps all profile matches and "Show matches in Profiles" contiguous.
      const matchLabels = await page.locator(".matches a small").allInnerTexts();
      const firstNonProfile = matchLabels.findIndex((label) => label !== "Profiles" && label !== "Filter");
      assert.ok(firstNonProfile === -1 || matchLabels.slice(firstNonProfile).every((label) => label !== "Profiles"));
      await page.getByRole("link", { name: /Show matches in Profiles/ }).click();
      await page.locator(".list-foot").getByText(/of 60 profiles/).waitFor();
      // Every long inventory reaches its last record, and no page of it is wider than the window.
      const fits = async (what) => assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false, what + " at " + width);
      for (const [route, least] of [["client-devices", 300], ["unifi-devices", 70], ["networks", 60], ["alerts", 220], ["bundles", 80]]) {
        await page.goto(file.href + "#" + route);
        const workspace = page.locator(".workspace");
        const foot = workspace.locator(".list-foot").first();
        await foot.getByText(/Showing 1–50 of/).waitFor();
        const total = Number(/of ([\d,]+)/.exec(await foot.innerText())[1].replace(",", ""));
        assert.ok(total >= least, route + " lists " + total);
        const next = workspace.getByRole("button", { name: "Next page" }).first();
        for (let shown = 50; ; shown += 50) {
          await fits(route);
          if (shown >= total) break;
          await next.click();
          await foot.getByText(`Showing ${shown + 1}–${Math.min(shown + 50, total)} of`).waitFor();
        }
        assert.ok(await next.isDisabled());
        await workspace.locator("tbody tr").last().locator("a").first().click();
        await page.locator(".inspector").waitFor();
        await fits(route + " details");
      }
      await page.goto(file.href + "#bundles/block-common/settings");
      await page.locator('.multi-choice[data-label="Source feeds"]').waitFor();
      await fits("a bundle of 120 feeds");
      assert.deepEqual(errors, []);
      await page.close();
    }
    console.log(engine.name(), "Large inventories, related records and narrow page headers passed");
  } finally {
    await browser.close();
  }
} finally {
  await rm(dir, { recursive: true, force: true });
}
