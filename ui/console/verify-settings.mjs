// Check real setting links, responsive search and restoration in the standalone demo.
import assert from "node:assert/strict";
import { chromium, firefox } from "playwright-core";

const engine = process.argv.includes("--firefox") ? firefox : chromium;
const browser = await engine.launch();
try {
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.setDefaultTimeout(3500);
  const base = new URL("../../target/console/Picket.html", import.meta.url).href;
  await page.goto(base + "#overview");
  const find = async (text) => {
    await page.keyboard.press("Control+k");
    await page.getByLabel("Search everywhere").fill(text);
  };
  const checkFocus = async (selector) => {
    await page.locator(selector + ":focus").waitFor();
    assert.ok(await page.locator(selector + ":focus").evaluate((e) => {
      const rect = e.getBoundingClientRect();
      return rect.top >= 0 && rect.bottom <= innerHeight && rect.left >= 0 && rect.right <= innerWidth;
    }));
  };
  for (const width of [1366, 360]) {
    await page.setViewportSize({ width, height: 700 });
    await find("resolved alerts");
    const result = page.locator('.matches a[href="#settings/retention/long-term-storage-days"]');
    assert.equal(await result.locator("span").first().innerText(), "Long-term storage");
    const beforeEnter = page.url();
    const finder = page.getByLabel("Search everywhere");
    for (const ime of [{ isComposing: true }, { isComposing: false, keyCode: 229 }]) {
      const allowed = await finder.evaluate(
        (input, init) => input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true, ...init })),
        ime,
      );
      assert.equal(page.url(), beforeEnter);
      assert.ok(allowed, "Enter must be available to commit the IME candidate");
      assert.ok(await finder.isVisible());
    }
    await page.keyboard.press("Enter");
    await checkFocus('input[aria-label="Long-term storage (days)"]');
    assert.equal(new URL(page.url()).hash, "#settings/retention/long-term-storage-days");
    assert.equal(await page.locator("#settings-alerts").count(), 0);
    const checks = page.getByLabel("Checks per minute", { exact: true });
    const draft = (await checks.inputValue()) === "10" ? "11" : "10";
    await checks.fill(draft);
    // Enter must stop at the finder, even if focus moves into the form before keypress.
    await find("resolved alerts");
    await page.keyboard.press("Enter");
    await checkFocus('input[aria-label="Long-term storage (days)"]');
    assert.equal(await checks.inputValue(), draft);
    assert.ok(await page.getByRole("button", { name: "Apply Changes" }).isVisible());
    await page.getByRole("button", { name: "Apply Changes" }).click();
    await page.locator(".toast").filter({ hasText: "Changes saved" }).waitFor();
    // Wait for any reveal scheduled by the refresh to run.
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.equal(await page.locator('input[aria-label="Long-term storage (days)"]:focus').count(), 0);
    await find("audit repeat interval");
    await page.keyboard.press("Enter");
    await checkFocus('input[aria-label="Audit repeat interval"]');
    const interval = page.getByLabel("Audit repeat interval", { exact: true });
    const apply = page.getByRole("button", { name: "Apply Changes" });
    assert.equal(await interval.inputValue(), "24h");
    for (const invalid of ["59s", "31d", "invalid"]) {
      await interval.fill(invalid);
      await apply.click();
      await page.getByRole("alert").filter({ hasText: "1m to 30d" }).waitFor();
    }
    await interval.fill(width === 360 ? "3d" : "72h");
    await apply.click();
    await apply.waitFor({ state: "hidden" });
    assert.equal(await interval.inputValue(), "72h");
    await page.getByRole("button", { name: "Reset Audit repeat interval to default" }).click();
    await apply.click();
    await apply.waitFor({ state: "hidden" });
    assert.equal(await interval.inputValue(), "24h");
    await find("change limit");
    await page.keyboard.press("Enter");
    await page.locator(".setting-context").waitFor();
    assert.equal(await page.locator(".matches a").filter({ hasText: "Manual" }).count(), 0);
    await page.getByLabel("Back to search").click();
    assert.equal(await page.getByLabel("Search everywhere").inputValue(), "change limit");
    await page.locator(".matches button").first().click();
    await page.getByLabel("Search everywhere").fill("hagezi pro");
    const target = page.locator(".matches a").first();
    assert.equal(await target.getAttribute("href"), "#feeds/hagezi-adblock-pro/settings/change-limit");
    await page.keyboard.press("Enter");
    await checkFocus('input[id$="limit"]');
    const limit = page.locator('input[id$="limit"]:focus');
    await limit.fill("61");
    await find("change limit");
    await page.keyboard.press("Enter");
    await page.locator(".setting-context").waitFor();
    await page.getByLabel("Search everywhere").fill("hagezi pro");
    await page.keyboard.press("Enter");
    await checkFocus('input[id$="limit"]');
    assert.equal(await limit.inputValue(), "61");
    assert.ok(await page.getByRole("button", { name: "Apply Changes" }).isVisible());
    await page.getByRole("button", { name: "Cancel", exact: true }).click();
    await page.reload();
    await checkFocus('input[id$="limit"]');
    await find("query log");
    await page.locator(".matches button").filter({ hasText: "Profiles" }).first().click();
    await page.getByLabel("Search everywhere").fill("kids");
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Enter");
    await checkFocus('button[aria-label="Query log"]');
    assert.equal(new URL(page.url()).hash, "#profiles/kids/settings/query-log");
    await page.getByRole("tab", { name: "Overview" }).click();
    assert.equal(new URL(page.url()).hash, "#profiles/kids");
    await page.getByRole("tab", { name: "Settings" }).click();
    assert.equal(new URL(page.url()).hash, "#profiles/kids/settings");
    await page.getByRole("link", { name: "Duplicate profile" }).click();
    assert.equal(new URL(page.url()).hash, "#profiles/kids/duplicate");
    await page.reload();
    await page.locator(".inspector").waitFor();
    assert.ok((await page.getByLabel("Name", { exact: true }).first().inputValue()).includes("Kids"));
    await page.goto(base + "#new/feeds");
    await page.locator('.inspector[aria-label="New feed"]').waitFor();
    // Independent upstream group keeps a stable URL slug while focusing the enable toggle until available.
    await find("independent upstream group");
    const ccLink = page.locator('.matches a[href="#settings/crosscheck/independent-upstream-group"]');
    assert.equal(await ccLink.count(), 1);
    await ccLink.click();
    assert.equal(new URL(page.url()).hash, "#settings/crosscheck/independent-upstream-group");
    await checkFocus('[role="switch"][aria-label="Cross-check unsigned answers"]');
    assert.equal(await page.locator(".toast").filter({ hasText: /unavailable/i }).count(), 0);
    await page.getByLabel("Cross-check unsigned answers", { exact: true }).click();
    await page.getByLabel("Independent upstream group", { exact: true }).click();
    await page.getByRole("option", { name: "Quad9", exact: true }).click();
    await page.getByRole("button", { name: "Apply Changes" }).click();
    await page.getByRole("button", { name: "Apply Changes" }).waitFor({ state: "hidden" });
    await page.getByRole("button", { name: "Search Picket" }).first().click();
    await page.getByLabel("Search everywhere").fill("independent upstream group");
    assert.equal(await ccLink.count(), 1);
    await ccLink.click();
    assert.equal(new URL(page.url()).hash, "#settings/crosscheck/independent-upstream-group");
    await checkFocus('button[aria-label="Independent upstream group"]');
    // Even if saved enabled, hiding the field in an unsaved draft falls back to the enable toggle.
    await page.getByLabel("Cross-check unsigned answers", { exact: true }).click();
    await page.getByRole("button", { name: "Search Picket" }).first().click();
    await page.getByLabel("Search everywhere").fill("independent upstream group");
    await ccLink.click();
    await checkFocus('[role="switch"][aria-label="Cross-check unsigned answers"]');
    await page.getByRole("button", { name: "Apply Changes" }).click();
    await page.getByRole("button", { name: "Apply Changes" }).waitFor({ state: "hidden" });
  }
  assert.deepEqual(errors, []);
  console.log(engine.name(), "setting search, field focus, reload, tabs and creation paths passed");
} finally {
  await browser.close();
}
