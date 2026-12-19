import assert from "node:assert/strict";
import { chromium, firefox } from "playwright-core";

const engine = process.argv.includes("--firefox") ? firefox : chromium;
const browser = await engine.launch();
try {
  const page = await browser.newPage({ viewport: { width: 1366, height: 850 } });
  page.context().setDefaultTimeout(4000);
  const base = new URL("../../target/console/Picket.html", import.meta.url).href;
  const at = (selector) => page.locator(selector);
  const show = (route) => page.goto(base + "#" + route);
  async function openTab(target, options = { button: "middle" }) {
    const original = page.url();
    const [tab] = await Promise.all([page.context().waitForEvent("page"), target.click(options)]);
    await tab.locator(".workspace").waitFor();
    assert.equal(page.url(), original);
    return tab;
  }
  for (const [list, term, quick, filter] of [
    ["networks", "Guest", "Assigned", "profile=guests"],
    ["clients", "Family", "Online", "profile=kids"],
    ["unifi", "Home", "Gateways", "type=Gateway"],
  ]) {
    await show(list + "?q=" + term + "&" + filter);
    await at(".segments button").filter({ hasText: new RegExp("^" + quick) }).click();
    const row = at(".grid tbody tr").first();
    const link = row.locator("a").first();
    const href = await link.getAttribute("href");
    assert.ok(href.startsWith("#" + list + "/"));
    const params = new URLSearchParams(href.split("?")[1]);
    assert.equal(params.get("q"), term);
    assert.equal(params.get("quick"), quick);
    const [key, value] = filter.split("=");
    assert.equal(params.get(key), value);
    const tab = await openTab(row, { button: "middle", position: { x: 260, y: 16 } });
    assert.equal(tab.url(), base + href);
    assert.match(await tab.locator(".panel-head").innerText(), new RegExp(term));
    await tab.getByLabel("Close details").click();
    await tab.getByRole("button", { name: "Clear " + key + " filter" }).waitFor();
    assert.deepEqual(await tab.locator(".grid tbody td:first-child > a").allInnerTexts(), await at(".grid tbody td:first-child > a").allInnerTexts());
    await tab.close();
    assert.equal(await at(".inspector").count(), 0);
  }
  await at(".grid tbody a").first().click();
  const settings = page.getByRole("tab", { name: "Settings" });
  const other = await openTab(settings, { modifiers: ["Control"] });
  assert.equal(await other.getByRole("tab", { name: "Settings" }).getAttribute("aria-selected"), "true");
  assert.equal(await settings.getAttribute("aria-selected"), "false");
  await other.close();
  await settings.click();
  await page.getByLabel("Name", { exact: true }).first().fill("Unsaved alias");
  const profiles = await openTab(at('.navlink[href="#profiles"]'));
  await profiles.close();
  assert.equal(await at("[role=dialog]").count(), 0);
  assert.equal(await page.getByLabel("Name", { exact: true }).first().inputValue(), "Unsaved alias");
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await show("overview");
  await at(".figures button").filter({ hasText: "Blocked" }).click();
  const queries = await openTab(page.getByRole("link", { name: "Query log" }));
  assert.match(queries.url(), /decision=Blocked/);
  assert.match(queries.url(), /from=.*&to=/);
  await queries.close();
  await page.getByRole("button", { name: "Search Picket" }).click();
  await page.getByLabel("Search everywhere").fill("Home gateway");
  const result = await openTab(at(".matches a").first());
  assert.match(await result.locator(".panel-head").innerText(), /Home gateway/);
  await result.close();
  await page.bringToFront();
  assert.equal(await page.getByLabel("Search everywhere").inputValue(), "Home gateway");
  await page.getByLabel("Search everywhere").press("Escape");
  await page.setViewportSize({ width: 390, height: 760 });
  await page.getByRole("button", { name: "More", exact: true }).click();
  const mobile = await openTab(at(".mobile-nav").getByRole("link", { name: "Feed providers" }));
  assert.match(mobile.url(), /#providers/);
  await mobile.close();
  console.log(engine.name(), "new tabs, filters, inspector links, drafts and search passed");
} finally {
  await browser.close();
}
