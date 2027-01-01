import { EDGE_HOME, EDGE_OFFICE, PARTNER_THREATS } from "../demo/ids.ts";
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
  async function openTab(target, options) {
    const clickOptions = options ?? { button: "middle" };
    const original = page.url();
    const [tab] = await Promise.all([page.context().waitForEvent("page"), target.click(clickOptions)]);
    await tab.locator(".workspace").waitFor();
    assert.equal(page.url(), original);
    return tab;
  }
  for (const [list, term, quick, filter] of [
    ["networks", "Guest", "Assigned", "profile=guests"],
    ["client-devices", "Family", "Online", "profile=kids"],
    ["unifi-devices", "Home", "Gateways", "type=Gateway"],
    ["alerts", "Living", "Open", "type=security"],
    ["feeds", "HaGeZi", "Provider", "category=privacy"],
    ["bundles", "Common", "Block", "feed=hagezi-adblock-pro"],
  ]) {
    await show(list + "?q=" + term + "&" + filter);
    assert.equal(await at('.navlink[href="#' + list + '"]').getAttribute("aria-current"), "page");
    const filterButton = at(".segments button").filter({ hasText: new RegExp("^" + quick) });
    // Open is chosen from the start, but only a click puts a choice in the address.
    if ((await filterButton.getAttribute("aria-pressed")) === "true") await at(".segments button").first().click();
    await filterButton.click();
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
    assert.match(await tab.locator(".inspector").innerText(), new RegExp(term, "i"));
    await tab.getByLabel("Close details").click();
    await tab.getByRole("button", { name: "Clear " + key + " filter" }).waitFor();
    assert.deepEqual(await tab.locator(".grid tbody td:first-child > a").allInnerTexts(), await at(".grid tbody td:first-child > a").allInnerTexts());
    await tab.close();
    assert.equal(await at(".inspector").count(), 0);
  }
  // What is chosen on a page stays in its address: a reload and Back show it again. A new filter gets a row here.
  const pick = (label, option) => ({
    use: async () => {
      await page.getByRole("combobox", { name: label, exact: true }).click();
      await page.getByRole("option", { name: option }).first().click();
    },
    shown: () => page.getByRole("combobox", { name: label, exact: true }).filter({ hasText: option }).waitFor(),
  });
  const type = (label, term) => ({
    use: () => page.getByRole("searchbox", { name: label }).fill(term),
    shown: () => page.waitForFunction((value) => [...document.querySelectorAll("input[type=search]")].some((input) => input.value === value), term),
  });
  const filter = (button, option) => ({
    use: async () => {
      await page.getByRole("button", { name: button }).click();
      await at(".filter-panel").getByText(option, { exact: true }).click();
      await page.keyboard.press("Escape");
    },
    shown: () => at(".clear-filter").filter({ hasText: option }).waitFor(),
  });
  const press = (within, name) => ({
    use: () => at(within + " button").filter({ hasText: name }).click(),
    // Without a choice a chart shows all its buttons pressed.
    shown: async () => {
      await at(within + ' button[aria-pressed="false"]').first().waitFor();
      await at(within + ' button[aria-pressed="true"]').filter({ hasText: name }).waitFor();
    },
  });
  for (const [route, control, expected] of [
    ["diagnostics", pick("Log range", "Last hour"), "diagnostics?window=1h"],
    ["diagnostics", type("Search logs", "feed"), "diagnostics?q=feed"],
    ["diagnostics?q=feed", filter(/^Filter/, "Info"), "diagnostics?q=feed&severity=info"],
    ["diagnostics?severity=info&window=72h", pick("Log source", "Home gateway"), `diagnostics?gateway=${EDGE_HOME}&window=72h&severity=info`],
    ["feeds/manual-block/records", type("Search records", "vendor"), "feeds/manual-block/records?find=vendor"],
    [`feeds/${PARTNER_THREATS}/records`, filter("Filter records", "Browser"), `feeds/${PARTNER_THREATS}/records?kind=Browser`],
    ["feed-providers/hagezi/files", type("Search files", "light"), "feed-providers/hagezi/files?find=light"],
    ["feed-providers/hagezi/files", filter("Filter files", "Ignored"), "feed-providers/hagezi/files?status=Ignored"],
    ["upstream-groups/cloudflare", pick("Health source", "Picket Core"), "upstream-groups/cloudflare?gateway=core"],
    ["browser-integration", pick("Profile", "Kids"), "browser-integration?profile=kids"],
    ["browser-integration", press(".browser-controls", "Full"), "browser-integration?list=all"],
    ["overview", press(".decision-figures", "Blocked"), "overview?decision=block"],
  ]) {
    await show("settings");
    await show(route);
    await control.use();
    const reached = (address) => page.waitForURL((url) => url.hash === "#" + address);
    await reached(expected);
    await control.shown();
    await page.reload();
    await control.shown();
    await at('.navlink[href="#networks"]').click();
    await page.waitForURL(/#networks$/);
    await page.goBack();
    await reached(expected);
    await control.shown();
  }
  // Typing keeps the page and its focus.
  await show("diagnostics");
  await page.getByRole("searchbox", { name: "Search logs" }).pressSequentially("run");
  assert.equal(await page.getByRole("searchbox", { name: "Search logs" }).inputValue(), "run");
  await page.getByRole("combobox", { name: "Log source" }).click();
  await page.getByRole("option", { name: "Office" }).click();
  await page.waitForURL((url) => url.hash === `#diagnostics?gateway=${EDGE_OFFICE}&q=run`);
  await show("nowhere/else");
  await page.getByRole("heading", { name: "Page not found", level: 1 }).waitFor();
  // Verify management active indicator and pagination across reload, middle-click, selection and Back.
  await show("feed-providers");
  assert.equal(await at(".manage-link").getAttribute("aria-current"), "location");
  assert.equal(await at('.manage-nav a[href="#feed-providers"]').getAttribute("aria-current"), "page");
  await show("queries");
  await page.getByRole("button", { name: "Next page", exact: true }).click();
  await page.waitForURL(/[?&]page=2/);
  const page2Url = page.url();
  const page2First = await at(".grid tbody td:first-child > a").first().innerText();
  await page.reload();
  assert.equal(page.url(), page2Url);
  assert.equal(await at(".grid tbody td:first-child > a").first().innerText(), page2First);
  const page2Tab = await openTab(at(".grid tbody tr").first(), { button: "middle", position: { x: 200, y: 16 } });
  assert.match(page2Tab.url(), /[?&]page=2/);
  await page2Tab.getByLabel("Close details").click();
  assert.match(page2Tab.url(), /[?&]page=2/);
  await page2Tab.close();
  await at(".grid tbody td:first-child > a").first().click();
  await at(".inspector").waitFor();
  const selectedUrl = page.url();
  assert.match(selectedUrl, /[?&]page=2/);
  // Reload and Back preserve both the selected query and its page.
  await page.reload();
  assert.equal(page.url(), selectedUrl);
  assert.equal(await at(".inspector").isVisible(), true);
  assert.equal(await at(".grid tbody td:first-child > a").first().innerText(), page2First);
  await page.getByRole("link", { name: "Same name", exact: true }).click();
  await at(".clear-filter").waitFor();
  await page.goBack();
  await page.waitForURL(selectedUrl);
  assert.equal(await at(".inspector").isVisible(), true);
  await page.goBack();
  await page.waitForURL(page2Url);
  await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
  assert.equal(page.url(), page2Url);
  assert.equal(await at(".inspector").count(), 0);
  assert.equal(await at(".grid tbody td:first-child > a").first().innerText(), page2First);
  // Leaving a paginated list and going Back restores page 2 without a selected row.
  await at('.navlink[href="#alerts"]').click();
  await page.waitForURL(/#alerts$/);
  await page.goBack();
  await page.waitForURL(page2Url);
  await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
  assert.equal(page.url(), page2Url);
  assert.equal(await at(".grid tbody td:first-child > a").first().innerText(), page2First);
  // Reloading or middle-clicking a page-2 selection from a locally sorted view shows the row's restored page.
  await show("queries");
  const defaultPage1Hrefs = new Set(
    await at(".grid tbody td:first-child > a").evaluateAll((els) => els.map((a) => a.getAttribute("href")?.split("?")[0])),
  );
  await at(".grid thead th").first().getByRole("button").click();
  await page.getByRole("button", { name: "Next page", exact: true }).click();
  await page.waitForURL(/[?&]page=2/);
  const sortedPage2Hrefs = await at(".grid tbody td:first-child > a").evaluateAll((els) =>
    els.map((a) => a.getAttribute("href")?.split("?")[0]),
  );
  const movedIndex = sortedPage2Hrefs.findIndex((href) => defaultPage1Hrefs.has(href));
  assert.ok(movedIndex >= 0);
  const movedHref = sortedPage2Hrefs[movedIndex];
  const movedRow = at(".grid tbody tr").nth(movedIndex);
  const movedTab = await openTab(movedRow, { button: "middle", position: { x: 200, y: 16 } });
  assert.equal(await movedTab.locator(".inspector").isVisible(), true);
  assert.equal(await movedTab.locator(".grid tbody tr[aria-selected=true]").count(), 1);
  assert.equal(
    (await movedTab.locator(".grid tbody tr[aria-selected=true] td:first-child > a").getAttribute("href"))?.split("?")[0],
    movedHref,
  );
  await movedTab.close();
  await movedRow.locator("td:first-child > a").click();
  await at(".inspector").waitFor();
  assert.match(page.url(), /[?&]page=2/);
  await page.reload();
  await at(".inspector").waitFor();
  assert.equal(await at(".grid tbody tr[aria-selected=true]").count(), 1);
  assert.equal(
    (await at(".grid tbody tr[aria-selected=true] td:first-child > a").getAttribute("href"))?.split("?")[0],
    movedHref,
  );
  await page.getByLabel("Close details").click();
  assert.equal(await at(".inspector").count(), 0);
  const restoredHrefs = await at(".grid tbody td:first-child > a").evaluateAll((els) =>
    els.map((a) => a.getAttribute("href")?.split("?")[0]),
  );
  assert.ok(restoredHrefs.includes(movedHref));
  // External page resets (Follow, active nav link, time range) clear manual page state and return to page 1.
  await show("queries");
  const page1First = await at(".grid tbody td:first-child > a").first().innerText();
  await page.getByRole("button", { name: "Next page", exact: true }).click();
  await page.waitForURL(/[?&]page=2/);
  assert.notEqual(await at(".grid tbody td:first-child > a").first().innerText(), page1First);
  await at('.navlink[href^="#queries"]').click();
  await page.waitForURL((url) => !url.hash.includes("page=2"));
  assert.equal(await at(".grid tbody td:first-child > a").first().innerText(), page1First);
  await page.getByRole("button", { name: "Next page", exact: true }).click();
  await page.waitForURL(/[?&]page=2/);
  await page.getByRole("switch", { name: "Follow" }).click();
  await page.waitForURL((url) => !url.hash.includes("page=2"));
  assert.equal(await at(".grid tbody td:first-child > a").first().innerText(), page1First);
  await page.getByRole("switch", { name: "Follow" }).click();
  await page.getByRole("button", { name: "Next page", exact: true }).click();
  await page.waitForURL(/[?&]page=2/);
  await page.getByRole("button", { name: "Time range" }).click();
  await page.getByRole("button", { name: "Last 72 hours", exact: true }).click();
  await page.waitForURL((url) => !url.hash.includes("page=2"));
  assert.match(await at(".list-foot").innerText(), /Showing 1–50 of/);
  // Reverse direction: a sorted page-1 row whose default position is on page 2 syncs ?page=2 on reload.
  await show("queries");
  const defaultPage1Set = new Set(
    await at(".grid tbody td:first-child > a").evaluateAll((els) => els.map((a) => a.getAttribute("href")?.split("?")[0])),
  );
  await at(".grid thead th").first().getByRole("button").click();
  const sortedPage1Hrefs = await at(".grid tbody td:first-child > a").evaluateAll((els) =>
    els.map((a) => a.getAttribute("href")?.split("?")[0]),
  );
  const reverseIndex = sortedPage1Hrefs.findIndex((href) => !defaultPage1Set.has(href));
  assert.ok(reverseIndex >= 0);
  const reverseHref = sortedPage1Hrefs[reverseIndex];
  await at(".grid tbody tr").nth(reverseIndex).locator("td:first-child > a").click();
  await at(".inspector").waitFor();
  assert.doesNotMatch(page.url(), /[?&]page=/);
  await page.reload();
  await at(".inspector").waitFor();
  await page.waitForURL(/[?&]page=/);
  assert.equal(
    (await at(".grid tbody tr[aria-selected=true] td:first-child > a").getAttribute("href"))?.split("?")[0],
    reverseHref,
  );
  await page.getByLabel("Close details").click();
  assert.equal(await at(".inspector").count(), 0);
  const reverseRestoredHrefs = await at(".grid tbody td:first-child > a").evaluateAll((els) =>
    els.map((a) => a.getAttribute("href")?.split("?")[0]),
  );
  assert.ok(reverseRestoredHrefs.includes(reverseHref));
  await show("unifi-devices");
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
  assert.match(mobile.url(), /#feed-providers/);
  await mobile.close();
  console.log(engine.name(), "new tabs, filters, inspector links, drafts and search passed");
} finally {
  await browser.close();
}
