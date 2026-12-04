import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { chromium } from "playwright-core";
import { createServer } from "vite";

let demo;
let browser;
let baseURL;

before(async () => {
  demo = await createServer({ mode: "demo", logLevel: "error", server: { host: "127.0.0.1", port: 0 } });
  await demo.listen();
  baseURL = demo.resolvedUrls.local[0];
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  await demo?.close();
});

test("collection, detail, create and edge tab content share the desktop shell gutters", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 1920, height: 1080 } });
  for (const route of ["/edges", "/listeners/lan-dns", "/new/listener", "/edges/e-home?tab=settings"]) {
    await page.goto(route);
    await page.locator("main h1").waitFor();
    const positions = await page.locator("main").evaluate(main => {
      const bounds = main.getBoundingClientRect();
      const style = getComputedStyle(main);
      const expected = [bounds.left + parseFloat(style.paddingLeft), bounds.right - parseFloat(style.paddingRight)];
      const sections = [main.querySelector("h1").closest("header"), ...main.querySelectorAll('[role="tabpanel"]')];
      return { expected, actual: sections.filter(el => el.checkVisibility()).map(el => [el.getBoundingClientRect().left, el.getBoundingClientRect().right]) };
    });
    assert.ok(positions.actual.length, route);
    for (const edges of positions.actual) assert.deepEqual(edges, positions.expected, route);
  }

  await page.goto("/profiles");
  const table = page.getByRole("table", { name: "Profiles", exact: true });
  const gaps = await table.evaluate(el => {
    const panel = el.closest("section");
    const frame = el.parentElement.getBoundingClientRect();
    const bounds = panel.getBoundingClientRect();
    return [frame.left - bounds.left, bounds.right - frame.right, frame.top - bounds.top, bounds.bottom - frame.bottom];
  });
  assert.deepEqual(gaps, [1, 1, 1, 1], "headerless table meets the four panel borders");
  await page.close();
});

test("panel tables meet the border while filters, empty states and nested grids keep their gutters", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 1440, height: 900 } });
  await page.goto("/feeds");
  const table = page.getByRole("table", { name: "Feeds", exact: true });
  const leftInset = locator => locator.evaluate(el => el.getBoundingClientRect().left - el.closest("section").getBoundingClientRect().left);
  assert.equal(await leftInset(table), 1);
  const filters = page.getByRole("search", { name: "Filter feeds" });
  assert.equal(await leftInset(filters), 17);
  await filters.getByRole("textbox").fill("no-such-layout-fixture");
  const empty = page.getByText("No feed matches.", { exact: true }).locator("..");
  assert.equal(await leftInset(empty), 17);

  await page.goto("/alerts/102");
  const counts = page.getByRole("table", { name: "Evidence counts per client", exact: true });
  const copies = page.getByRole("table", { name: "Evidence copies", exact: true });
  assert.ok(await leftInset(counts) > 1);
  assert.equal(await leftInset(copies), 1);
  await page.close();
});

test("dense tables fit on either side of the sidebar breakpoint and expose their folded details", async () => {
  const page = await browser.newPage({ baseURL });
  for (const [route, name, detail] of [
    ["/devices", "Seen devices", "MAC addresses"],
    ["/upstreams", "Upstreams", "TLS name"],
    ["/safety-checks", "Findings against warn-common", "Block entry"],
  ]) {
    await page.goto(route);
    const table = page.getByRole("table", { name, exact: true });
    for (const width of [640, 768, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      assert.ok(await table.evaluate(el => el.getBoundingClientRect().right <= el.closest("section").getBoundingClientRect().right), name + " at " + width);
      await table.getByRole("button", { name: /^More about / }).first().click();
      await table.getByText(detail, { exact: true }).filter({ visible: true }).waitFor();
      await table.getByRole("button", { name: /^Less about / }).first().click();
    }
  }
  await page.close();
});

test("the profile selector, its popup and History row actions stay within a phone viewport", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 320, height: 720 } });
  await page.goto("/new/client");
  const select = page.getByRole("combobox", { name: "Profile", exact: true });
  const trigger = await select.boundingBox();
  const value = await select.locator("[data-slot=select-value]").boundingBox();
  assert.ok(value.x + value.width <= trigger.x + trigger.width && trigger.x + trigger.width <= 320);
  await select.focus();
  await page.keyboard.press("Space");
  const popup = await page.getByRole("listbox").boundingBox();
  assert.ok(popup.x >= 0 && popup.x + popup.width <= 320);
  await page.keyboard.press("Escape");

  await page.goto("/history");
  const show = page.getByRole("button", { name: "Show the change", exact: true }).first();
  assert.ok(await show.evaluate(button => button.getBoundingClientRect().right <= button.closest("td").getBoundingClientRect().right));
  await show.click();
  await page.getByRole("button", { name: "Hide the change", exact: true }).first().waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  await page.close();
});
