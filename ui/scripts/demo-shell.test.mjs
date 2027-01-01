// The shell, lists, menus and charts of the live console in Chromium, on the demo's sample data: what moves, what gets
// the focus, and what stays in sight.
import assert from "node:assert/strict";
import { test } from "node:test";
import { chromium } from "playwright-core";
import { demo, go, loaded, open } from "./demo-browser.mjs";

/** Opens a page of a sample in a tab of its own. */
async function start(t, address, options) {
  const { page, errors } = await open(t, options);
  await page.goto(demo.url + address);
  await loaded(page);
  return { page, errors };
}

const frames = (page) => page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
const inside = (box, frame) =>
  box.x >= frame.x && box.y >= frame.y && box.x + box.width <= frame.x + frame.width && box.y + box.height <= frame.y + frame.height;
const focused = (page, name) => page.getByLabel(name, { exact: true }).and(page.locator(":focus")).waitFor();

/** How far anything behind a menu moves in any frame while `action` runs, and in the two after it. */
async function movement(page, action) {
  const stop = await page.evaluateHandle(() => {
    const parts = [...document.querySelectorAll("header.top, nav.sidebar, main.workspace, main.workspace .live-scroll, aside.inspector, aside.inspector .tab-body")];
    const measure = () => parts.flatMap((el) => {
      const { left, right, top } = el.getBoundingClientRect();
      return [left, right, top, el.clientWidth, el.scrollTop];
    });
    const first = measure();
    let most = 0;
    let frame;
    const sample = () => {
      measure().forEach((value, i) => (most = Math.max(most, Math.abs(value - first[i]))));
      frame = requestAnimationFrame(sample);
    };
    sample();
    return () => {
      cancelAnimationFrame(frame);
      return most;
    };
  });
  await action();
  await frames(page);
  return stop.evaluate((end) => end());
}

test("a list keeps its scroll position when a record opens and closes", async (t) => {
  const { page, errors } = await start(t, "/queries?sample=basic");
  const list = page.locator("main.workspace .grid-scroll");
  const top = () => list.evaluate((el) => el.scrollTop);
  await list.evaluate((el) => (el.scrollTop = 700));
  const row = await list.evaluate((el) => {
    const { bottom } = el.getBoundingClientRect();
    const head = el.querySelector("th").getBoundingClientRect().bottom; // The row of headings scrolls, its cells stay.
    return [...el.querySelectorAll("tbody tr")].findIndex((tr) => tr.getBoundingClientRect().top > head + 20 && tr.getBoundingClientRect().bottom < bottom);
  });
  assert.ok(row > 0, "a row further down is in sight");
  await page.locator("main.workspace tbody tr").nth(row).locator("a.row-link").click();
  await page.locator("aside.inspector").waitFor();
  await loaded(page);
  assert.equal(await top(), 700);
  await page.getByRole("button", { name: "Close details" }).click();
  await page.locator("aside.inspector").waitFor({ state: "detached" });
  await frames(page);
  assert.equal(await top(), 700);
  assert.deepEqual(errors, []);
});

test("with classic scrollbars, a menu moves nothing behind it, and the page still scrolls", async (t) => {
  const classic = await chromium.launch({ ignoreDefaultArgs: ["--hide-scrollbars"] });
  t.after(() => classic.close());
  const { page, errors } = await start(t, "/administration?sample=basic", { from: classic, viewport: { width: 1150, height: 626 } });
  const pane = page.locator("main.workspace .live-scroll");
  const wheel = async () => {
    const before = await pane.evaluate((el) => el.scrollTop);
    await pane.hover();
    await page.mouse.wheel(0, 120);
    // The whole way, so that nothing still scrolls when the next step measures.
    await page.waitForFunction(([el, top]) => el.scrollTop >= top, [await pane.elementHandle(), before + 120]);
  };
  assert.ok(await pane.evaluate((el) => el.offsetWidth > el.clientWidth), "the scrollbar takes room");
  await wheel();
  for (const [button, popup] of [["Switch theme", ".theme-menu"], ["Account menu", ".account-menu"]]) {
    const moved = await movement(page, async () => {
      await page.getByRole("button", { name: button }).click();
      await page.locator(popup).waitFor();
      await frames(page);
      await page.keyboard.press("Escape");
      await page.locator(popup).waitFor({ state: "detached" });
    });
    assert.ok(moved <= 0.5, `${button} moves the page by ${moved}px`);
    await wheel();
  }

  await go(page, "/profiles/kids/settings");
  const choice = page.getByRole("combobox", { name: "Query log", exact: true });
  await choice.scrollIntoViewIfNeeded();
  const moved = await movement(page, async () => {
    await choice.click();
    await page.getByRole("listbox").waitFor();
    await frames(page);
    await page.keyboard.press("Escape");
    await page.getByRole("listbox").waitFor({ state: "detached" });
  });
  assert.ok(moved <= 0.5, `a choice moves the page by ${moved}px`);
  assert.deepEqual(errors, []);
});

test("on a phone held sideways, a refused field stays above the save bar", async (t) => {
  const { page } = await start(t, "/profiles/kids/settings?sample=basic", { viewport: { width: 568, height: 320 } });
  const name = page.getByLabel("DNS name", { exact: true });
  await name.fill("Not a name!");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  const bar = page.locator("aside.inspector .inline-footer");
  await bar.getByRole("alert").waitFor();
  await frames(page);
  assert.ok(inside(await name.boundingBox(), { x: 0, y: 0, width: 568, height: (await bar.boundingBox()).y }), "the field is in sight");
});

test("on a phone, ten chosen filters leave the list in sight", async (t) => {
  const { page, errors } = await start(t, "/queries?sample=full", { viewport: { width: 390, height: 700 } });
  await page.getByRole("button", { name: "Filter", exact: true }).click();
  const devices = page.locator(".filter-results button").filter({ hasText: /^\s*Switch 0/ });
  for (let i = 0; i < 10; i++) await devices.nth(i).click();
  await page.keyboard.press("Escape");
  await page.locator(".filter-chips > :nth-child(10)").waitFor();
  await loaded(page);
  const list = await page.locator("main.workspace .grid-scroll").boundingBox();
  assert.ok(inside(await page.locator("main.workspace tbody tr").first().boundingBox(), list), "a row is readable");
  assert.deepEqual(errors, []);
});

test("an open list of several choices keeps its place and height while typing and choosing", async (t) => {
  const { page, errors } = await start(t, "/profiles/kids/settings?sample=full", { viewport: { width: 375, height: 667 } });
  await page.getByRole("combobox", { name: "Block bundles", exact: true }).click();
  const search = page.locator(".popup input");
  const options = page.getByRole("option");
  await options.first().waitFor();
  await frames(page);
  const places = async () => [await search.boundingBox(), await page.locator(".popup").boundingBox()];
  const before = await places();
  assert.ok(inside(before[1], { x: 0, y: 0, width: 375, height: 667 }));
  const all = await options.count();
  const typed = async (text, shown) => {
    await search.fill(text);
    await page.waitForFunction(([want, was]) => {
      const now = document.querySelectorAll("[role=option]").length;
      return want === "none" ? now === 0 : now > 0 && now < was;
    }, [shown, all]);
    await frames(page);
    assert.deepEqual(await places(), before, `after typing "${text}"`);
  };
  await typed("blocklist 00", "some");
  await options.first().click();
  await page.locator('[role=option][aria-selected="true"]').first().waitFor();
  await frames(page);
  assert.deepEqual(await places(), before, "after choosing");
  await typed("no such bundle", "none");
  assert.deepEqual(errors, []);
});

test("the account menu leaves the focus where it belongs", async (t) => {
  const { page, errors } = await start(t, "/administration?sample=basic");
  const menu = page.locator(".account-menu");
  const openMenu = async () => {
    await page.getByRole("button", { name: "Account menu" }).click();
    await page.locator(".account-menu:focus-within").waitFor();
  };
  const field = page.getByLabel("Core hostnames", { exact: true });
  await field.scrollIntoViewIfNeeded();
  await openMenu();
  await field.click();
  await menu.waitFor({ state: "detached" });
  await frames(page);
  assert.ok(await field.evaluate((el) => el === document.activeElement), "the clicked field keeps the focus");

  await openMenu();
  await page.keyboard.press("Escape");
  await menu.waitFor({ state: "detached" });
  await focused(page, "Account menu");

  for (const choose of [(item) => item.click(), (item) => item.press("Enter")]) {
    await openMenu();
    await choose(menu.getByRole("menuitem", { name: "Administration" }));
    await menu.waitFor({ state: "detached" });
    await page.locator("main.workspace:focus").waitFor();
  }
  assert.deepEqual(errors, []);
});

for (const width of [600, 820, 1366]) {
  test(`at ${width} px the navigation keeps its names over page changes, and Manage leaves the panel free`, async (t) => {
    const { page, errors } = await start(t, "/unifi-devices?sample=basic", { viewport: { width, height: 800 } });
    const toggle = page.getByRole("button", { name: "Toggle navigation" });
    const name = page.locator('nav.sidebar a[href="/client-devices"] span');
    const box = (selector) => page.locator(selector).boundingBox();
    assert.equal(await name.isVisible(), false);
    await toggle.click();
    await name.waitFor();
    await page.locator('nav.sidebar a[href="/queries"]').click();
    await page.getByRole("heading", { name: "Queries", level: 1 }).waitFor();
    assert.ok(await name.isVisible(), "the names stay on another page");

    await page.getByRole("button", { name: "Manage", exact: true }).click();
    await page.locator(".manage-nav").waitFor();
    await loaded(page);
    await page.locator("main.workspace tbody a.row-link").first().click();
    await page.locator("aside.inspector").waitFor();
    const manage = await box(".manage-nav");
    const panel = await box("aside.inspector");
    assert.ok(manage.x + manage.width <= panel.x + 0.5, "Manage doesn't cover the panel");
    assert.ok(panel.x + panel.width <= width + 0.5);
    const workspace = await box("main.workspace");
    if (width < 1366) assert.deepEqual([panel.x, panel.width], [workspace.x, workspace.width], "the panel takes the page");
    else assert.ok(panel.width < workspace.width, "the list stays beside the panel");

    await toggle.click();
    await name.waitFor({ state: "hidden" });
    assert.deepEqual(errors, []);
  });
}

test("Shift+Tab out of the panel stops at no control that the panel covers", async (t) => {
  const { page, errors } = await start(t, "/client-devices?sample=basic");
  await page.locator("main.workspace tbody a.row-link").first().click();
  await page.locator("aside.inspector").waitFor();
  await loaded(page);
  await page.getByRole("button", { name: "Close details" }).focus();
  const edge = (await page.locator("aside.inspector").boundingBox()).x;
  const stops = [];
  for (let outside = false; !outside; ) {
    assert.ok(stops.length < 200, `the focus stays in ${stops.at(-1)?.at}`);
    await page.keyboard.press("Shift+Tab");
    const stop = await page.evaluate(() => {
      const el = document.activeElement;
      const { left, width } = el.getBoundingClientRect();
      return { name: el.getAttribute("aria-label") ?? el.textContent, seen: left + Math.min(width / 2, 48), at: el.closest("main, aside, nav, header")?.localName };
    });
    stops.push(stop);
    outside = stop.at !== "main" && stop.at !== "aside";
  }
  assert.ok(stops.some((stop) => stop.at === "main"), "the list gets the focus");
  assert.deepEqual(stops.filter((stop) => stop.at !== "aside" && stop.seen > edge), []);
  assert.deepEqual(errors, []);
});

test("one Tab leaves the open hint of a time and reaches the next control", async (t) => {
  const { page, errors } = await start(t, "/trust-stores?sample=basic");
  await page.locator("main.workspace tbody a.row-link").first().click();
  const times = page.locator("aside.inspector .time-trigger");
  await times.nth(1).waitFor();
  const isFocused = (locator) => locator.evaluate((el) => el === document.activeElement);
  const hintOf = (locator) => locator.and(page.locator("[aria-describedby]"));

  await times.first().focus();
  await page.keyboard.press("Shift+Tab");
  await page.keyboard.press("Tab");
  await hintOf(times.first()).waitFor();
  await page.keyboard.press("Tab");
  assert.ok(await isFocused(times.nth(1)), "by keyboard");

  await page.keyboard.press("Shift+Tab");
  await page.keyboard.press("Escape");
  await hintOf(times.first()).waitFor({ state: "detached" });
  await times.first().hover();
  await hintOf(times.first()).waitFor();
  await page.keyboard.press("Tab");
  assert.ok(await isFocused(times.nth(1)), "by hover");
  assert.deepEqual(errors, []);
});

test("charts: a whole tip, the middle time in the middle, and small readings that fill their bars", async (t) => {
  const { page, errors } = await start(t, "/queries?sample=basic", { viewport: { width: 320, height: 568 } });
  const bars = await page.locator("main.workspace .bars").first().boundingBox();
  for (const x of [bars.x + 2, bars.x + bars.width / 2, bars.x + bars.width - 2]) {
    await page.mouse.move(x, bars.y + 20);
    await page.locator(".chart-tip").waitFor();
    assert.ok(inside(await page.locator(".chart-tip").boundingBox(), await page.locator("main.workspace .grid-scroll").boundingBox()), `the tip at ${x}px`);
  }
  const middle = await page.locator("main.workspace .ticks").first().locator("> :nth-child(3) time").boundingBox();
  assert.ok(Math.abs(middle.x + middle.width / 2 - bars.x - bars.width / 2) < 2, "the middle time");

  await go(page, "/status");
  const core = page.locator("details").filter({ has: page.locator("summary", { hasText: "Picket Core" }) });
  await core.locator(".resource-key button").first().click();
  const shares = await core.locator(".resource-bars").first().locator(".bar-stack").evaluateAll((stacks) =>
    stacks.map((stack) => stack.firstElementChild.getBoundingClientRect().height / stack.getBoundingClientRect().height));
  assert.ok(shares.length > 1 && shares.every((share) => share > 0.97), String(shares));
  assert.deepEqual(errors, []);
});

test("a tap on a chart marks the interval and doesn't zoom", async (t) => {
  const { page, errors } = await start(t, "/queries?sample=basic", { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const chart = page.locator("main.workspace .bars[role=slider]").first();
  const { x, y, width } = await chart.boundingBox();
  const intervals = Number(await chart.getAttribute("aria-valuemax"));
  const address = page.url();
  for (const interval of [9, 30]) {
    await page.touchscreen.tap(x + (width * (interval - 0.5)) / intervals, y + 16);
    await page.locator(`.bars[aria-valuenow="${interval}"] .bucket.marked`).waitFor();
  }
  await frames(page);
  assert.equal(page.url(), address);
  assert.equal(await chart.getAttribute("aria-valuemax"), String(intervals));
  assert.deepEqual(errors, []);
});

test("search starts at its first result, and the Enter that opens it saves nothing underneath", async (t) => {
  const { page, errors } = await start(t, "/profiles/kids/settings?sample=basic");
  const name = page.getByLabel("DNS name", { exact: true });
  await name.fill("children");
  await page.keyboard.press("Control+k");
  const search = page.getByLabel("Search everywhere");
  const results = page.locator(".matches");
  await search.fill("a");
  await results.locator("a").nth(12).waitFor();
  await results.evaluate((el) => (el.scrollTop = el.scrollHeight));
  assert.ok((await results.evaluate((el) => el.scrollTop)) > 0);
  await search.press("d");
  await page.waitForFunction(() => document.querySelector(".matches").scrollTop === 0);

  // The field of this form, in which Enter saves.
  await search.fill("DNS name");
  await results.getByRole("button", { name: /^DNS name/ }).first().waitFor();
  await search.press("Enter");
  await page.locator(".setting-context").waitFor();
  await search.fill("Kids");
  await results.locator('a[href="/profiles/kids/settings/dns-name"]').waitFor();
  await search.press("Enter");
  await page.waitForURL(/\/profiles\/kids\/settings\/dns-name$/);
  await focused(page, "DNS name");
  await frames(page);
  assert.equal(await name.inputValue(), "children");
  assert.ok(await page.getByRole("button", { name: "Apply Changes" }).isEnabled(), "the change still waits");
  // Enter in the field itself does save.
  await name.press("Enter");
  await page.getByText("Profile saved").waitFor();
  assert.deepEqual(errors, []);
});

test("after the LAN CA's root was replaced, its download is in sight", async (t) => {
  const { page, errors } = await open(t, { viewport: { width: 1280, height: 600 } });
  await page.goto(demo.url + "/lan-ca?sample=basic");
  await loaded(page);
  await page.getByRole("button", { name: "Rotate root" }).click();
  await page.getByRole("button", { name: "Replace root" }).click();
  await page.getByText("The LAN CA root was replaced").waitFor();
  assert.equal(await page.locator("main .admin-scroll").evaluate((el) => el.scrollTop), 0);
  assert.deepEqual(errors, []);
});
