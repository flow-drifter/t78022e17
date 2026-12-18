import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { chromium } from "playwright-core";
import { createServer } from "vite";

let demo;
let browser;
let baseURL;

/** Opens a path once the page takes input: <main> stays inert until core's identity is read, and
 * focusing or typing before that is a silent no-op. */
async function open(page, path) {
  await page.goto(path);
  await page.locator("main:not([inert])").waitFor();
}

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

async function checkFieldRows(surface, expected, width, state) {
  const { groups, overflow } = await surface.evaluate(root => {
    const siblings = new Map();
    for (const field of root.querySelectorAll("[data-slot=field]")) {
      const label = field.querySelector("label[for]");
      const control = label?.control;
      if (!control?.matches("input:not([type]), input[type=text], [role=combobox]") || !control.checkVisibility()) continue;
      const parent = field.parentElement;
      if (!siblings.has(parent)) siblings.set(parent, []);
      siblings.get(parent).push({
        name: label.textContent,
        box: field.getBoundingClientRect().toJSON(),
        label: label.getBoundingClientRect().top,
        control: control.getBoundingClientRect().top,
      });
    }
    const scroller = root.closest('[role="dialog"]') ?? document.documentElement;
    return { groups: [...siblings.values()], overflow: scroller.scrollWidth - scroller.clientWidth };
  });
  const found = new Set();
  if (width === 390) assert.ok(overflow <= 0, `${state} overflows by ${overflow}px`);
  for (const fields of groups) {
    for (let i = 1; i < fields.length; i++) {
      const a = fields[i - 1], b = fields[i];
      const pair = `${a.name} / ${b.name}`;
      if (width === 390) {
        assert.ok(a.box.bottom <= b.box.top, `${state} ${pair} must stack in order`);
        assert.ok(a.box.left >= 0 && a.box.right <= width && b.box.left >= 0 && b.box.right <= width, `${state} ${pair} must fit`);
      } else {
        // Identify rows by the field boxes, independently of the alignment being tested.
        if (a.box.right > b.box.left || a.box.bottom <= b.box.top || b.box.bottom <= a.box.top) continue;
        for (const part of ["label", "control"]) {
          const delta = b[part] - a[part];
          assert.ok(Math.abs(delta) <= 1, `${state} ${pair} ${part} tops differ by ${delta}px`);
        }
      }
      found.add(pair);
    }
  }
  for (const [left, right] of expected) {
    const pair = `${left} / ${right}`;
    assert.ok(found.has(pair), `${state} missing ${pair}`);
  }
}

test("side-by-side fields align their labels and controls and stack on phones", async t => {
  const forms = [
    { path: "/sqs-queues", button: "New queue", name: "New SQS queue", pairs: [["Name", "ID"]] },
    { path: "/proxies", button: "New proxy", name: "New proxy", pairs: [["Name", "ID"], ["Protocol", "Proxy address"]] },
    { path: "/client-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d917", button: "Preview a query", name: "Preview a query", pairs: [["Edge", "Device"], ["Source address", "Name"], ["Query type", "Compare with"]] },
  ];
  for (const width of [1440, 640, 390]) {
    const page = await browser.newPage({ baseURL, isMobile: width === 390, viewport: { width, height: 900 } });
    t.after(() => page.close());
    for (const { path, button, name, pairs } of forms) {
      const description = `${name} at ${width}px`;
      await t.test(description, async () => {
        await open(page, path);
        if (button) await page.getByRole("button", { name: button, exact: true }).click();
        const surface = page.getByRole(button ? "dialog" : "form", { name, exact: true });
        for (const label of pairs.flat()) await surface.getByLabel(label, { exact: true }).waitFor();
        await surface.evaluate(el => Promise.all(el.getAnimations().map(a => a.finished)));
        const check = state => checkFieldRows(surface, pairs, width, `${description}, ${state}`);
        await check("initial");
        if (pairs.some(([a, b]) => a === "Name" && b === "ID")) {
          const id = surface.getByLabel("ID", { exact: true });
          await surface.getByLabel("Name", { exact: true }).fill("Lists");
          assert.equal(await id.inputValue(), "lists");
          await check("derived ID");
          await id.fill("abc");
          await check("custom ID");
          await id.fill("bad id");
          await surface.getByRole("alert").waitFor();
          assert.ok(await id.evaluate(el => el.ariaDescribedByElements.length === 2 &&
            el.ariaDescribedByElements.every(text => text.checkVisibility())), "ID help and error are visible and linked");
          await check("invalid ID");
        }
      });
    }
  }
});

/**
 * Records the page's failed UI API reads: `settled` waits until no request has been in flight for a
 * moment, so a read that another answer leads to is seen too, and answers the failures so far.
 */
function watchApi(page) {
  const api = url => new URL(url).pathname.startsWith("/api/ui/v1/");
  const inFlight = new Set();
  const failed = new Set();
  let last = Date.now();
  const ended = request => {
    if (inFlight.delete(request)) last = Date.now();
  };
  page.on("request", request => {
    if (api(request.url())) inFlight.add(request);
  });
  page.on("requestfinished", ended);
  page.on("requestfailed", ended);
  page.on("response", response => {
    if (api(response.url()) && response.status() >= 400) failed.add(`${response.status()} ${response.request().method()} ${new URL(response.url()).pathname}`);
  });
  return async () => {
    const deadline = Date.now() + 10_000;
    while ((inFlight.size > 0 || Date.now() - last < 100) && Date.now() < deadline) await page.waitForTimeout(20);
    return [...failed];
  };
}

/** The visible, enabled controls on the page (or in `scope`) that a click acts on but that don't
 * show the pointer cursor, a file input's button included. */
function controlsWithoutPointer(page, scope = "body") {
  return page.evaluate(scope => {
    const clickable =
      'a[href], button, summary, select, input:is([type="checkbox"], [type="radio"], [type="file"], [type="button"], [type="submit"], [type="reset"]), ' +
      '[role="button"], [role="tab"], [role="radio"], [role="checkbox"], [role="switch"], [role="option"], [role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"], label';
    const disabled = el => el.matches(':disabled, [aria-disabled="true"], [data-disabled]') || el.closest("[inert]");
    return [...document.querySelector(scope).querySelectorAll(clickable)]
      .filter(el => !(el instanceof HTMLLabelElement) || (el.control?.matches('[type="checkbox"], [type="radio"], [role="checkbox"], [role="radio"], [role="switch"]') && !disabled(el.control)))
      .filter(el => !disabled(el) && el.checkVisibility() && getComputedStyle(el).pointerEvents !== "none")
      .filter(el => getComputedStyle(el).cursor !== "pointer" || (el.type === "file" && getComputedStyle(el, "::file-selector-button").cursor !== "pointer"))
      .map(el => `<${el.localName}> ${(el.getAttribute("aria-label") ?? el.textContent).trim().slice(0, 40)}`);
  }, scope);
}

test("registered pages and their linked tabs share the desktop shell gutters and title typography, their controls show the pointer, and the demo answers every read", async t => {
  const page = await browser.newPage({ baseURL, viewport: { width: 1920, height: 1080 } });
  const failedReads = watchApi(page);
  await open(page, "/queries");
  const record = new URL(await page.locator('main a[href*="record="]').first().getAttribute("href"), baseURL).searchParams.get("record");
  assert.ok(record);
  const unfinished = await (await page.request.post("/api/ui/v1/edges", { data: { name: "Garage", key: "SHA256:" + "A".repeat(43) } })).json();
  const detailPages = {
    "/alerts/$alertId": "/alerts/102",
    "/bundles/$bundleId": "/bundles/block-common",
    "/client-devices/$id": "/client-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d914",
    "/devices/$id": "/devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d918",
    "/new/edge/$edgeId": "/new/edge/" + unfinished.id,
    "/feed-providers/$providerId": "/feed-providers/hagezi",
    "/feeds/$feedId": "/feeds/manual-block",
    "/forward-zones/$zoneId": "/forward-zones/home-lan",
    "/lookup-providers/$providerId": "/lookup-providers/q9",
    "/networks/$edgeId/$object": "/networks/e-home/17ead656-8770-4e69-9b67-0a8b415df2e7",
    "/profiles/$profileId": "/profiles/kids",
    "/profiles/$profileId/trials/$bundleId": "/profiles/default/trials/block-social-trial",
    "/queries/$recordId": "/queries/" + encodeURIComponent(record),
    "/trust-stores/$storeId": "/trust-stores/home-ca",
    "/unifi-devices/$id": "/unifi-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d901",
    "/upstream-groups/$groupId": "/upstream-groups/cloudflare",
    "/upstreams/$upstreamId": "/upstreams/quad9-ecs",
  };
  const paths = await page.evaluate(async () => {
    const { routes } = await import("/src/routes/index.ts");
    return routes.filter(route => route.options.component).map(route => route.options.path);
  });
  assert.ok(paths.includes("/new/edge") && paths.includes("/new/edge/$edgeId"));
  const pages = new Set(paths.map(path => {
    const route = path.includes("$") ? detailPages[path] : path;
    assert.ok(route, "Add a demo example for " + path);
    return route;
  }));
  const routeCount = pages.size;
  const linked = new Set();
  assert.equal((await page.locator("main").boundingBox()).width, 1600);
  for (const route of pages) {
    await open(page, route);
    await page.locator("main h1").waitFor();
    if (linked.has(route)) {
      await page.getByRole("tabpanel").first().waitFor();
    } else {
      const tabs = await page.locator('main a[role="tab"][href]:not([aria-selected="true"])').evaluateAll(links => links.map(link => link.pathname + link.search));
      for (const tab of tabs) {
        linked.add(tab);
        pages.add(tab);
      }
    }
    const positions = await page.locator("main").evaluate(main => {
      const bounds = main.getBoundingClientRect();
      const style = getComputedStyle(main);
      const expected = [bounds.left + parseFloat(style.paddingLeft), bounds.right - parseFloat(style.paddingRight)];
      const heading = main.querySelector("h1");
      const titleStyle = getComputedStyle(heading);
      const sections = [heading.closest("header") ?? main.firstElementChild, ...main.querySelectorAll('[role="tabpanel"]')];
      return {
        expected,
        actual: sections.filter(el => el.checkVisibility()).map(el => [el.getBoundingClientRect().left, el.getBoundingClientRect().right]),
        title: [titleStyle.fontSize, titleStyle.lineHeight, titleStyle.fontWeight],
      };
    });
    assert.deepEqual(positions.title, ["20px", "28px", "600"], route);
    assert.deepEqual(await controlsWithoutPointer(page), [], route);
    assert.ok(positions.actual.length, route);
    for (const edges of positions.actual) assert.deepEqual(edges, positions.expected, route);
    assert.deepEqual(await failedReads(), [], route);
  }

  assert.ok(pages.has(detailPages["/unifi-devices/$id"] + "/settings"), "Visited Edge Settings");
  t.diagnostic(`Checked ${routeCount} pages and ${pages.size - routeCount} linked tabs`);

  await open(page, "/profiles");
  const table = page.getByRole("table", { name: "Profiles", exact: true });
  const gaps = await table.evaluate(el => {
    const panel = el.closest("section");
    const frame = el.parentElement.getBoundingClientRect();
    const bounds = panel.getBoundingClientRect();
    return [frame.left - bounds.left, bounds.right - frame.right, frame.top - bounds.top, bounds.bottom - frame.bottom];
  });
  assert.deepEqual(gaps, [1, 1, 1, 1], "headerless table meets the four panel borders");
  await page.request.delete("/api/ui/v1/edges/" + unfinished.id);
  await page.close();
});

test("chart headings, technical text and standalone status messages use the shared type scale", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 390, height: 844 } });
  const typography = locator => locator.evaluate(el => {
    const style = getComputedStyle(el);
    return [style.fontSize, style.lineHeight, style.fontWeight];
  });

  await open(page, "/lookup-providers/q9/activity");
  for (const [name, level] of [["On the edges", 2], ["Calls, timeouts and errors", 3]]) {
    assert.deepEqual(await typography(page.getByRole("heading", { name, level, exact: true })), ["15px", "22px", "600"], name);
  }
  const tick = page.locator(".recharts-cartesian-axis-tick-value").first();
  assert.equal((await typography(tick))[0], "12px", "chart caption");

  await open(page, "/browser-extension");
  assert.deepEqual(await typography(page.getByText("sha256sum", { exact: true })), ["12px", "16px", "400"]);
  await open(page, "/queries");
  const domain = page.locator("main td .font-mono").first();
  assert.ok(await domain.evaluate(el => getComputedStyle(el).fontSize === getComputedStyle(el.parentElement).fontSize), "inline domain inherits its size");

  await open(page, "/dnssec");
  assert.deepEqual(await typography(page.getByText("The audit is on.", { exact: true })), ["14px", "20px", "400"]);
  await page.close();
});

test("panel tables meet the border while filters, empty states and nested grids keep their gutters", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 1440, height: 900 } });
  await open(page, "/feeds");
  const table = page.getByRole("table", { name: "Feeds", exact: true });
  const leftInset = locator => locator.evaluate(el => el.getBoundingClientRect().left - el.closest("section").getBoundingClientRect().left);
  assert.equal(await leftInset(table), 1);
  const filters = page.getByRole("search", { name: "Filter feeds" });
  assert.equal(await leftInset(filters), 17);
  await filters.getByRole("textbox").fill("no-such-layout-fixture");
  const empty = page.getByText("No feed matches.", { exact: true }).locator("..");
  assert.equal(await leftInset(empty), 17);

  await open(page, "/alerts/102");
  const counts = page.getByRole("table", { name: "Evidence counts per client", exact: true });
  const copies = page.getByRole("table", { name: "Evidence copies", exact: true });
  assert.ok(await leftInset(counts) > 1);
  assert.equal(await leftInset(copies), 1);
  await page.close();
});

test("dense tables fit on either side of the sidebar breakpoint and expose their folded details", async () => {
  const page = await browser.newPage({ baseURL });
  for (const [route, name, detail] of [
    ["/upstreams", "Upstreams", "TLS name"],
    ["/safety-checks", "Findings against warn-common", "Block entry"],
  ]) {
    await open(page, route);
    const table = page.getByRole("table", { name, exact: true });
    for (const width of [640, 768, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      assert.ok(await table.evaluate(el => el.getBoundingClientRect().right <= el.closest("section").getBoundingClientRect().right), name + " at " + width);
      await table.getByRole("button", { name: /^More about / }).first().click();
      await table.getByText(detail, { exact: true }).filter({ visible: true }).waitFor();
      await table.getByRole("button", { name: /^Less about / }).first().click();
    }
  }
  for (const [route, width] of [["/lookup-providers", 640], ["/queries", 1024], ["/client-devices", 1280]]) {
    await page.setViewportSize({ width, height: 900 });
    await open(page, route);
    const table = page.locator("main table").first();
    assert.ok(await table.evaluate(el => {
      const parent = el.parentElement.getBoundingClientRect();
      return el.getBoundingClientRect().right <= parent.right && document.documentElement.scrollWidth === document.documentElement.offsetWidth;
    }), route + " at " + width);
  }
  await page.close();
});

// Emulate mobile overlay scrollbars for phone width checks. Hiding desktop
// scrollbars in headless Chromium still reserves a classic scrollbar gutter.
test("the profile selector, its popup and row actions stay within a phone viewport", async () => {
  const page = await browser.newPage({ baseURL, isMobile: true, viewport: { width: 320, height: 720 } });
  await open(page, "/check");
  const select = page.getByRole("combobox", { name: "Profile", exact: true });
  const trigger = await select.boundingBox();
  const value = await select.locator("[data-slot=select-value]").boundingBox();
  assert.ok(value.x + value.width <= trigger.x + trigger.width && trigger.x + trigger.width <= 320);
  await select.focus();
  await page.keyboard.press("Space");
  const popup = await page.getByRole("listbox").boundingBox();
  assert.ok(popup.x >= 0 && popup.x + popup.width <= 320);
  assert.deepEqual(await controlsWithoutPointer(page, '[role="listbox"]'), [], "the select's options show the pointer");
  await page.keyboard.press("Escape");

  await page.getByRole("button", { name: "Theme", exact: true }).click();
  await page.getByRole("menu").waitFor();
  assert.deepEqual(await controlsWithoutPointer(page, '[role="menu"]'), [], "the theme menu's items show the pointer");
  await page.keyboard.press("Escape");

  await open(page, "/secrets");
  const replace = page.getByRole("button", { name: "Replace the value of github_token" });
  assert.ok(await replace.evaluate(button => {
    const cell = button.closest("td").getBoundingClientRect();
    const action = button.getBoundingClientRect();
    return action.left >= cell.left && action.right <= cell.right;
  }));

  const address = "2001:0db8:0000:0000:0000:ffff:ffff:ffff";
  await page.route("**/api/ui/v1/config-changes?*", async route => {
    const response = await route.fetch();
    const data = await response.json();
    data.items[0].source_ip = address;
    await route.fulfill({ response, json: data });
  });
  await open(page, "/history");
  const show = page.getByRole("button", { name: "Show the change", exact: true }).first();
  assert.ok(await show.evaluate(button => button.getBoundingClientRect().right <= button.closest("td").getBoundingClientRect().right));
  await show.click();
  await page.getByRole("button", { name: "Hide the change", exact: true }).first().waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  await page.setViewportSize({ width: 640, height: 900 });
  const history = page.getByRole("table", { name: "Changes to the configuration" });
  await history.getByRole("button", { name: /^More about / }).first().click();
  await history.getByText(address, { exact: true }).filter({ visible: true }).waitFor();
  await page.setViewportSize({ width: 768, height: 900 });
  await history.getByRole("columnheader", { name: "From address" }).waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 768);
  await page.close();
});

test("presets, a group's preset members and the new-group dialog fit a phone viewport (#12)", async () => {
  const page = await browser.newPage({ baseURL, isMobile: true, viewport: { width: 400, height: 800 } });
  const fits = async what => assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 400, what);
  // The picker scrolls down, never sideways, with the longest entry's details open.
  for (const [path, member] of [["/upstreams?presets=group-cloudflare", "one.one.one.one"], ["/upstreams?presets=upstream-quad9", "dns.quad9.net"], ["/lookup-providers?presets=lookup-dns-quad9", "Category: Security"], ["/feed-providers?presets=feed-hagezi", "HaGeZi Multi ULTIMATE"], ["/feeds?presets=feed-private-ipv4", "A manual list"]]) {
    await open(page, path);
    const picker = page.getByRole("dialog", { name: /^Presets for / });
    await picker.getByText(member).first().waitFor();
    assert.ok(await picker.evaluate(el => el.scrollWidth <= el.clientWidth), `${path} fits its sheet`);
    await fits(path);
  }
  await open(page, "/upstream-groups/quad9");
  const members = page.getByRole("list", { name: "Members from the preset" });
  await members.getByRole("button", { name: /^Include / }).first().waitFor();
  assert.ok(await members.evaluate(list => [...list.querySelectorAll("button")].every(b => b.getBoundingClientRect().right <= list.getBoundingClientRect().right)), "Leave out and Include stay inside their rows");
  await fits("group page");
  await open(page, "/upstreams/quad9-ecs");
  await page.getByRole("button", { name: /^Inherit IP address/ }).waitFor();
  await fits("upstream page");
  await open(page, "/lookup-providers/q9/settings/connection");
  await page.getByRole("button", { name: "Upstream group", exact: true }).click();
  await page.getByRole("dialog", { name: "Choose an upstream group" }).getByRole("button", { name: "New upstream group" }).click();
  const dialog = page.getByRole("dialog", { name: "New upstream group" });
  await dialog.getByRole("radio", { name: "Quad9 (quad9)" }).waitFor();
  const box = await dialog.boundingBox();
  assert.ok(box.x >= 0 && box.x + box.width <= 400, "the new-group dialog stays in the viewport");
  // A preset's two-value parameter is the app's radio group, as the preset itself is chosen: rows
  // of the same height and border, inside the dialog.
  await dialog.getByRole("radio", { name: "Quad9 (quad9)" }).check();
  const transport = dialog.getByRole("radiogroup", { name: "Transport" });
  await transport.getByRole("radio", { name: "DNS over TLS" }).waitFor();
  const rows = async group => group.evaluate(el => [...el.querySelectorAll("input[type=radio]")].map(r => {
    const row = r.parentElement;
    const cs = getComputedStyle(row);
    return { height: Math.round(row.getBoundingClientRect().height), border: cs.borderTopWidth, radius: cs.borderTopLeftRadius, right: row.getBoundingClientRect().right };
  }));
  const params = await rows(transport);
  const presets = await rows(dialog.getByRole("radiogroup", { name: "Start from" }));
  assert.equal(params.length, 2);
  assert.ok(params.every(r => r.border === presets[0].border && r.radius === presets[0].radius), "the same border as the preset's choice");
  assert.ok(params.every(r => r.right <= box.x + box.width), "the parameter's rows stay inside the dialog");
  assert.equal(await transport.locator("[data-slot=segmented]").count(), 0);
  await page.close();
});

test("a settings page shows its cards beside the open part, and a phone brings the part a tap opens into view", async () => {
  for (const path of ["/profiles/kids/settings", "/lookup-providers/q9/settings", "/feed-providers/hagezi/settings", "/feeds/manual-block/settings", "/unifi-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d901/settings"]) {
    const page = await browser.newPage({ baseURL, viewport: { width: 1280, height: 900 } });
    await open(page, path);
    const cards = page.locator("[data-slot=step-card]");
    await cards.first().waitFor();
    const part = page.locator("[data-step]:not([hidden])").first();
    const nav = await page.locator("nav", { has: cards }).last().boundingBox();
    const box = await part.boundingBox();
    assert.ok(box.x >= nav.x + nav.width && Math.abs(box.y - nav.y) < 4, `${path}: the open part is beside the cards`);
    // It stays beside them however far down the card is.
    await cards.last().click();
    await page.waitForFunction(() => {
      const top = document.querySelector("[data-step]:not([hidden])")?.getBoundingClientRect().top ?? -1;
      return top >= 48 && top < innerHeight / 2;
    });
    await cards.first().click();
    // What a card says can be selected, and selecting it does not open the card.
    const at = page.url();
    const says = await cards.last().locator("span.text-small").first().boundingBox();
    await page.mouse.move(says.x + 2, says.y + 8);
    await page.mouse.down();
    await page.mouse.move(says.x + 70, says.y + 8, { steps: 5 });
    await page.mouse.up();
    assert.ok((await page.evaluate(() => getSelection().toString())).length > 3, `${path}: a card's words can be selected`);
    assert.equal(page.url(), at);
    await page.evaluate(() => getSelection().removeAllRanges());
    await page.setViewportSize({ width: 390, height: 800 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${path}: fits a phone`);
    await cards.last().click();
    await page.waitForFunction(() => {
      const el = document.querySelector("[data-step]:not([hidden])");
      const top = el?.getBoundingClientRect().top ?? -1;
      return top >= 0 && top < innerHeight / 2;
    });
    await page.close();
  }
});

test("Find a setting brings the setting into view, and its button fits the narrowest phone", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 320, height: 700 } });
  await open(page, "/profiles");
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "the top bar fits");
  await page.setViewportSize({ width: 1280, height: 800 });
  // Far down a page that is open already, and on an edge, whose address leads to its gateway's page.
  for (const [at, typed, label] of [["/settings/web", "dns port on edges", "DNS port on edges"], ["/", "wait for the firewall", "Wait for the firewall before answering"]]) {
    await open(page, at);
    await page.keyboard.press("Control+k");
    await page.getByRole("textbox", { name: "Find a setting" }).fill(typed);
    await page.keyboard.press("Enter");
    const control = page.getByLabel(label).and(page.locator("input"));
    if (at === "/") await page.getByRole("list", { name: /^Edges with/ }).getByRole("button").first().click();
    await control.waitFor();
    await page.waitForFunction(() => {
      const box = document.activeElement?.tagName === "INPUT" ? document.activeElement.getBoundingClientRect() : null;
      return box && box.top > 48 && box.bottom < innerHeight - 60;
    });
    assert.ok(await control.evaluate(el => el === document.activeElement), `${label} has the focus`);
  }
  // On the gateway's page that is open, another of its edge's settings keeps the draft and the address.
  const pathname = new URL(page.url()).pathname.replace(/\/settings\/.*$/, "");
  assert.ok(pathname.startsWith("/unifi-devices/"), pathname);
  await page.keyboard.type("5");
  await page.keyboard.press("Control+k");
  await page.getByRole("textbox", { name: "Find a setting" }).fill("answer cache size");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => document.activeElement?.id.endsWith("-cache.size_mib"));
  assert.equal(new URL(page.url()).pathname, `${pathname}/settings/cache`);
  assert.equal(await page.getByText("Discard your changes?").count(), 0);
  await page.getByText(/^Unsaved changes/).waitFor();
  // A manual list that is open does not have a gate for downloads: the search asks for one that has.
  const other = await browser.newPage({ baseURL, viewport: { width: 1280, height: 800 } });
  await open(other, "/feeds/manual-block/settings");
  await other.keyboard.press("Control+k");
  await other.getByRole("textbox", { name: "Find a setting" }).fill("change limit");
  await other.keyboard.press("Enter");
  await other.getByRole("list", { name: "Feeds with Change limit" }).getByRole("button").first().waitFor();
  assert.equal(await other.getByRole("list", { name: "Feeds with Change limit" }).getByRole("button", { name: /Manual block/ }).count(), 0);
  await other.close();
  await page.close();
});

test("a record, a result or an update opens beside the place on the page it was chosen at, and closing it leaves that place", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 1280, height: 400 } });
  const down = () => page.evaluate(() => Math.round(scrollY));
  for (const [path, name] of [["/queries", "Queries"], ["/system/queues", "Background queues"], ["/dnssec?outcome=all", "DNSSEC results"], ["/feeds/hagezi-pro/updates", "Updates"], ["/alerts/102", "Evidence copies"]]) {
    await open(page, path);
    const row = page.getByRole("table", { name, exact: true }).locator("tbody tr").last();
    await row.evaluate(el => el.scrollIntoView({ block: "center" }));
    const before = await down();
    assert.ok(before > 0, `${path} is scrolled`);
    // The keyboard's way in is the link of the row, the mouse's the row itself.
    for (const way of [() => row.locator("a").first().press("Enter"), () => row.click({ position: { x: 4, y: 4 } })]) {
      await way();
      await page.getByRole("dialog").waitFor();
      await page.waitForTimeout(100);
      assert.equal(await down(), before, `${path} with it open`);
      await page.keyboard.press("Escape");
      await page.getByRole("dialog").waitFor({ state: "detached" });
      await page.waitForTimeout(100);
      assert.equal(await down(), before, `${path} with it closed`);
    }
  }
  await page.close();
});

test("the secret picker is a dialog on a desktop and a full-height sheet at phone width, its long list scrolling (#122)", async () => {
  let page = await browser.newPage({ baseURL, viewport: { width: 1280, height: 900 } });
  await open(page, "/feed-providers/hagezi/settings/source");
  await page.getByRole("button", { name: "Change the secret for Token" }).click();
  let dialog = page.getByRole("dialog", { name: "Choose a secret" });
  await dialog.getByRole("button", { name: /^github_token/ }).waitFor();
  let box = await dialog.boundingBox();
  assert.ok(box.width <= 520 && box.x > 300 && box.y > 0, "a centred dialog on a desktop");
  assert.ok(await dialog.getByRole("textbox", { name: "Search secrets" }).evaluate(el => el === document.activeElement), "the search box has the focus");
  await page.close();
  page = await browser.newPage({ baseURL, isMobile: true, viewport: { width: 400, height: 800 } });
  await open(page, "/feed-providers/hagezi/settings/source");
  await page.getByRole("button", { name: "Change the secret for Token" }).click();
  dialog = page.getByRole("dialog", { name: "Choose a secret" });
  await dialog.getByRole("button", { name: /^github_token/ }).waitFor();
  // Once it has opened (its zoom-in is over).
  await page.waitForTimeout(400);
  box = await dialog.boundingBox();
  assert.deepEqual([box.x, box.y, box.width, box.height].map(Math.round), [0, 0, 400, 800], "a sheet the screen's full height");
  const list = dialog.getByRole("list", { name: "Secrets" });
  const scrolls = await list.evaluate(el => el.scrollHeight > el.clientHeight && el.getBoundingClientRect().bottom <= window.innerHeight);
  assert.ok(scrolls, "the 50 secrets scroll inside the sheet");
  const add = await dialog.getByRole("button", { name: "New secret" }).boundingBox();
  assert.ok(add.y + add.height <= 800, "New secret stays in view");
  assert.ok(await dialog.evaluate(el => el.scrollWidth <= el.clientWidth), "nothing in the sheet is wider than the screen");
  await page.close();
});

test("a long edge name fits the Overview's traffic and the expanded Query Log filter grid", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 640, height: 900 } });
  const name = "Building network segment ".repeat(10).trim();
  await page.route("**/api/ui/v1/edges?*", async route => {
    const response = await route.fetch();
    const data = await response.json();
    const edge = data.items.find(edge => edge.id === "e-home");
    edge.name = name;
    await route.fulfill({ response, json: data });
  });
  await open(page, "/?edge=e-home");
  const edge = page.getByRole("combobox", { name: "Edge", exact: true });
  await edge.getByText(name, { exact: true }).waitFor();
  assert.ok(await edge.evaluate(el => {
    const heading = document.querySelector("#traffic-heading").getBoundingClientRect();
    const box = el.getBoundingClientRect();
    // Beside the title, or under it where the two do not fit on one line.
    return (box.left >= heading.right || box.top >= heading.bottom) && box.right <= document.documentElement.clientWidth;
  }));

  await page.setViewportSize({ width: 1024, height: 900 });
  await open(page, "/queries");
  await page.locator("summary").filter({ hasText: "More filters" }).click();
  assert.ok(await edge.evaluate(el => el.getBoundingClientRect().right <= el.parentElement.getBoundingClientRect().right));
  await page.close();
});

test("feed collection filters survive reload and Back, and clearing restores the unfiltered URL", async () => {
  const page = await browser.newPage({ baseURL });
  for (const [path, name] of [
    ["/feeds", "Filter feeds by name, id or provider"],
    ["/feed-providers", "Filter providers by name, id, module or URL"],
  ]) {
    await open(page, path);
    const input = page.getByRole("textbox", { name });
    await page.evaluate(() => {
      window.filterWrites = 0;
      const replace = history.replaceState.bind(history);
      history.replaceState = (...args) => { window.filterWrites++; return replace(...args); };
    });
    await input.pressSequentially("hagezi");
    await page.waitForURL(url => url.searchParams.get("q") === "hagezi");
    assert.equal(await page.evaluate(() => window.filterWrites), 1);
    const resultCount = page.getByRole("search").getByRole("status");
    const count = await resultCount.innerText();
    assert.match(count, /of/);
    await page.reload();
    assert.equal(await input.inputValue(), "hagezi");
    await resultCount.getByText(count, { exact: true }).waitFor();
    const link = page.getByRole("table").locator(`td a[href^="${path}/"]`).first();
    await link.click();
    await page.waitForURL(url => url.pathname.startsWith(path + "/"));
    await page.goBack();
    await page.waitForURL(url => url.pathname === path && url.searchParams.get("q") === "hagezi");
    assert.equal(await input.inputValue(), "hagezi");
    await input.focus();
    await input.evaluate(el => el.setSelectionRange(2, 2));
    await input.pressSequentially("12");
    assert.equal(await input.inputValue(), "ha12gezi");
    await page.waitForURL(url => url.searchParams.get("q") === "ha12gezi");
    assert.equal(await input.evaluate(el => el.selectionStart), 4);
    await input.fill(" ");
    await page.waitForURL(url => !url.searchParams.has("q"));
  }
  await open(page, "/feeds");
  const feedText = page.getByRole("textbox", { name: "Filter feeds by name, id or provider" });
  await feedText.fill("manual");
  const show = page.getByRole("combobox", { name: "Which feeds to show" });
  await show.click();
  await page.getByRole("option", { name: "Manual lists" }).click();
  await page.waitForURL(url => url.searchParams.get("q") === "manual" && url.searchParams.get("show") === "manual");
  await page.reload();
  assert.equal(await show.innerText(), "Manual lists");
  assert.equal(await feedText.inputValue(), "manual");
  await show.click();
  await page.getByRole("option", { name: "All feeds" }).click();
  await page.waitForURL(url => !url.searchParams.has("show"));
  await page.close();
});

test("Back discards a pending feed filter when only the list view changes", async () => {
  const page = await browser.newPage({ baseURL });
  await open(page, "/feeds");
  const table = page.getByRole("table", { name: "Feeds", exact: true });
  await table.getByRole("link", { name: "HaGeZi Light", exact: true }).waitFor();
  const rows = table.getByRole("row");
  const allRows = await rows.count();
  const show = page.getByRole("combobox", { name: "Which feeds to show" });
  await show.click();
  await page.getByRole("option", { name: "Manual lists" }).click();
  await page.waitForURL(url => url.searchParams.get("show") === "manual");

  const input = page.getByRole("textbox", { name: "Filter feeds by name, id or provider" });
  // Navigate in the same input event, before the debounce and without blurring the field.
  await input.evaluate(el => el.addEventListener("input", () => queueMicrotask(() => history.back()), { once: true }));
  await input.fill("ha");
  await page.waitForURL(url => url.pathname === "/feeds" && !url.search);
  await show.getByText("All feeds", { exact: true }).waitFor();
  assert.equal(await input.inputValue(), "");
  assert.equal(await rows.count(), allRows);
  await page.goForward();
  await show.getByText("Manual lists", { exact: true }).waitFor();
  assert.equal(await input.inputValue(), "");
  await page.close();
});

test("feed filters wait for IME composition to finish", async () => {
  const page = await browser.newPage({ baseURL });
  await open(page, "/feeds");
  const input = page.getByRole("textbox", { name: "Filter feeds by name, id or provider" });
  await input.focus();
  const ime = await page.context().newCDPSession(page);
  for (const text of ["に", "にほ"]) {
    await ime.send("Input.imeSetComposition", { text, selectionStart: text.length, selectionEnd: text.length });
  }
  // Keep the composition open beyond the URL debounce interval.
  await page.waitForTimeout(300);
  assert.equal(new URL(page.url()).searchParams.has("q"), false);
  await ime.send("Input.insertText", { text: "日本" });
  await page.waitForURL(url => url.searchParams.get("q") === "日本");
  assert.equal(await input.inputValue(), "日本");
  await page.close();
});

test("Back abandons an active IME composition and restores the previous feed filter", async () => {
  const page = await browser.newPage({ baseURL });
  await open(page, "/feeds?q=manual");
  const show = page.getByRole("combobox", { name: "Which feeds to show" });
  await show.click();
  await page.getByRole("option", { name: "Manual lists" }).click();
  await page.waitForURL(url => url.searchParams.get("show") === "manual");
  const input = page.getByRole("textbox", { name: "Filter feeds by name, id or provider" });
  await input.focus();
  await input.evaluate(el => el.select());
  const ime = await page.context().newCDPSession(page);
  await ime.send("Input.imeSetComposition", { text: "に", selectionStart: 1, selectionEnd: 1 });
  assert.equal(await input.inputValue(), "に");
  await page.goBack();
  await show.getByText("All feeds", { exact: true }).waitFor();
  await ime.send("Input.insertText", { text: "日本" });
  assert.equal(await input.inputValue(), "manual");
  assert.equal(new URL(page.url()).search, "?q=manual");
  await input.fill("hagezi");
  await page.waitForURL(url => url.searchParams.get("q") === "hagezi");
  await page.close();
});

test("desktop object links, numeric columns and primary actions use the same presentation", async () => {
  const page = await browser.newPage({ baseURL, viewport: { width: 1440, height: 900 } });
  for (const [path, tableName] of [["/feeds", "Feeds"], ["/bundles/block-common", "Bundle feeds"]]) {
    await open(page, path);
    const table = page.getByRole("table", { name: tableName, exact: true });
    const link = table.getByRole("link", { name: "Manual block", exact: true });
    assert.equal(await link.evaluate(el => getComputedStyle(el).textDecorationLine), "underline");
    const heading = table.getByRole("columnheader", { name: "Entries", exact: true });
    assert.equal(await heading.evaluate(el => getComputedStyle(el.closest("table").tBodies[0].rows[0].cells[el.cellIndex]).textAlign), "right");
  }
  for (const [path, name] of [["/unifi-devices", "Add edge"], ["/profiles", "New profile"]]) {
    await open(page, path);
    const action = page.locator("main header").getByRole("link", { name, exact: true });
    assert.equal((await action.boundingBox()).height, 36, name);
  }
  for (const [path, title] of [
    ["/devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d918", "Queries over time"],
    ["/profiles/default/trials/block-social-trial", "Would have blocked over time"],
  ]) {
    await open(page, path);
    const heading = page.getByRole("heading", { name: title, level: 2, exact: true });
    assert.deepEqual(await heading.evaluate(el => {
      const frame = el.closest("section"), header = el.getBoundingClientRect(), panel = frame.getBoundingClientRect();
      const css = getComputedStyle(frame);
      return [header.left - panel.left, header.top - panel.top, css.borderRadius, css.boxShadow];
    }), [17, 15, "8px", "none"], title);
  }
  await page.close();
});

test("linked Settings tabs stay visible and the resolver choice labels both its parts", async () => {
  const page = await browser.newPage({ baseURL });
  for (const width of [1024, 390]) {
    await page.setViewportSize({ width, height: 850 });
    await open(page, "/settings/export");
    await page.getByRole("heading", { name: "Back up this instance", exact: true }).waitFor();
    const active = page.getByRole("tab", { selected: true });
    assert.equal(await active.innerText(), "Backup and recovery");
    assert.ok(await active.evaluate(el => {
      const tab = el.getBoundingClientRect(), list = el.parentElement.getBoundingClientRect();
      return tab.left >= list.left - 1 && tab.right <= list.right + 1;
    }), "selected tab at " + width);
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.reload();
  await page.getByRole("heading", { name: "Back up this instance", exact: true }).waitFor();
  await page.setViewportSize({ width: 320, height: 844 });
  await page.waitForFunction(() => {
    const tab = document.querySelector('[role="tab"][aria-selected="true"]');
    return tab && tab.getBoundingClientRect().right <= tab.parentElement.getBoundingClientRect().right + 1;
  });
  // A choice with a field under it (core's resolver, #11): the summary's link lands on the field
  // under the choice, which keeps its own description; a draft survives leaving the tab.
  await open(page, "/settings/feeds");
  const mode = page.getByRole("combobox", { name: "Resolver for Picket's own lookups", exact: true });
  assert.ok(await mode.getAttribute("aria-describedby"));
  await mode.click();
  await page.getByRole("option", { name: "A shared upstream group", exact: true }).click();
  const picker = page.getByRole("button", { name: "Upstream group core asks", exact: true });
  await page.getByRole("button", { name: "Save settings", exact: true }).click();
  await page.getByRole("link", { name: "Resolver for Picket's own lookups", exact: true }).click();
  assert.ok(await picker.evaluate(el => document.activeElement === el));
  assert.equal(await mode.getAttribute("aria-invalid"), null);
  await picker.click();
  await page.getByRole("dialog", { name: "Choose an upstream group" }).getByRole("button", { name: /^Cloudflare cloudflare\b/ }).click();
  await page.setViewportSize({ width: 1280, height: 900 });
  for (const name of ["Password", "Backup and recovery"]) {
    await page.getByRole("tab", { name, exact: true }).click();
    await page.getByRole("link", { name: "Feeds", exact: true }).click();
    const confirm = page.getByRole("alertdialog", { name: "Discard your changes?" });
    await confirm.getByRole("button", { name: "Keep editing" }).click();
  }
  await page.getByRole("tab", { name: /^Downloads and lookups/ }).click();
  await page.getByRole("button", { name: "Save settings", exact: true }).click();
  await page.getByRole("list", { name: "Upstreams of Cloudflare", exact: true }).waitFor();
  await page.waitForFunction(() => !document.querySelector("[data-slot=error-summary]"));
  await page.close();
});

test("phone actions, badges and provider timestamps stay in their own table cells", async () => {
  const page = await browser.newPage({ baseURL, isMobile: true, hasTouch: true });
  for (const width of [320, 390]) {
    await page.setViewportSize({ width, height: 844 });
    for (const [path, name, selector] of [
      ["/new/edge", "Keys waiting for approval", "td a, td code, td button"],
      ["/profiles", "Profiles", 'td [data-tone], td a[aria-label^="Duplicate"]'],
      ["/feed-providers/hagezi/activity", "Provider checks", "td:first-child > span, td [data-tone], td button, tr[data-slot=row-detail] dd"],
    ]) {
      await open(page, path);
      const table = page.getByRole("table", { name, exact: true });
      const targets = table.locator(selector).filter({ visible: true });
      await targets.first().waitFor();
      if (name === "Keys waiting for approval") {
        const action = table.getByRole("link", { name: /^Review and approve key / }).first();
        const lines = await action.evaluate(el => {
          const text = document.createRange();
          text.selectNodeContents(el);
          return text.getClientRects().length;
        });
        assert.ok(lines <= 2, "Approval action wraps to " + lines + " lines at " + width);
      }
      if (name === "Profiles") {
        const duplicate = table.getByRole("link", { name: "Duplicate Default", exact: true });
        assert.ok((await duplicate.boundingBox()).height >= 36);
        // On phones the trial badge moves into the expanded row.
        await table.getByRole("button", { name: "More about Default", exact: true }).click();
        await table.locator('tr[data-slot="row-detail"] [data-tone="observing"]').waitFor();
      }
      if (name === "Provider checks") {
        const failed = table.getByRole("row").filter({ has: page.getByText("Failed", { exact: true }) }).first();
        const more = failed.getByRole("button", { name: /^More about / });
        await more.focus();
        await page.keyboard.press("Enter");
        await table.locator('tr[data-slot="row-detail"]').waitFor();
      }
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width, path);
      const overflow = await targets.evaluateAll(els => {
        const bounds = (el) => {
          const box = el.getBoundingClientRect(), css = getComputedStyle(el);
          return [box.left + parseFloat(css.paddingLeft) + parseFloat(css.borderLeftWidth),
            box.right - parseFloat(css.paddingRight) - parseFloat(css.borderRightWidth)];
        };
        const outside = (rect, [left, right]) => rect.width > 1 && (rect.left < left - 0.5 || rect.right > right + 0.5);
        return els.filter(el => {
          if (!el.getClientRects().length) return false;
          const range = document.createRange();
          range.selectNodeContents(el);
          const content = [...range.getClientRects()];
          const cell = bounds(el.closest("td"));
          if ([...content, ...el.getClientRects()].some(r => outside(r, cell))) return true;
          return el.matches('[data-tone], a[data-slot="button"]') && content.some(r => outside(r, bounds(el)));
        }).map(el => el.getAttribute("aria-label") ?? el.textContent);
      });
      assert.deepEqual(overflow, [], name + " at " + width);
    }
  }
  await page.close();
});

test("the Queues demo opens a queue detail using the selected drop window", async () => {
  const page = await browser.newPage({ baseURL });
  await open(page, "/system/queues?window=6h");
  const table = page.getByRole("table", { name: "Background queues" });
  const ready = table.getByRole("columnheader", { name: "Ready", exact: true });
  assert.deepEqual(await ready.evaluate(el => {
    const cell = el.closest("table").tBodies[0].rows[0].cells[el.cellIndex];
    const style = getComputedStyle(cell);
    return [style.textAlign, style.fontVariantNumeric];
  }), ["right", "tabular-nums"]);
  await table.getByRole("link", { name: "Heavy lane" }).click();
  const detail = page.getByRole("dialog", { name: "Heavy lane" });
  await detail.getByRole("heading", { name: "Heavy jobs" }).waitFor();
  await detail.getByText("Over the last 6.0 h.", { exact: true }).waitFor();
  assert.equal(new URL(page.url()).searchParams.get("window"), "6h");
  await page.keyboard.press("Escape");
  await detail.waitFor({ state: "hidden" });
  await page.close();
});

// Sample through opening and dismissal. A shift that settles before the next
// Playwright assertion is still visible, especially in the sticky header.
async function stableBackground(page, action) {
  const finish = await page.evaluateHandle(() => {
    const sidebar = document.querySelector("aside");
    const elements = [...document.querySelectorAll("aside, header.sticky, main, main form, [data-slot=save-bar]")];
    const measure = () => [scrollY, sidebar.scrollTop, ...elements.flatMap(el => {
      const { left, right, top } = el.getBoundingClientRect();
      return [left, right, top];
    })];
    const start = measure();
    let worst = 0;
    let frame;
    function sample() {
      measure().forEach((value, i) => { worst = Math.max(worst, Math.abs(value - start[i])); });
      frame = requestAnimationFrame(sample);
    }
    sample();
    return () => {
      cancelAnimationFrame(frame);
      return worst;
    };
  });
  await action();
  await page.waitForTimeout(500);
  const shift = await finish.evaluate(stop => stop());
  await finish.dispose();
  assert.ok(shift <= 0.5, `Background moved by ${shift}px`);
}

async function toggleOverlay(page, trigger, popup, inside) {
  await stableBackground(page, async () => {
    await trigger.click();
    await popup.waitFor();
    await page.waitForTimeout(500);
    if (inside) await inside();
    await page.keyboard.press("Escape");
    await popup.waitFor({ state: "hidden" });
  });
}

test("scrollbar changes and overlays preserve the background on long and short pages", async t => {
  const classic = await chromium.launch({ ignoreDefaultArgs: ["--hide-scrollbars"] });
  t.after(() => classic.close());
  const page = await classic.newPage({ baseURL, viewport: { width: 1150, height: 626 } });
  await open(page, "/new/lookup-provider");
  const category = page.getByRole("combobox", { name: /^Category/ });
  await category.evaluate(el => el.scrollIntoView({ block: "center" }));
  await page.locator("aside").evaluate(el => { el.scrollTop = 100; });
  assert.ok(await page.evaluate(() => scrollY > 0 && document.querySelector("aside").scrollTop > 0 &&
    innerWidth > document.documentElement.clientWidth),
    "exercise a scrolled page with a space-consuming scrollbar");

  // Isolate the gutter from the compensation Radix normally applies.
  await stableBackground(page, () => page.evaluate(() => { document.body.style.overflow = "hidden"; }));
  await page.evaluate(() => { document.body.style.overflow = ""; });
  await toggleOverlay(page, category, page.getByRole("listbox"));
  await toggleOverlay(page, page.getByRole("button", { name: "Theme" }), page.getByRole("menu"));

  await page.setViewportSize({ width: 1150, height: 1600 });
  await open(page, "/check");
  const profile = page.getByRole("combobox", { name: "Profile", exact: true });
  await profile.waitFor();
  assert.ok(await page.evaluate(() => document.documentElement.scrollHeight <= innerHeight));
  await toggleOverlay(page, profile, page.getByRole("listbox"));

  await open(page, "/proxies");
  const dialog = page.getByRole("dialog", { name: "New proxy" });
  await toggleOverlay(page, page.getByRole("button", { name: "New proxy" }), dialog, async () => {
    await toggleOverlay(page, dialog.getByRole("combobox", { name: "Protocol" }), page.getByRole("listbox"));
    assert.ok(await dialog.isVisible(), "Escape closes only the nested select");
    assert.equal(await page.evaluate(() => getComputedStyle(document.body).overflowY), "hidden");
  });

  await page.setViewportSize({ width: 320, height: 800 });
  await open(page, "/new/lookup-provider");
  await category.waitFor();
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth === document.documentElement.offsetWidth),
    "the narrow header fits beside a classic scrollbar");
  await toggleOverlay(page, page.getByRole("button", { name: "Open navigation" }), page.getByRole("dialog"));
});

test("the lookup provider edge selector and Theme leave the page scrollbar usable", async t => {
  const classic = await chromium.launch({ ignoreDefaultArgs: ["--hide-scrollbars"] });
  t.after(() => classic.close());
  const page = await classic.newPage({ baseURL, viewport: { width: 1150, height: 626 } });
  await open(page, "/lookup-providers/q9");
  const edge = page.getByRole("combobox", { name: /^Flush cached verdicts on/ });
  await edge.evaluate(el => el.scrollIntoView({ block: "center" }));
  const width = await page.evaluate(() => document.documentElement.clientWidth);
  assert.ok(width < 1150, "a classic scrollbar is visible");

  for (const [trigger, popup] of [[edge, page.getByRole("listbox")], [page.getByRole("button", { name: "Theme" }), page.getByRole("menu")]]) {
    await trigger.click();
    await popup.waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.clientWidth), width);
    const before = await page.evaluate(() => scrollY);
    await page.mouse.move(750, 250);
    await page.mouse.wheel(0, 60);
    await page.waitForFunction(y => scrollY > y, before);
    assert.ok(await popup.isVisible(), "scrolling leaves the popup open");
    await page.keyboard.press("Escape");
    await popup.waitFor({ state: "hidden" });
  }

  await edge.focus();
  await page.keyboard.press("Space");
  await page.locator('[role="option"]:focus').waitFor();
  await page.keyboard.press("ArrowDown");
  await page.getByRole("option", { name: "Only the edge Home gateway" }).and(page.locator(":focus")).waitFor();
  await page.keyboard.press("Enter");
  await edge.and(page.locator(":focus")).waitFor();
  assert.equal(await edge.innerText(), "Only the edge Home gateway");
});

test("UniFi demo shows the moved console at its current port and keeps the earlier port with the alert", async t => {
  const page = await browser.newPage({ baseURL });
  t.after(() => page.close());
  await open(page, "/client-devices");
  const consoleRow = page.getByRole("button", { name: "Kids console", exact: true });
  await consoleRow.click();
  await page.getByText(/Office switch · Port 5 · Living room/).filter({ visible: true }).first().waitFor();
  const activity = page.getByRole("tab", { name: "Activity", exact: true });
  await activity.waitFor();
  assert.equal(await activity.getAttribute("href"), "/client-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d917/activity");
  const { items } = await (await page.request.get("/api/ui/v1/alerts")).json();
  const replay = items.find(a => a.kind === "category_answered" && a.details.device === "7c:bb:8a:44:55:66");
  await open(page, "/alerts/" + replay.id);
  const context = page.getByRole("region", { name: "Device at the first matching query" });
  await context.getByText(/Port 7 · Office desk/).first().waitFor();
  await context.getByText("Build VM", { exact: true }).waitFor();
  await context.getByRole("button", { name: "Compare current location" }).click();
  await context.getByText(/Office switch · Port 5 · Living room/).waitFor();
  assert.ok(await context.getByText(/Port 7 · Office desk/).first().isVisible());
  const icon = context.locator("img");
  await icon.evaluate(el => el.decode());
  assert.ok((await icon.getAttribute("src")).startsWith("/api/ui/v1/unifi/icons/"));

  await open(page, "/unifi-devices");
  await page.getByRole("button", { name: "Home gateway", exact: true }).click();
  await page.getByRole("heading", { name: "Home gateway", exact: true }).waitFor();
  await open(page, "/networks");
  await page.getByRole("button", { name: "Home", exact: true }).click();
  await page.getByText(/Last DNS check · redirect/).waitFor();
  await page.getByText(/Last DNS check · reject/).waitFor();
});

test("Protect lists and their editors fit a phone and keep the chosen device in scope", async t => {
  const page = await browser.newPage({ baseURL, viewport: { width: 320, height: 800 } });
  t.after(() => page.close());
  const fits = async () => assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), page.url());
  for (const [path, title, item] of [
    ["/networks", "Networks", "Home"],
    ["/client-devices", "Client Devices", "Kids console"],
    ["/unifi-devices", "UniFi Devices", "Home gateway"],
  ]) {
    await open(page, path);
    const entry = page.getByRole("button", { name: item, exact: true });
    await entry.waitFor();
    await fits();
    await entry.click();
    await page.getByRole("heading", { name: item, exact: true }).waitFor();
    await fits();
    if (path === "/unifi-devices") await page.getByRole("navigation", { name: "Breadcrumb" }).getByRole("link", { name: title }).click();
    else await page.getByRole("button", { name: title, exact: true }).click();
    await entry.waitFor();
  }
  await open(page, "/profiles");
  await page.getByRole("link", { name: "Default", exact: true }).click();
  await page.getByRole("heading", { name: "Who gets this profile", exact: true }).waitFor();
  await fits();
  await page.getByRole("tab", { name: "Settings", exact: true }).click();
  await page.getByRole("link", { name: /^Block bundles/ }).click();
  await page.getByRole("heading", { name: "Block bundles", exact: true }).waitFor();
  await page.getByRole("link", { name: /^Blocked replies/ }).click();
  await page.getByRole("combobox", { name: "Blocked reply", exact: true }).waitFor();
  await page.getByText(/^Used by .* on 2 edges/).waitFor();
  await fits();
});
