// What a screen shows at small sizes, what a draft keeps and where the focus goes, in both data sets.
import assert from "node:assert/strict";
import { chromium, firefox } from "playwright-core";

const engine = process.argv.includes("--firefox") ? firefox : chromium;
const browser = await engine.launch();
const file = new URL("../../target/console/Picket.html", import.meta.url).href;

async function open(hash, { full = false, width = 1280, height = 800 } = {}) {
  const context = await browser.newContext({ viewport: { width, height } });
  await context.addInitScript((set) => localStorage.setItem("picket.demo.data-set", set), full ? "full" : "basic");
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto(file + "#" + hash);
  await page.locator(".workspace").waitFor({ state: "attached" });
  return {
    page,
    at: (selector) => page.locator(selector),
    box: (selector) => page.locator(selector).first().boundingBox(),
    row: () => page.locator(".workspace tbody a").first().click(),
    tab: (name) => page.getByRole("tab", { name, exact: true }).click(),
    pick: async (label, name) => {
      await page.locator(`button[aria-label="${label}"]:visible`).first().click();
      await page.locator("[role=option]:visible").filter({ hasText: name }).first().click();
    },
    focused: () => page.evaluate(() => document.activeElement.getAttribute("aria-label") ?? document.activeElement.textContent),
    close: async () => {
      assert.deepEqual(errors, []);
      await context.close();
    },
  };
}
const inside = (inner, outer) => inner.y >= outer.y && inner.y + inner.height <= outer.y + outer.height;

try {
  // A nested create panel goes with its editor, and the page keeps its place in the shell.
  let t = await open("feed-providers?q=Partner+threat");
  await t.row();
  await t.tab("Settings");
  await t.at('summary:has-text("Authentication and routing")').click();
  await t.at('button[aria-label="Proxy"]').click();
  await t.page.getByRole("option", { name: "+ Create proxy" }).click();
  await t.at(".dependency input").first().fill("Unsaved proxy");
  await t.page.getByLabel("Account menu").click();
  await t.at('.account-menu a[href="#administration"]').click();
  await t.page.getByRole("button", { name: "Discard changes" }).click();
  await t.page.getByRole("heading", { name: "Administration" }).waitFor();
  assert.equal(await t.at(".dependency").count(), 0);
  assert.equal(await t.at(".account-menu").count(), 0);
  assert.ok((await t.box(".workspace")).width > 900);
  await t.close();

  // With no room for the names beside it, the panel takes the page.
  t = await open("unifi-devices", { width: 820, height: 820 });
  await t.row();
  assert.equal((await t.box(".inspector")).width, 400);
  await t.page.getByLabel("Toggle navigation").click();
  await t.page.getByRole("button", { name: "Manage", exact: true }).click();
  assert.equal((await t.box(".inspector")).width, (await t.box(".workspace")).width);
  await t.close();
  console.log("Panels keep to the shell");

  // On a phone held sideways a list scrolls with its filters, and a refused field stays in sight.
  t = await open("queries", { width: 568, height: 320 });
  await t.at(".workspace").evaluate((el) => { el.scrollTop = 400; });
  const heading = await t.box(".grid th");
  const pane = await t.box(".workspace");
  assert.ok(Math.abs(heading.y - pane.y) < 1);
  const shown = await t.at(".grid tbody tr").evaluateAll(
    (rows, [top, bottom]) => rows.filter((r) => r.getBoundingClientRect().top >= top && r.getBoundingClientRect().bottom <= bottom).length,
    [heading.y + heading.height, pane.y + pane.height],
  );
  assert.ok(shown >= 3, `${shown} rows are readable`);
  await t.close();
  t = await open("profiles/kids/settings", { width: 568, height: 320 });
  const dnsName = t.page.getByLabel("DNS name", { exact: true });
  await dnsName.fill("Not a name!");
  await t.page.getByRole("button", { name: "Apply Changes" }).click();
  await t.page.waitForFunction(() => document.activeElement.value === "Not a name!");
  const footer = await t.box(".inline-footer");
  const field = await dnsName.boundingBox();
  assert.ok(field.y > 0 && field.y + field.height <= footer.y, "the refused field is above the buttons");
  await t.close();
  t = await open("feeds?q=Lookup+exclusions", { width: 568, height: 320 });
  await t.row();
  await t.tab("Records");
  await t.page.getByRole("button", { name: "Add", exact: true }).click();
  const rule = await t.page.getByLabel("Rule", { exact: true }).boundingBox();
  assert.ok(rule.y + rule.height <= (await t.box(".inline-footer")).y);
  await t.close();
  console.log("Short screens keep rows and fields in sight");

  // The overrides filter opens up for a field that a save needs.
  t = await open("upstreams/home-dns-server/settings");
  await t.at(".override-filter").click();
  await t.pick("Protocol", "DoH");
  await t.page.getByRole("button", { name: "Apply Changes" }).click();
  await t.page.waitForFunction(() => document.activeElement.getAttribute("aria-label") === "TLS hostname");
  await t.close();

  // A choice made again changes nothing. A reset protocol takes its own port along, unless one was typed.
  t = await open("upstream-groups/cloudflare/settings");
  const servers = t.at('.multi-choice[data-label="Preset servers"]');
  await servers.locator(".multi-trigger").click();
  await t.at("[role=option]:visible").nth(0).click();
  await t.page.keyboard.press("Escape");
  await t.pick("Preset", /^Cloudflare$/);
  assert.match(await servers.innerText(), /4 of 5 included/);
  await t.close();
  t = await open("upstreams/new");
  const port = t.page.getByLabel("Port", { exact: true });
  await t.pick("Protocol", "DoH");
  assert.equal(await port.inputValue(), "443");
  await t.page.getByLabel("Reset Protocol to default").click();
  assert.equal(await port.inputValue(), "853");
  await port.fill("8853");
  await t.pick("Protocol", "DoH");
  assert.equal(await port.inputValue(), "8853");
  await t.close();

  // Enter ends a rule. Removals wait for Apply Changes.
  t = await open("feeds?q=Lookup+exclusions");
  await t.row();
  await t.tab("Records");
  await t.page.getByLabel("Select ||bank.example.com^").check();
  await t.page.getByRole("button", { name: "Remove 1" }).click();
  await t.page.getByLabel("Search records").fill("private");
  await t.page.getByLabel(/^Edit /).click();
  await t.page.getByLabel("Rule", { exact: true }).press("Enter");
  assert.match(await t.at(".inline-footer").innerText(), /1 removal pending/);
  await t.page.getByRole("button", { name: "Cancel", exact: true }).click();
  await t.page.getByLabel("Search records").fill("bank");
  await t.page.getByLabel("Select ||bank.example.com^").waitFor();
  await t.close();

  // A schedule that no date matches is refused, as its preview says.
  t = await open("feed-providers?q=Partner+threat");
  await t.row();
  await t.tab("Settings");
  await t.pick("Schedule", "Custom cron");
  await t.page.getByLabel("Cron expression").fill("0 4 31 2 *");
  await t.page.getByRole("button", { name: "Apply Changes" }).click();
  assert.match(await t.at(".inline-footer").innerText(), /never runs/);
  await t.close();
  console.log("Drafts keep what was chosen");

  // An open list stays put while choosing and searching, also from a very tall field.
  t = await open("bundles?q=common+blocks", { full: true, width: 375, height: 667 });
  await t.row();
  await t.tab("Settings");
  await t.at(".show-tags").click();
  await t.at('.inspector .tab-body[data-panel="Settings"]').evaluate((el) => { el.scrollTop = 2220; });
  await t.page.mouse.click(177, 365);
  const search = t.page.getByLabel("Search source feeds");
  await search.fill("list-0");
  const before = await search.boundingBox();
  await search.fill("list-065");
  assert.deepEqual(await search.boundingBox(), before);
  assert.ok(inside(before, { y: 0, height: 667 }));
  assert.equal((await t.box(".top")).y, 0);
  await t.close();
  console.log("Open lists stay in place");

  // Search hands the focus to the record it opens, and marks what Enter opens.
  t = await open("overview");
  await t.page.getByLabel("Search Picket").click();
  const everywhere = t.page.getByLabel("Search everywhere");
  await everywhere.fill("pr");
  await t.at(".matches").evaluate((el) => { el.scrollTop = el.scrollHeight; });
  await everywhere.press("o");
  assert.equal(await t.at(".matches").evaluate((el) => el.scrollTop), 0);
  await everywhere.fill("Kids");
  await everywhere.press("Enter");
  await t.page.waitForURL(/#profiles\/kids/);
  await t.page.waitForFunction(() => document.activeElement.getAttribute("aria-label") === "Close details");
  await t.close();

  // Behind the panel no heading takes the focus.
  t = await open("client-devices");
  await t.row();
  for (let i = 0; i < 3; i++) await t.page.keyboard.press("Shift+Tab");
  const panelEdge = (await t.box(".inspector")).x;
  const covered = await t.page.evaluate(() => document.activeElement.getBoundingClientRect().toJSON());
  assert.ok(covered.left + Math.min(covered.width / 2, 48) <= panelEdge, `${await t.focused()} is in sight`);
  await t.close();

  // A field clicked while the account menu is open keeps the focus. Escape returns it to the menu's button, a link moves it to the page.
  for (const full of [false, true]) {
    t = await open("administration", { full });
    const menu = t.at(".account-menu");
    const openMenu = async () => {
      await t.page.getByLabel("Account menu").click();
      await t.at(".account-menu:focus-within").waitFor();
    };
    await openMenu();
    await t.page.getByLabel("Core hostnames", { exact: true }).click();
    await menu.waitFor({ state: "detached" });
    assert.equal(await t.focused(), "Core hostnames");
    await openMenu();
    await t.page.keyboard.press("Escape");
    await menu.waitFor({ state: "detached" });
    assert.equal(await t.focused(), "Account menu");
    for (const choose of [(link) => link.click(), (link) => link.press("Enter")]) {
      await openMenu();
      await choose(menu.getByRole("menuitem", { name: "Administration" }));
      await menu.waitFor({ state: "detached" });
      assert.ok(await t.at(".workspace").evaluate((el) => el === document.activeElement));
    }
    await t.close();
  }

  // Another data set drops a selection it doesn't have. Back closes the menu that covers the page.
  t = await open("client-devices?q=Workstation+299", { full: true });
  await t.row();
  await t.page.getByLabel("Account menu").click();
  await t.page.getByRole("menuitemradio", { name: "Basic demo data" }).click();
  await t.page.getByText("Basic demo data loaded").waitFor();
  assert.equal(await t.at(".inspector").count(), 0);
  assert.doesNotMatch(await t.at(".list-foot").innerText(), /Selection outside/);
  await t.close();
  // An alert's number can be another alert's there.
  t = await open("alerts?q=Office+blocklist+002", { full: true });
  await t.row();
  await t.at(".inspector").getByText("A broad block in bundle Office blocklist 002").first().waitFor();
  for (const name of ["Basic", "Full"]) {
    await t.page.getByLabel("Account menu").click();
    await t.page.getByRole("menuitemradio", { name: `${name} demo data` }).click();
    await t.page.getByText(`${name} demo data loaded`).waitFor();
    assert.equal(await t.at(".inspector").count(), 0);
    assert.match(t.page.url(), /#alerts\?/);
  }
  await t.close();
  t = await open("queries", { width: 390, height: 844 });
  await t.at(".nav-more").click();
  await t.at('.mobile-nav a[href="#profiles"]').click();
  await t.at(".nav-more").click();
  await t.page.goBack();
  await t.at(".mobile-nav").waitFor({ state: "detached" });
  await t.page.waitForURL(/#queries/);
  await t.close();
  console.log("Search, focus and history passed");

  // Lone small readings fill their bars, and the middle label sits in the middle of the plot.
  t = await open("status");
  await t.at('summary:has-text("Picket Core")').click();
  await t.at(".resource-key button").first().click();
  const fills = await t.at(".resource-bars").first().locator(".bar-stack").evaluateAll((stacks) =>
    stacks.map((stack) => stack.firstElementChild.getBoundingClientRect().height / stack.getBoundingClientRect().height));
  assert.ok(fills.length > 1 && fills.every((share) => share > 0.97), String(fills));
  await t.close();
  t = await open("overview", { width: 320, height: 640 });
  const plot = await t.box(".bars");
  const middle = await t.at(".ticks").first().locator("> :nth-child(3) time").boundingBox();
  assert.ok(Math.abs(middle.x + middle.width / 2 - plot.x - plot.width / 2) < 2);
  await t.close();

  // The tooltip of the Queries chart is whole.
  t = await open("queries", { width: 320, height: 568 });
  const bars = await t.box(".volume .bars");
  await t.page.mouse.move(bars.x + bars.width - 10, bars.y + 20);
  assert.ok(inside(await t.box(".chart-tip"), await t.box(".grid-scroll")));
  await t.close();
  console.log("Charts passed");

  // An alert's queries are its client's, with a way to the others'.
  t = await open("alerts?q=Workstation+001+reached+ads", { full: true });
  await t.row();
  await t.page.getByRole("link", { name: "Search queries" }).click();
  await t.page.getByRole("button", { name: /matches from all devices/ }).waitFor();
  const alone = t.page.url();
  // The number offered is what the list then holds, whatever else is filtered.
  const offered = async (extra) => {
    await t.page.goto(alone + extra);
    await t.page.reload();
    await t.at(".empty h3").waitFor();
    const show = t.page.getByRole("button", { name: /from all devices/ });
    if (!(await show.count())) return 0;
    const count = Number(/\d+/.exec(await show.innerText())[0]);
    await show.click();
    await t.at(".grid tbody tr").first().waitFor();
    assert.match(await t.at(".list-foot").innerText(), new RegExp(String.raw`\b${count} (matching )?quer`));
    assert.equal(await t.at(".grid tbody tr").count(), count);
    return count;
  };
  const all = await offered("");
  const kids = await offered("&profile=kids");
  const blocked = await offered("&decision=Blocked");
  assert.ok(kids > 0 && kids < all, `${kids} of ${all}`);
  assert.ok(blocked > 0 && blocked <= all, `${blocked} of ${all}`);
  assert.equal(await offered("&decision=Failed"), 0);
  await t.close();

  // Named access tells what is configured from what works while encrypted DNS is off.
  t = await open("profiles/guests");
  const access = t.at('.inspector .section:has(h3:text-is("Named access"))');
  await t.tab("Assignments");
  assert.match(await access.innerText(), /can also request this profile by name over DoH or DoT/);
  const permitted = /^\d+ clients?/m.exec(await access.innerText())[0];
  await t.page.getByLabel("Account menu").click();
  await t.at('.account-menu a[href="#administration"]').click();
  await t.page.getByLabel("Encrypted DNS hostname", { exact: true }).fill("");
  await t.page.getByRole("button", { name: "Apply Changes" }).click();
  await t.page.getByText("Changes saved").waitFor();
  await t.at('.navlink[href="#profiles"]').click();
  await t.at(".workspace tbody a").filter({ hasText: "Guests" }).click();
  await t.tab("Assignments");
  const off = await access.innerText();
  assert.match(off, /Encrypted DNS is off[\s\S]*No client can request a profile by name/);
  assert.ok(off.includes(permitted + " have permission"), off);
  assert.doesNotMatch(off, /can also request/);
  await access.getByRole("link", { name: "Clients with this profile" }).waitFor();
  await t.close();

  // Networks answer to the gateway name they show, and one offline still shows its settings.
  t = await open("networks?q=Cabin+gateway");
  await t.row();
  await t.tab("Settings");
  assert.match(await t.at('[data-panel="Settings"]').innerText(), /Last reported settings[\s\S]*Default profile\s+Default/);
  await t.close();
  t = await open("networks?q=warehouse", { full: true });
  await t.row();
  assert.match(await t.at('[data-panel="Overview"]').innerText(), /Subnet\s+—/);
  await t.close();
  console.log("Alerts and networks passed");
} finally {
  await browser.close();
}
