import { KIDS_BUNDLE } from "../demo/ids.ts";
import assert from "node:assert/strict";
import { chromium, firefox } from "playwright-core";

const engine = process.argv.includes("--firefox") ? firefox : chromium;
const timeZone = "Australia/Brisbane";
const formatLocal = (ms, zone) => {
  const parts = Object.fromEntries(
    new Intl.DateTimeFormat("en-CA", {
      timeZone: zone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
    })
      .formatToParts(new Date(ms))
      .map(({ type, value }) => [type, value]),
  );
  return `${parts.year}-${parts.month}-${parts.day}T${parts.hour}:${parts.minute}`;
};
async function openGatewayPerformance(page) {
  await page.locator(".grid tbody").getByRole("link", { name: "Home gateway" }).click();
  await page.getByRole("tab", { name: "Performance" }).click();
  await page.locator(".inspector .edge-metric .under time").waitFor();
}

const browser = await engine.launch();
try {
  const p = await browser.newPage({ viewport: { width: 1280, height: 820 }, timezoneId: timeZone });
  p.setDefaultTimeout(8000);
  const errors = [];
  p.on("pageerror", (e) => errors.push(e.message));
  const open = async (route) => {
    await p.goto(new URL("../../target/console/Picket.html#" + route, import.meta.url).href);
    await p.locator("#root > *").first().waitFor();
  };
  const panel = p.locator(".inspector");
  const field = (label) => p.getByLabel(label, { exact: true }).first();
  const click = (name) => p.getByRole("button", { name, exact: true }).click();
  const choose = async (label, name) => {
    await field(label).click();
    await p.getByRole("option", { name, exact: typeof name === "string" }).first().click();
  };
  const multi = async (label, name) => {
    await p.locator('.multi-choice[data-label="' + label + '"]:visible .multi-trigger').click({ position: { x: 8, y: 8 } });
    await p.locator(".multi-options").getByRole("option", { name, exact: true }).click();
    await p.keyboard.press("Escape");
  };
  const apply = async () => {
    await click("Apply Changes");
    await p.locator(".inline-footer:visible").waitFor({ state: "hidden" });
  };
  await open("settings/crosscheck");
  await field("Cross-check unsigned answers").click();
  await choose("Independent upstream group", "Quad9");
  await apply();
  await open("profiles/default/settings");
  await choose("Upstream group", "Quad9");
  await apply();
  assert.equal(await field("Upstream group").innerText(), "Quad9");
  await open("settings/crosscheck");
  const pause = p.locator("#settings-crosscheck .note.amber");
  await pause.getByText("Checks paused").waitFor();
  const link = pause.getByRole("link", { name: "Open alert" });
  const alertURL = (await link.getAttribute("href")).slice(1);
  await link.click();
  await panel.getByText("Independent DNS checks paused").waitFor();
  assert.match(await panel.innerText(), /upstream "quad9-dot" answers the cross-check and also forwards queries \(group quad9\); the cross-check needs upstreams that don't\. Device DNS continued to work\./);
  await panel.getByRole("link", { name: "Settings", exact: true }).click();
  await field("Checks per minute").fill("36");
  await apply();
  assert.equal(await link.getAttribute("href"), "#" + alertURL);
  await open("profiles/default/settings");
  await choose("Upstream group", "Cloudflare");
  await apply();
  await open("settings/crosscheck");
  assert.equal(await pause.count(), 0);
  assert.equal(await field("Independent upstream group").innerText(), "Quad9");
  await open(alertURL);
  await panel.getByText("Cleared automatically").waitFor();
  assert.match(await panel.innerText(), /checks resumed automatically/);
  console.log("Provider conflict saves, pause, deduplication and automatic recovery passed");
  await open("settings/resolver");
  await choose("Resolve service hostnames", "+ Create upstream group");
  await field("Name").fill("Core example");
  await choose("Preset", "Quad9");
  await click("Create upstream group");
  await panel.waitFor({ state: "hidden" });
  assert.equal(await field("Resolve service hostnames").innerText(), "Core example");
  await apply();
  await open("upstreams/new");
  const provider = field("DNS provider");
  await choose("Preset", "Quad9");
  assert.equal(await provider.count(), 0);
  await choose("Preset", "Picket defaults");
  await field("Name").fill("Office resolver");
  await choose("Protocol", "UDP");
  await field("IP address").fill("192.168.1.53");
  await click("Create upstream");
  await p.getByText("Enter a value for DNS provider.").waitFor();
  await provider.click();
  const search = p.getByRole("combobox", { name: "Search DNS providers" });
  await search.fill("office dns");
  await p.getByText("No matching DNS providers").waitFor();
  await search.fill("clou");
  await p.getByRole("option", { name: "+ Add “clou”" }).waitFor();
  await p.getByRole("option", { name: "cloudflare", exact: true }).click();
  assert.equal(await provider.innerText(), "cloudflare");
  const typeProvider = async (name) => {
    await provider.click();
    await search.fill(name);
    await p.getByRole("option", { name: "+ Add “" + name.toLowerCase() + "”" }).click();
  };
  await typeProvider("Office-DNS");
  assert.equal(await provider.innerText(), "office-dns");
  await click("Create upstream");
  await p.waitForURL(/#upstreams\/(?!new)/);
  await open("upstream-groups/new");
  await field("Name").fill("Office DNS");
  await multi("Upstreams", "Office resolver");
  await click("Create upstream group");
  await p.waitForURL(/#upstream-groups\/(?!new)/);
  await open("settings/dnssec");
  await field("Upstream group").click();
  await p.getByRole("option", { name: "Core example" }).waitFor();
  const plain = p.getByRole("option", { name: /Office DNS.*Requires DoH or DoT/ });
  assert.ok(await plain.isDisabled());
  await plain.click({ force: true });
  assert.equal(await field("Upstream group").innerText(), "Cloudflare");
  await p.keyboard.press("Escape");
  await choose("Upstream group", "+ Create upstream group");
  await field("Name").fill("Invalid audit group");
  await multi("Upstreams", "Office resolver");
  await click("Create upstream group");
  await panel.getByRole("alert").filter({ hasText: /Requires DoH or DoT.*encrypted group reachable from Core/ }).waitFor();
  await click("Cancel");
  await panel.waitFor({ state: "hidden" });
  assert.equal(await field("Upstream group").innerText(), "Cloudflare");
  await field("Upstream group").click();
  await plain.waitFor();
  assert.equal(await p.getByRole("option", { name: /Invalid audit group/ }).count(), 0);
  await p.keyboard.press("Escape");
  console.log("Provider independence, nested creation and encrypted audit groups passed");

  await open("bundles/block-common/settings");
  await panel.locator("summary").filter({ hasText: "Advanced" }).click();
  await choose("Source feed", /Manual block/);
  await multi("Rule types", "DNS");
  await apply();
  const checkProfile = async (profile, expected) => {
    await open("profiles/" + profile);
    await field("Domain name").fill("telemetry.vendor.example");
    await click("Check");
    assert.match(await panel.locator(".check-result").innerText(), expected);
  };
  const checkRecord = async (blocking) => {
    await open("feeds/manual-block/records");
    assert.equal(await panel.locator(".record-line .rule-text.muted").count(), 0);
    assert.doesNotMatch(await panel.innerText(), /DNS rules excluded/);
    await panel.locator(".record-info-trigger").first().click();
    const info = await p.locator(".record-info").innerText();
    assert.doesNotMatch(info, /Excluded by|Included by/);
    assert.match(info, blocking ? /Block name and subdomains/ : /Match name and subdomains/);
    assert.equal(info.includes("Allow permanently"), blocking);
    await p.keyboard.press("Escape");
  };
  await checkRecord(false);
  await checkProfile("default", /Allowed/);
  await open(`bundles/${KIDS_BUNDLE}/settings`);
  await multi("Source feeds", "Manual block");
  await apply();
  await checkRecord(true);
  await checkProfile("kids", /Blocked.*Manual block.*Kids: video and social/s);
  await checkProfile("default", /Allowed/);
  await open("client-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d915/settings");
  assert.equal(await field("Default profile").innerText(), "Kids");
  const defaults = panel.locator(".section").filter({ hasText: "Default profile" });
  const assignment = defaults.getByRole("status");
  assert.match(await assignment.innerText(), /Waiting for Home gateway to confirm Kids/);
  await choose("Default profile", "Default");
  assert.match(await assignment.innerText(), /cancel the pending request for Kids/);
  assert.equal(await defaults.locator("p, output").count(), 1);
  await choose("Default profile", "None");
  assert.match(await assignment.innerText(), /Kids.*blocks DNS without a profile name/);
  assert.equal(await defaults.locator("p, output").count(), 1);
  await click("Cancel");
  assert.match(await assignment.innerText(), /Waiting for Home gateway to confirm Kids/);
  await multi("Additional profiles", "Guests");
  await apply();
  await p.getByRole("tab", { name: "Overview" }).click();
  assert.match(await panel.innerText(), /Assignment pending.*Kids.*Effective protection.*Default/s);
  console.log("DNS exclusions and pending client changes passed");

  await open("status");
  const core = p.locator(".system-status details").first();
  await core.locator("summary").click();
  const filter = core.getByRole("group", { name: "Filter resource usage" });
  const values = async () => core.locator(".edge-metric .section-title time").evaluateAll((labels) =>
    labels.map((label) => {
      const n = Number.parseFloat(label.textContent.replaceAll(",", ""));
      // Memory is in GiB from 1 GiB on, with one decimal, and in MiB below.
      return label.textContent.endsWith("MiB") ? n / 1024 : n;
    }));
  const totals = await values();
  assert.equal(totals.length, 3);
  assert.ok(totals.every((n) => n > 0));
  for (const label of ["CPU", "Memory", "Disk used"]) {
    const graph = core.getByRole("slider", { name: "Host " + label, exact: true });
    await graph.press("Home");
    assert.match(await graph.innerText(), /Picket Core.*Other/s);
  }
  await filter.getByRole("button", { name: "Picket Core" }).click();
  const coreValues = await values();
  await filter.getByRole("button", { name: "Picket Core" }).click();
  await filter.getByRole("button", { name: "Other" }).click();
  const other = await values();
  await filter.getByRole("button", { name: "Other" }).click();
  // Plugins have a share of the CPU and the memory, none of the disk.
  await filter.getByRole("button", { name: "Plugins" }).click();
  const plugins = await values();
  assert.equal(plugins.length, 2);
  await filter.getByRole("button", { name: "Plugins" }).click();
  const rounding = [0.011, 0.2, 0.011];
  totals.forEach((total, i) => assert.ok(Math.abs(total - coreValues[i] - other[i] - (plugins[i] ?? 0)) < rounding[i]));
  assert.deepEqual(await values(), totals);
  assert.match(await p.locator(".system-status").innerText(), /GiB free/);
  console.log("Core CPU, memory and disk breakdowns passed");

  await open("unifi-devices");
  await field("Time range").click();
  await click("Custom");
  const end = Math.floor(Date.now() / 3600000) * 3600000 - 2 * 3600000 + 5 * 60000;
  const start = end - 10 * 60000;
  await field("From").fill(formatLocal(start, timeZone));
  await field("To").fill(formatLocal(end, timeZone));
  await click("Apply");
  await openGatewayPerformance(p);
  const bounds = await panel.locator(".edge-metric .ticks time").evaluateAll((nodes) => nodes.map((n) => Date.parse(n.dateTime)));
  assert.deepEqual(bounds, [start, end, start, end, start, end, start, end]);
  for (const metric of ["CPU", "Memory"]) {
    const graph = panel.getByRole("slider", { name: "Router " + metric, exact: true });
    assert.equal(await graph.locator(".bucket").count(), 20);
    assert.equal(await graph.locator(".missing").count(), 0);
    await graph.focus();
    await graph.press("ArrowRight");
    assert.match(await graph.getAttribute("aria-valuetext"), /Picket Edge .*Firewall helper .*Other/);
    const figures = (await graph.locator(".chart-tip b").allTextContents()).map((v) => Number(v.replaceAll(",", "")));
    assert.equal(figures.length, 4);
    assert.ok(Math.abs(figures[0] - figures[1] - figures[2] - figures[3]) < 0.001);
    assert.ok(figures[0] > 0 && figures[0] <= (metric === "CPU" ? 100 : 3000));
  }
  const controls = panel.getByRole("group", { name: "Filter resource usage" });
  const selected = controls.getByRole("button", { pressed: true });
  assert.equal(await controls.getByRole("button").count(), 3);
  assert.equal(await selected.count(), 3);
  for (const name of ["Picket Edge", "Firewall helper", "Other"]) {
    const button = controls.getByRole("button", { name, exact: true });
    await button.click();
    for (const metric of ["CPU", "Memory"]) {
      const graph = panel.getByRole("slider", { name: name + " " + metric, exact: true });
      assert.equal(await graph.locator(".bar-stack span").count(), 20);
    }
    assert.equal(await selected.count(), 1);
    await button.click();
    assert.equal(await selected.count(), 3);
  }
  await click("Picket Edge");
  await click("Firewall helper");
  assert.equal(await panel.locator(".resource-bars .bar-stack span").count(), 80);
  await click("Other");
  assert.equal(await selected.count(), 3);
  assert.equal(await panel.locator(".resource-bars .bar-stack span").count(), 120);
  console.log(engine.name(), "custom performance interval passed");
  // Finish a two-provider swap. The original provider is eligible only once
  // the last forwarding profile has moved away from it.
  for (const profile of ["default", "kids", "guests"]) {
    await open("profiles/" + profile + "/settings");
    await choose("Upstream group", "Quad9");
    await apply();
  }
  await open("settings/crosscheck");
  await pause.waitFor();
  await choose("Independent upstream group", "Cloudflare");
  await apply();
  assert.equal(await pause.count(), 0);
  assert.equal(await field("Independent upstream group").innerText(), "Cloudflare");
  assert.deepEqual(errors, []);
  console.log(engine.name(), "provider swap passed");
  await open("upstreams/new");
  await field("Name").fill("Alternate server");
  await provider.click();
  await search.fill("office");
  await p.getByRole("option", { name: "office-dns" }).waitFor();
  await search.fill("QUA");
  await p.getByRole("option", { name: "quad9", exact: true }).waitFor();
  await search.press("Enter");
  assert.equal(await provider.innerText(), "quad9");
  await choose("Protocol", "DoT");
  await field("IP address").fill("192.0.2.42");
  await field("TLS hostname").fill("dns.example.org");
  await click("Create upstream");
  await p.waitForURL(/#upstreams\/(?!new)/);
  const server = new URL(p.url()).hash.slice(1).split("/")[1];
  await open("upstream-groups/new");
  await field("Name").fill("Alternate DNS");
  await multi("Upstreams", "Alternate server");
  await click("Create upstream group");
  await p.waitForURL(/#upstream-groups\/(?!new)/);
  await open("settings/crosscheck");
  await field("Independent upstream group").click();
  assert.ok(await p.getByRole("option", { name: /Alternate DNS.*Shares a provider/ }).isDisabled());
  await p.keyboard.press("Escape");
  await open("upstreams/" + server + "/settings");
  assert.equal(await provider.innerText(), "quad9");
  await typeProvider("separate-dns");
  await apply();
  await open("settings/crosscheck");
  await field("Independent upstream group").click();
  assert.ok(await p.getByRole("option", { name: "Alternate DNS", exact: true }).isEnabled());
  assert.deepEqual(errors, []);
  console.log(engine.name(), "custom DNS provider selection and independence passed");

  // Keep a custom name until the final user is deleted or changes provider.
  await p.keyboard.press("Escape");
  await open("upstreams/new");
  await field("Name").fill("Second alternate");
  await choose("DNS provider", "separate-dns");
  await choose("Protocol", "UDP");
  await field("IP address").fill("192.168.1.43");
  await click("Create upstream");
  await p.waitForURL(/#upstreams\/(?!new)/);
  const second = new URL(p.url()).hash.slice(1).split("/")[1];
  await open("upstreams/" + server + "/settings");
  await typeProvider("Other-DNS");
  await apply();
  await open("upstreams/new");
  await provider.click();
  const suggested = (name) => p.getByRole("option", { name, exact: true });
  await suggested("separate-dns").waitFor();
  await p.keyboard.press("Escape");
  await open("upstreams/" + second + "/settings");
  await click("Delete");
  await click("Delete upstream");
  await panel.waitFor({ state: "hidden" });
  await open("upstreams/new");
  await provider.click();
  await suggested("other-dns").waitFor();
  assert.equal(await suggested("separate-dns").count(), 0);
  // No NextDNS server is configured. Its preset still provides a reusable name.
  assert.equal(await suggested("nextdns").count(), 1);
  assert.equal(await suggested("cloudflare").count(), 1);
  await search.fill("Cloudflare");
  assert.equal(await p.getByRole("option", { name: /Add/ }).count(), 0);
  await suggested("cloudflare").click();
  await field("Name").fill("Third alternate");
  await choose("Protocol", "UDP");
  await field("IP address").fill("192.168.1.44");
  await click("Create upstream");
  await p.waitForURL(/#upstreams\/(?!new)/);
  const third = new URL(p.url()).hash.slice(1).split("/")[1];
  await open("upstreams/" + third + "/settings");
  assert.equal(await provider.innerText(), "cloudflare");
  await provider.click();
  await p.getByRole("option", { name: /^cloudflare$/i }).waitFor();
  assert.equal(await p.getByRole("option", { name: /^cloudflare$/i }).count(), 1);
  assert.deepEqual(errors, []);
  console.log(engine.name(), "provider name cleanup and preset retention passed");

  // Cover a DST rollback repeated hour separately from the fixed-offset interval check.
  const dstZone = "Europe/London";
  const dstPage = await browser.newPage({ viewport: { width: 1280, height: 820 }, timezoneId: dstZone });
  dstPage.setDefaultTimeout(8000);
  const dstErrors = [];
  dstPage.on("pageerror", (e) => dstErrors.push(e.message));
  try {
    // Europe/London falls back from 02:00 UTC+01:00 to 01:00 UTC+00:00 at 2026-10-25T01:00:00Z.
    await dstPage.clock.install({ time: new Date("2026-10-25T03:30:00Z") });
    const rollbackStart = Date.parse("2026-10-25T00:55:00.000Z");
    const rollbackEnd = Date.parse("2026-10-25T01:05:00.000Z");
    const dstField = (label) => dstPage.getByLabel(label, { exact: true }).first();
    const dstClick = (name) => dstPage.getByRole("button", { name, exact: true }).click();
    const dstPanel = dstPage.locator(".inspector");
    const fromOffset = dstPage.getByRole("group", { name: "From offset", exact: true });
    const toOffset = dstPage.getByRole("group", { name: "To offset", exact: true });
    const applyButton = dstPage.getByRole("button", { name: "Apply", exact: true });
    await dstPage.goto(new URL("../../target/console/Picket.html#unifi-devices", import.meta.url).href);
    await dstPage.locator("#root > *").first().waitFor();
    await dstField("Time range").click();
    await dstClick("Custom");
    // The initial 24h range starts in BST (UTC+01:00) and ends in GMT (UTC+00:00), so entering
    // 01:55 -> 01:05 preserves UTC+01:00 on From and UTC+00:00 on To; switching To to UTC+01:00
    // puts it before From and disables Apply until UTC+00:00 is selected again.
    await dstField("From").fill("2026-10-25T01:55");
    await dstField("To").fill("2026-10-25T01:05");
    assert.equal(await fromOffset.getByRole("button", { name: "UTC+01:00", exact: true }).getAttribute("aria-pressed"), "true");
    assert.equal(await toOffset.getByRole("button", { name: "UTC+00:00", exact: true }).getAttribute("aria-pressed"), "true");
    assert.ok(await applyButton.isEnabled());
    await toOffset.getByRole("button", { name: "UTC+01:00", exact: true }).click();
    assert.ok(await applyButton.isDisabled());
    await toOffset.getByRole("button", { name: "UTC+00:00", exact: true }).click();
    assert.ok(await applyButton.isEnabled());
    await applyButton.click();
    await openGatewayPerformance(dstPage);
    const rollbackTicks = dstPanel.locator(".edge-metric .ticks time");
    const rollbackBounds = await rollbackTicks.evaluateAll((nodes) => nodes.map((n) => Date.parse(n.dateTime)));
    assert.deepEqual(rollbackBounds, [
      rollbackStart, rollbackEnd, rollbackStart, rollbackEnd, rollbackStart, rollbackEnd, rollbackStart, rollbackEnd,
    ]);
    assert.match(await rollbackTicks.nth(0).innerText(), /01:55:00$/);
    assert.match(await rollbackTicks.nth(1).innerText(), /01:05:00$/);
    assert.match(await rollbackTicks.nth(0).getAttribute("aria-label"), /UTC\+01:00[\s\S]*00:55:00 UTC/);
    assert.match(await rollbackTicks.nth(1).getAttribute("aria-label"), /UTC\+00:00[\s\S]*01:05:00 UTC/);
    for (const metric of ["CPU", "Memory"]) {
      const graph = dstPanel.getByRole("slider", { name: "Router " + metric, exact: true });
      assert.equal(await graph.locator(".bucket").count(), 20);
      assert.equal(await graph.locator(".missing").count(), 0);
    }
    // Reopening Custom preserves both repeated-hour offsets and allows selecting the second occurrence.
    await dstClick("Close details");
    await dstField("Time range").click();
    await dstClick("Custom");
    assert.match(await dstField("From").inputValue(), /^2026-10-25T01:55(?::00)?$/);
    assert.match(await dstField("To").inputValue(), /^2026-10-25T01:05(?::00)?$/);
    assert.equal(await fromOffset.getByRole("button", { name: "UTC+01:00", exact: true }).getAttribute("aria-pressed"), "true");
    assert.equal(await toOffset.getByRole("button", { name: "UTC+00:00", exact: true }).getAttribute("aria-pressed"), "true");
    assert.ok(await applyButton.isEnabled());
    await dstField("From").fill("2026-10-25T01:10");
    await fromOffset.getByRole("button", { name: "UTC+00:00", exact: true }).click();
    await dstField("To").fill("2026-10-25T01:20");
    await toOffset.getByRole("button", { name: "UTC+00:00", exact: true }).click();
    await applyButton.click();
    await openGatewayPerformance(dstPage);
    const secondStart = Date.parse("2026-10-25T01:10:00.000Z");
    const secondEnd = Date.parse("2026-10-25T01:20:00.000Z");
    const repeatedBounds = await rollbackTicks.evaluateAll((nodes) => nodes.map((n) => Date.parse(n.dateTime)));
    assert.deepEqual(repeatedBounds, [
      secondStart, secondEnd, secondStart, secondEnd, secondStart, secondEnd, secondStart, secondEnd,
    ]);
    for (const metric of ["CPU", "Memory"]) {
      const graph = dstPanel.getByRole("slider", { name: "Router " + metric, exact: true });
      assert.equal(await graph.locator(".bucket").count(), 20);
      assert.equal(await graph.locator(".missing").count(), 0);
    }
    assert.deepEqual(dstErrors, []);
    console.log(engine.name(), "repeated DST hour interval passed");
  } finally {
    await dstPage.close();
  }
} finally {
  await browser.close();
}
