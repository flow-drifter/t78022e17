import { KIDS_BUNDLE, KIDS_SOCIAL } from "../demo/ids.ts";
import assert from "node:assert/strict";
import { chromium, firefox } from "playwright-core";

const engine = process.argv.includes("--firefox") ? firefox : chromium;
const browser = await engine.launch();
try {
  const p = await browser.newPage({ viewport: { width: 1280, height: 820 } });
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
  const expand = (title) => panel.locator("summary", { hasText: title }).click();
  await p.emulateMedia({ colorScheme: "light" });
  await open("overview");
  const theme = (value) => p.locator('html[data-theme="' + value + '"]').waitFor();
  await theme("light");
  await p.emulateMedia({ colorScheme: "dark" });
  await theme("dark");
  const pickTheme = async (name, current) => {
    await click("Switch theme");
    await p.getByRole("menuitemradio", { name: current, checked: true }).waitFor();
    await p.getByRole("menuitemradio", { name }).click();
    await p.locator(".theme-menu").waitFor({ state: "hidden" });
  };
  await pickTheme("Light", "Auto");
  await theme("light");
  await p.reload();
  await theme("light");
  await click("Account menu");
  await p.getByRole("menuitem", { name: "Log out" }).click();
  await theme("dark");
  await click("Log back in as Admin");
  await theme("light");
  await click("Account menu");
  assert.doesNotMatch(await p.locator(".account-menu").innerText(), /theme/i);
  await p.keyboard.press("Escape");
  await pickTheme("Dark", "Light");
  await theme("dark");
  await p.emulateMedia({ colorScheme: "light" });
  await theme("dark");
  await pickTheme("Auto", "Dark");
  await theme("light");
  await p.emulateMedia({ colorScheme: "dark" });
  await theme("dark");
  assert.equal(await field("Switch theme").getAttribute("title"), "Auto · Dark");
  console.log("Browser theme, account override, reload and sign-out passed");
  await click("Time range");
  await click("Last hour");
  const start = p.url();
  assert.match(start, /#overview\?from=.*&to=.*window=1h/);
  await p.getByRole("link", { name: "Query log" }).click();
  await p.waitForURL(/#queries/);
  await p.goBack();
  await p.getByRole("heading", { name: "Overview", exact: true }).waitFor();
  assert.equal(p.url(), start);
  assert.match(await p.getByRole("button", { name: "Time range" }).innerText(), /Last hour/);
  // Opening a Last hour link over a minute after its end still restores preset mode and keeps Follow at 1h.
  const staleEnd = Date.now() - 5 * 60_000;
  const staleFrom = staleEnd - 3_600_000;
  await open(`queries?from=${encodeURIComponent(new Date(staleFrom).toISOString())}&to=${encodeURIComponent(new Date(staleEnd).toISOString())}&window=1h`);
  assert.match(await p.getByRole("button", { name: "Time range" }).innerText(), /Last hour/);
  await field("Follow").click();
  assert.match(await p.getByRole("button", { name: "Time range" }).innerText(), /Last hour/);
  assert.match(p.url(), /window=1h/);
  await field("Follow").click();
  // An explicit custom 1-hour interval (without window=1h) stays Custom even when ending now.
  const customEnd = Date.now();
  const customFrom = customEnd - 3_600_000;
  await open(`queries?from=${encodeURIComponent(new Date(customFrom).toISOString())}&to=${encodeURIComponent(new Date(customEnd).toISOString())}`);
  assert.match(await p.getByRole("button", { name: "Time range" }).innerText(), /Custom/);
  console.log("Activity period restored");

  await open("upstreams/quad9-dot/settings");
  await expand("Connection details");
  await choose("Protocol", "UDP");
  await click("Apply Changes");
  const warning = panel.getByRole("alert").locator(".note.amber");
  assert.match(await warning.innerText(), /Changes not saved.*mixes plain and encrypted upstreams/s);
  await click("Cancel");

  await open("proxies/new");
  await field("Name").fill("Gateway only");
  await field("IP address and port").fill("192.0.2.99:443");
  await field("Reachable from Core").click();
  await choose("Gateway access", "All gateways");
  await click("Create proxy");
  await p.waitForURL(/#proxies\/(?!new)/);
  await open("upstream-groups/new");
  await field("Name").fill("Gateway DNS");
  await choose("Preset", "Quad9");
  await expand("Advanced");
  await choose("Proxy", "Gateway only");
  await click("Create upstream group");
  await p.waitForURL(/#upstream-groups\/(?!new)/);
  await open("lookup-providers/new");
  await choose("Module", "http_json");
  await expand("Authentication and routing");
  await field("Resolve host through").click();
  await p.getByRole("option", { name: "Quad9", exact: true }).waitFor();
  assert.ok(await p.getByRole("option", { name: /Gateway DNS.*Proxy unavailable to Core/ }).isDisabled());
  await p.keyboard.press("Escape");
  await click("Cancel");
  console.log("Mixed protocols and gateway-only routes rejected");

  await open("settings/crosscheck");
  const toggle = field("Cross-check unsigned answers");
  await toggle.click();
  await choose("Independent upstream group", "Quad9");
  await apply();
  await toggle.click();
  await toggle.click();
  assert.equal(await field("Independent upstream group").innerText(), "Quad9");
  assert.equal(await p.locator(".inline-footer:visible").count(), 0);
  await open("upstream-groups/quad9");
  assert.match(await panel.locator('a[href="#settings/crosscheck"]').innerText(), /Global settings/);
  await panel.locator('a[href="#settings/crosscheck"]').click();
  await toggle.click();
  await apply();
  await open("upstream-groups/quad9");
  assert.equal(await panel.locator('a[href="#settings/crosscheck"]').count(), 0);
  await open("settings/resolver");
  await choose("Resolve service hostnames", "Cloudflare");
  await apply();
  await open("upstream-groups/cloudflare");
  assert.match(await panel.locator('a[href="#settings/resolver"]').innerText(), /Global settings/);
  assert.match(await panel.locator('a[href="#settings/dnssec"]').innerText(), /Global settings/);
  console.log("DNS group usage and cross-check toggle passed");

  await open("client-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d918/settings");
  await click("1 override");
  await click("Use network default");
  assert.doesNotMatch(await panel.innerText(), /No overrides/);
  assert.equal(await field("Default profile").innerText(), "Default");
  await click("Cancel");
  assert.equal(await field("Default profile").innerText(), "Kids");
  await click("Use network default");
  await apply();
  await panel.getByText(/No overrides/).waitFor();
  const reset = async (label) => {
    await p.locator(".override-filter:visible").click();
    await click("Reset " + label + " to default");
    assert.ok(await field(label).isVisible(), label);
    assert.doesNotMatch(await p.locator("body").innerText(), /No overrides/);
    await click("Cancel");
    assert.ok(await field(label).isVisible(), label);
  };
  await open("settings/retention");
  await field("Short-term storage (days)").fill("7");
  await apply();
  await reset("Short-term storage (days)");
  await open("profiles/default/settings");
  await reset("Temporary allows");
  await open("unifi-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d901/settings");
  await expand("Query log delivery");
  await field("SSD limit (MiB)").fill("512");
  await apply();
  await reset("SSD limit (MiB)");
  await open("lookup-providers/3dd91e3a-52e5-4275-a015-4f73b0e7813d/settings");
  await expand("Advanced");
  await choose("Failure mode", "Closed");
  await apply();
  await reset("Failure mode");
  console.log("Pending and committed resets distinguished");

  await open("profiles/kids/settings");
  await multi("Allow bundles", "Common allows");
  await apply();
  await open(`bundles/${KIDS_BUNDLE}/settings`);
  await multi("Source feeds", "Manual allow");
  await apply();
  // Kids has no allow bundle now, and an exception in Manual allow lifts none of the blocks of Social networks.
  const record = async () => {
    await open(`feeds/${KIDS_SOCIAL}/records`);
    await panel.locator("tr").filter({ hasText: "messages.example.social" }).locator(".record-info-trigger").click();
    await p.locator(".record-info").waitFor();
  };
  await record();
  assert.equal(await p.getByRole("button", { name: "Allow permanently…", exact: true }).count(), 0);
  await open("profiles/kids/settings");
  await multi("Allow bundles", "Common allows");
  await apply();
  await record();
  await click("Allow permanently…");
  const scope = await p.getByRole("dialog").last().innerText();
  assert.match(scope, /Allow bundle.*Common allows.*Used by.*Default.*Kids/s);
  assert.match(scope, /Lifts this feed’s own blocks in.*Kids: video and social.*Used by.*Kids/s);
  assert.doesNotMatch(scope, /Not covered/);
  await click("Cancel");
  console.log("Permanent allow needs an allow bundle passed");

  // Discard dialog + browser Back: cancelling preserves the pending dialog, accepting clears it so it cannot navigate elsewhere.
  await open("profiles");
  await p.locator("tbody a", { hasText: "Kids" }).first().click();
  await p.waitForURL(/#profiles\/kids/);
  await p.getByRole("tab", { name: "Settings" }).click();
  await field("DNS name").fill("kids-dirty");
  await p.locator('.navlink[href="#alerts"]').click();
  await p.getByText("Discard unsaved changes?").waitFor();
  const cancelBack = p.waitForEvent("dialog").then((d) => d.dismiss());
  await p.goBack();
  await cancelBack;
  await p.getByText("Discard unsaved changes?").waitFor();
  assert.equal(await field("DNS name").inputValue(), "kids-dirty");
  const acceptBack = p.waitForEvent("dialog").then((d) => d.accept());
  await p.goBack();
  await acceptBack;
  await p.waitForURL(/#profiles$/);
  await p.getByText("Discard unsaved changes?").waitFor({ state: "hidden" });
  assert.equal(await panel.count(), 0);
  // Cancelling Back keeps the pending discard dialog's callback executable when Discard changes is clicked.
  await p.locator("tbody a", { hasText: "Kids" }).first().click();
  await p.waitForURL(/#profiles\/kids/);
  await p.getByRole("tab", { name: "Settings" }).click();
  await field("DNS name").fill("kids-dirty-2");
  await p.locator('.navlink[href="#alerts"]').click();
  await p.getByText("Discard unsaved changes?").waitFor();
  const cancelBackAgain = p.waitForEvent("dialog").then((d) => d.dismiss());
  await p.goBack();
  await cancelBackAgain;
  await p.getByText("Discard unsaved changes?").waitFor();
  await click("Discard changes");
  await p.waitForURL(/#alerts$/);
  console.log("Discard dialog browser Back cancel and accept passed");

  // Clipboard feedback stays bound to the copied URL across profile renames and late clipboard completion.
  await open("profiles/kids/settings");
  await expand("Encrypted DNS");
  await p.evaluate(() => {
    window.__clipboardResolve = null;
    window.__clipboardMode = "immediate";
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: () =>
          window.__clipboardMode === "deferred"
            ? new Promise((resolve) => {
                window.__clipboardResolve = resolve;
              })
            : Promise.resolve(),
      },
    });
  });
  const dohRow = panel.locator(".subscription").filter({ hasText: "DoH URL" });
  await dohRow.getByRole("button", { name: "Copy DoH URL" }).click();
  assert.equal(await dohRow.getByRole("status").innerText(), "Copied");
  await field("DNS name").fill("teens");
  await apply();
  await dohRow.locator("code", { hasText: /\/dns-query\/teens$/ }).waitFor();
  assert.equal(await dohRow.getByRole("status").innerText(), "");
  await p.evaluate(() => {
    window.__clipboardMode = "deferred";
  });
  await dohRow.getByRole("button", { name: "Copy DoH URL" }).click();
  await field("DNS name").fill("kids");
  await apply();
  await dohRow.locator("code", { hasText: /\/dns-query\/kids$/ }).waitFor();
  await p.evaluate(() => window.__clipboardResolve?.());
  await p.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
  assert.equal(await dohRow.getByRole("status").innerText(), "");
  console.log("Profile rename clipboard feedback isolation passed");

  await open("administration");
  await field("Encrypted DNS hostname").fill("");
  await apply();
  await open("lan-ca");
  await field("Permitted zones").fill("");
  assert.ok(await p.getByRole("button", { name: "Review changes" }).isDisabled());
  await p.getByText(/Enter at least one permitted zone/).waitFor();
  assert.deepEqual(errors, []);
  console.log(engine.name(), "empty LAN CA zones rejected");
} finally {
  await browser.close();
}
