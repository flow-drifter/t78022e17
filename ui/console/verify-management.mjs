import { EDGE_CABIN, EDGE_HOME, fingerprint as keyOf } from "../demo/ids.ts";
// Follow real links and the shared right panel in the standalone build.
import { createHash, X509Certificate } from "node:crypto";
import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { chromium, firefox } from "playwright-core";
import { HOME_CA_PEM } from "../demo/home-ca.ts";
const engine = process.argv.includes("--firefox") ? firefox : chromium;
const browser = await engine.launch({ ignoreDefaultArgs: ["--hide-scrollbars"] });
try {
  const page = await browser.newPage({ colorScheme: "dark", viewport: { width: 1366, height: 800 } });
  page.setDefaultTimeout(3500);
  const errors = [];
  page.on("pageerror", (e) => {
    errors.push(e.message);
    console.log(e.message);
  });
  page.on("request", (r) => {
    if (/^https?:/.test(r.url())) errors.push(r.url());
  });
  await page.goto(new URL("../../target/console/Picket.html#feeds", import.meta.url).href);
  const at = (s) => page.locator(s);
  const btn = (name) => page.getByRole("button", { name, exact: true }).click();
  const followLink = (name) => page.getByRole("link", { name, exact: true }).click();
  const field = (name) => page.getByLabel(name, { exact: true }).first();
  const fill = (name, value) => field(name).fill(value);
  const choose = async (name, value) => {
    await field(name).click();
    await page.getByRole("option", { name: value, exact: true }).click();
  };
  const multi = async (name, value) => {
    await at('.multi-choice[data-label="' + name + '"]:visible .multi-trigger').click({ position: { x: 8, y: 8 } });
    await at(".multi-options").getByRole("option", { name: value, exact: true }).click();
    await page.keyboard.press("Escape");
    await at(".multi-options").waitFor({ state: "hidden" });
  };
  const edit = () => page.getByRole("tab", { name: "Settings", exact: true }).click();
  const panel = at(".inspector");
  const close = () => btn("Close details");
  const findById = async (id, expected) => {
    await btn("Search Picket");
    await fill("Search everywhere", id);
    assert.match(await at(".matches a").first().innerText(), expected);
    await field("Search everywhere").press("Enter");
  };
  const expandSettings = async (title) => {
    const group = panel.locator("details.settings-group").filter({ has: page.locator("summary").filter({ hasText: title }) });
    if (!(await group.evaluate((el) => el.open))) await group.locator("summary").click();
  };
  const row = (name) => at(".grid tbody a").filter({ hasText: name }).first().click();
  const nav = async (name) => {
    if (["Profiles", "Bundles", "Feeds", "Client Devices", "UniFi Devices", "Networks"].includes(name))
      await page.getByRole("link", { name, exact: true }).first().click();
    else {
      if (!(await at(".manage-nav").isVisible())) await btn("Manage");
      await at(".manage-nav").getByRole("link", { name, exact: true }).click();
    }
    await page.getByRole("heading", { level: 1, name, exact: true }).waitFor();
  };
  const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
  const currentId = () => new URL(page.url()).hash.split("/")[1];
  const save = async (action, id) => {
    const label = action ?? "Apply Changes";
    await btn(label);
    if (await at(".inline-footer [role=alert]").count()) throw new Error(await at(".inline-footer [role=alert]").innerText());
    await at(".inline-footer").waitFor({ state: "hidden" });
    if (/^(Create|Register|Approve) /.test(label)) {
      // As the live console and Core make them: a gateway's from Core, a random one, or the name's.
      let form = /^[a-z0-9][a-z0-9-]*$/;
      if (id) form = id;
      else if (label.endsWith("gateway")) form = /^gw-[0-9a-f]{8}$/;
      else if (/ (feed|bundle|feed provider|lookup provider)$/.test(label)) form = uuid;
      assert.match(currentId(), form, label);
      if (form === uuid) assert.ok(!(await panel.innerText()).includes(currentId()), label);
    }
  };
  const create = async (kind, name) => {
    await followLink("New " + kind);
    assert.equal(await page.getByRole("dialog").count(), 0);
    assert.equal(await panel.getByText(/^(?:(?:Profile|Bundle|Feed) )?ID$/).count(), 0, kind);
    await fill("Name", name);
  };
  {
    await nav("Client Devices");
    await row("Family tablet");
    await edit();
    await fill("Name", "Draft");
    await page.getByRole("tab", { name: "Overview" }).click();
    await row("Family laptop");
    await btn("Keep editing");
    await edit();
    assert.equal(await field("Name").inputValue(), "Draft");
    await close();
    await btn("Discard changes");
    await row("Family tablet");
    await edit();
    assert.equal(await field("Name").inputValue(), "Family tablet");
    await close();
    await btn("Account menu");
    await page.getByRole("menuitem", { name: "Administration" }).click();
    await fill("Current password", "invented");
    await fill("New password", "demo");
    await fill("Confirm new password", "mismatch");
    await btn("Change password");
    await at(".inline-footer [role=alert]").waitFor();
    for (const value of ["a\tb", "a\u0085b"]) {
      await fill("New password", value);
      await fill("Confirm new password", value);
      await btn("Change password");
      assert.match(await at(".inline-footer [role=alert]").innerText(), /control characters/);
    }
    const pasted = await field("New password").evaluate((input) => {
      const data = new DataTransfer();
      data.setData("text/plain", "two\nlines");
      const event = new Event("paste", { bubbles: true, cancelable: true });
      Object.defineProperty(event, "clipboardData", { value: data });
      return input.dispatchEvent(event);
    });
    assert.equal(pasted, false);
    await page.getByText("Password not pasted").waitFor();
    for (const name of ["New password", "Confirm new password"]) await fill(name, "é 🔑!");
    await save("Change password");
    assert.equal(await field("New password").inputValue(), "");
    await fill("Idle timeout (minutes)", "800");
    await btn("Apply Changes");
    await at(".inline-footer [role=alert]").waitFor();
    await fill("Idle timeout (minutes)", "90");
    await save();
    await nav("Proxies");
    await row("Outbound proxy");
    const proxySources = (label) =>
      panel.locator(".facts > div").filter({ has: page.getByText(label, { exact: true }) }).locator("dd");
    assert.equal(await panel.getByText("Last test · Demo", { exact: true }).count(), 0);
    assert.equal(await panel.locator(".device-label").count(), 0);
    assert.equal(await panel.getByRole("button", { name: "Test connection" }).count(), 1);
    await panel.locator(".quick-actions").getByRole("button", { name: "Test connection" }).click();
    await panel.getByText("3 reachable", { exact: true }).waitFor();
    await panel.locator(".quick-actions + .section").getByText("Last test · Demo", { exact: true }).waitFor();
    assert.match(await proxySources("Tested from").innerText(), /Picket Core/);
    assert.deepEqual(await proxySources("Tested from").getByRole("link").allInnerTexts(), ["Home gateway", "Office"]);
    assert.equal(await proxySources("Skipped (offline)").getByRole("link").innerText(), "Cabin gateway");
    await close();
    await row("Outbound proxy");
    await panel.getByText("3 reachable", { exact: true }).waitFor();
    await edit();
    assert.equal(await panel.locator(".name-card").getByLabel("Name", { exact: true }).inputValue(), "Outbound proxy");
    await fill("IP address and port", "proxy.example.org:443");
    await btn("Apply Changes");
    await at(".inline-footer [role=alert]").filter({ hasText: "Enter an IP address and port" }).waitFor();
    await fill("IP address and port", "[2001:db8::1]:443");
    await choose("Gateway access", "Selected gateways");
    await multi("Gateways", "Home gateway");
    await panel.locator("summary").filter({ hasText: "Authentication and routing" }).click();
    await choose("Password", "Partner key");
    await fill("Username", "sample");
    await save();
    await choose("Protocol", "mTLS tunnel");
    assert.equal(await field("Username").count(), 0);
    await field("Client certificate (PEM)").waitFor();
    await choose("Protocol", "SOCKS5");
    assert.equal(await field("TLS server name (optional)").count(), 0);
    await choose("Password", "No authentication");
    await save();
    await choose("Protocol", "HTTPS");
    assert.equal(await field("TLS server name (optional)").inputValue(), "");
    await btn("Cancel");
    await page.getByRole("tab", { name: "Overview", exact: true }).click();
    assert.equal(await panel.getByText("Last test · Demo", { exact: true }).count(), 0);
    await btn("Test connection");
    await panel.getByText("2 reachable", { exact: true }).waitFor();
    assert.equal(await proxySources("Skipped (offline)").count(), 0);
    await nav("SQS queues");
    await row("Partner events");
    assert.match(await panel.innerText(), /Polling.*Check failed/s);
    await edit();
    await btn("Secret");
    await choose("Access key ID", "Partner key");
    await save();
    await close();
    await row("Partner events");
    await edit();
    assert.equal(await field("Access key ID").innerText(), "Partner key");
    await nav("Administration");
    assert.equal(await field("Idle timeout (minutes)").inputValue(), "90");
    assert.equal(await field("Administration port").inputValue(), "8443");
    const reconnect = at(".administration .note").filter({ hasText: "New console address" });
    assert.equal(await reconnect.count(), 0);
    await fill("Downloads port", "9444");
    assert.equal(await reconnect.count(), 0);
    await btn("Cancel");
    await fill("Administration port", "9443");
    assert.equal(await reconnect.locator("code").innerText(), "https://picket.home.arpa:9443");
    await btn("Cancel");
    assert.equal(await reconnect.count(), 0);
    await fill("Administration port", "8444");
    assert.equal(await reconnect.count(), 0);
    await btn("Apply Changes");
    await at(".inline-footer [role=alert]").filter({ hasText: "already in use" }).waitFor();
    await fill("Administration port", "9443");
    await fill("Downloads port", "9444");
    await save();
    assert.equal(await reconnect.locator("code").innerText(), "https://picket.home.arpa:9443");
    for (const pageName of ["Browser integration", "IDS integration"]) {
      await nav(pageName);
      assert.match(await at(".subscription:not(.extension-address) code").first().innerText(), /^https:\/\/picket\.home\.arpa:9444\//);
    }
    await nav("Administration");
    for (const name of ["Administration port", "Downloads port"]) await btn("Reset " + name + " to default");
    await save();
    assert.equal(await field("Administration port").inputValue(), "8443");
    assert.equal(await field("Downloads port").inputValue(), "8444");
    await nav("Diagnostics");
    const severityColour = (name) =>
      at(".log-lines tbody").getByText(name, { exact: true }).first().evaluate((el) => getComputedStyle(el).color);
    assert.equal(new Set(await Promise.all(["Info", "Warn"].map(severityColour))).size, 2);
    await btn("Next page");
    await btn("Filter");
    await btn("Component");
    // Areas of Core and the plugins, by their names.
    const targets = () => at(".log-lines tbody small").allTextContents();
    await fill("Filter components", "gate");
    await btn("Gateways");
    assert.ok((await targets()).length > 0 && (await targets()).every((t) => /^picket_core::(edges|edge_api|unifi)/.test(t)));
    assert.equal(await field("Filter components").inputValue(), "gate");
    await fill("Filter components", "example");
    await btn("Example list · plugin");
    await btn("Severity");
    await btn("Warn");
    assert.deepEqual(new Set(await targets()), new Set(["picket_core::edges::status", "Example list · plugin"]));
    await btn("Clear all");
    assert.ok((await targets()).includes("picket_core::feeds::check"));
    await btn("Component");
    await btn("Gateways");
    await page.keyboard.press("Escape");
    await fill("Search logs", EDGE_CABIN);
    assert.equal(await at(".log-lines tbody tr").count(), 1);
    const download = page.waitForEvent("download");
    await btn("Download matching logs");
    const logs = await readFile(await (await download).path(), "utf8");
    assert.ok(logs.includes(EDGE_CABIN));
    assert.doesNotMatch(logs, /invented|partition deleted/);
    await nav("UniFi Devices");
    await row("Home gateway");
    await followLink("Gateway logs");
    assert.equal(await field("Process").count(), 0);
    await btn("Filter");
    await btn("Component");
    await btn("Helper");
    assert.deepEqual([...new Set(await targets())], ["Helper"]);
    await btn("Updater");
    assert.deepEqual([...new Set(await targets())], ["Helper"]);
    await btn("Helper");
    await at(".log-empty").waitFor();
    await btn("All components");
    assert.deepEqual(new Set(await targets()), new Set(["Edge", "Helper"]));
    await page.keyboard.press("Escape");
    await choose("Log source", "Offline Cabin gateway");
    await followLink("Search Core logs");
    assert.equal(await field("Search logs").inputValue(), EDGE_CABIN);
    await page
      .getByRole("link", { name: /^Alerts,/ })
      .first()
      .click();
    await row("Edge Cabin is offline");
    await page.getByRole("tab", { name: "History" }).click();
    await followLink("View logs");
    assert.equal(await field("Search logs").inputValue(), EDGE_CABIN);
    await nav("Feeds");
    await page.reload();
    console.log("Administration and diagnostics passed");
  }
  {
    await nav("Feed providers");
    await row("HaGeZi");
    const history = panel.locator(".check-history");
    const latest = panel.locator("section.section:visible").first();
    assert.match(await latest.innerText(), /Last check.*Successful/s);
    assert.equal(await history.isVisible(), false);
    const period = panel.locator("summary").getByText("Last 24 hours", { exact: true });
    const rightGap = () => period.evaluate((el) => el.parentElement.getBoundingClientRect().right - el.getBoundingClientRect().right);
    const gap = await rightGap();
    assert.ok(gap < 30, "the summary sits beside the arrow at the end of the row");
    await expandSettings("Previous checks");
    assert.equal(await rightGap(), gap);
    // HaGeZi has 120 checks, 41 in the last day including the latest.
    assert.equal(await history.locator("li").count(), 5);
    assert.match(await history.innerText(), /Showing 1–5 of 40 checks/);
    await history.getByLabel("Next page").click();
    assert.match(await history.innerText(), /Showing 6–10 of 40 checks/);
    assert.match(await history.innerText(), /answered HTTP 503/);
    assert.doesNotMatch(await latest.innerText(), /503|Last successful check/);
    await btn("Check now");
    await panel.getByText("Checking…").waitFor();
    await history.getByText("Showing 1–5 of 41 checks").waitFor({ timeout: 6500 });
    assert.match(await history.innerText(), /Showing 1–5 of 41 checks/);
    assert.deepEqual(await panel.locator(".quick-actions button").allInnerTexts(), ["Check now"]);
    await panel.getByRole("tab", { name: "Files", exact: true }).click();
    await panel.getByRole("button", { name: "Next page" }).click();
    assert.match(await panel.innerText(), /51–/);
    assert.doesNotMatch(await panel.innerText(), /Show skipped/);
    await fill("Search files", "examples/region-");
    await field("Select this page").check();
    await panel.getByRole("button", { name: "Next page" }).click();
    assert.equal(await field("Select this page").isChecked(), false);
    await field("Select this page").check();
    await btn("File actions (100 selected)");
    await btn("Create feeds");
    assert.match(await panel.innerText(), /100 new feeds.*of 12 slots remain/s);
    await btn("Clear selection");
    await fill("Search files", "");
    await field("Select adblock/pro.txt").check();
    await fill("Search files", "pro");
    assert.equal(await field("Select adblock/pro.txt").isChecked(), true);
    assert.equal(await field("Select this page").evaluate((el) => el.indeterminate), true);
    await btn("Filter files");
    await btn("Available");
    await page.keyboard.press("Escape");
    assert.equal(await field("Select this page").isChecked(), false);
    await field("Select this page").check();
    await field("Select this page").uncheck();
    await btn("File actions (1 selected)");
    assert.match(await panel.innerText(), /1 of 1 selected outside this page/);
    await choose("Target bundle", "Common blocks");
    await fill("Search files", "hosts/light");
    await field("Select hosts/light.txt").check();
    await btn("File actions (2 selected)");
    await btn("Add to bundle");
    await btn("Filter files");
    await btn("Clear all");
    await page.keyboard.press("Escape");
    assert.match(await panel.innerText(), /In use/);
    await edit();
    await expandSettings("File selection");
    assert.equal(await field("File patterns 4").inputValue(), "hosts/light.txt");
    await btn("Add pattern");
    await fill("File patterns 5", "example/*.txt");
    await btn("Remove pattern 5");
    await btn("Add exclusion");
    await field("Exclusions 5").evaluate((el) => {
      const clipboardData = new DataTransfer();
      clipboardData.setData("text/plain", "hosts/pro.txt\r\nhosts/extra.txt\n");
      const paste = new Event("paste", { bubbles: true, cancelable: true });
      Object.defineProperty(paste, "clipboardData", { value: clipboardData });
      el.dispatchEvent(paste);
    });
    assert.equal(await field("Exclusions 6").inputValue(), "hosts/extra.txt");
    await btn("Remove exclusion 6");
    assert.equal(await field("Exclusions 5").inputValue(), "hosts/pro.txt");
    assert.equal(await field("Exclusions 1").inputValue(), "adblock/legacy-*.txt");
    await save();
    await page.getByRole("tab", { name: "Files" }).click();
    await fill("Search files", "hosts/pro");
    assert.match(await panel.innerText(), /Ignored/);
    await close();
    await row("Partner threat list");
    assert.match(await latest.innerText(), /Failed.*timed out.*Last successful check/s);
    await expandSettings("Previous checks");
    assert.equal(await history.locator("li").filter({ hasText: "timed out" }).count(), 5);
    assert.match(await latest.innerText(), /Open alert/);
    await btn("Check now");
    await latest.getByText("Successful", { exact: true }).waitFor({ timeout: 6500 });
    assert.doesNotMatch(await latest.innerText(), /timed out|Last successful check|Open alert/);
    assert.match(await history.locator("li").first().innerText(), /Failed.*timed out/s);
    await history.getByLabel("Next page").click();
    assert.equal(await history.locator("li").count(), 5);
    await edit();
    await expandSettings("Authentication and routing");
    await choose("Credential", "Partner key");
    await choose("Send as", "Custom header");
    await fill("Header name", "X-Key");
    await save();
    await close();
    await row("Partner threat list");
    await edit();
    await expandSettings("Authentication and routing");
    assert.equal(await field("Header name").inputValue(), "X-Key");
    await nav("Bundles");
    await row("Common blocks");
    assert.doesNotMatch(await panel.innerText(), /Source feeds|Source versions|Gateway delivery/);
    assert.equal(await panel.locator(".subscription").count(), 0);
    await followLink("Suricata downloads");
    const rulesUrl = at(".suricata-download.subscription code");
    assert.match(await rulesUrl.innerText(), /\/lists\/block-common\.rules$/);
    await field("Bundle").click();
    const options = page.getByRole("option");
    await options.first().waitFor();
    assert.deepEqual((await options.allTextContents()).sort(), [
      "Common IDS rules · IDS",
      "Common blocks · Block",
    ]);
    await page.getByRole("option", { name: "Common IDS rules · IDS" }).click();
    assert.match(await rulesUrl.innerText(), /\/lists\/ids-common\.rules$/);
    await nav("Bundles");
    await row("Common blocks");
    await expandSettings("Check a name");
    await fill("Domain name", "ads.example.net");
    await btn("Check");
    assert.match(await at(".check-result").innerText(), /Blocked.*Matched HaGeZi Light/s);
    assert.equal(await field("Check in").count(), 0);
    await fill("Domain name", "malware.example");
    await btn("Check");
    assert.match(await at(".check-result").innerText(), /Blocked.*Matched Local IDS rules/s);
    // This name matches a different bundle in the Kids profile.
    await fill("Domain name", "videos.example.tv");
    await btn("Check");
    assert.match(await at(".check-result").innerText(), /No match.*this bundle/);
    await btn("Build now");
    await panel.getByText("Building", { exact: true }).waitFor();
    assert.match(await panel.innerText(), /Last built/);
    await panel.getByText("Built", { exact: true }).waitFor({ timeout: 9000 });
    await edit();
    await panel.locator('.multi-choice[data-label="Source feeds"] .show-tags').click();
    assert.match(await panel.innerText(), /hosts\/light/);
    await expandSettings("Advanced");
    assert.equal(await field("Description").count(), 0);
    await choose("Storage", "Disk");
    await save();
    await close();
    await row("Common blocks");
    await edit();
    await expandSettings("Advanced");
    assert.equal(await field("Storage").innerText(), "Disk");
    await choose("Source feed", "Manual feed · Security Local IDS rules");
    const types = panel.locator('.multi-choice[data-label="Rule types"]');
    assert.match(await types.innerText(), /DNS.*IP/s);
    assert.doesNotMatch(await types.innerText(), /Browser/);
    assert.match(await panel.innerText(), /Suricata .*published in a separate file/);
    await multi("Rule types", "IP");
    await save();
    await panel.getByRole("tab", { name: "Overview", exact: true }).click();
    await followLink("Suricata downloads");
    assert.match(await rulesUrl.innerText(), /\/lists\/block-common\.rules$/);
    await nav("Bundles");
    await row("Common IDS rules");
    await followLink("Suricata downloads");
    assert.match(await rulesUrl.innerText(), /\/lists\/ids-common\.rules$/);
    await nav("Bundles");
    await row("Common IDS rules");
    assert.doesNotMatch(await panel.innerText(), /Check a name|Gateway delivery|Source versions/);
    await edit();
    assert.doesNotMatch(await panel.innerText(), /Advanced|Description/);
    assert.match(await panel.innerText(), /feed’s rule handling determines which Suricata signatures/);
    await nav("Feeds");
    await create("feed", "Provider IDS rules");
    await choose("Source", "HaGeZi");
    await fill("Repository file", "rules/test.rules");
    await choose("Format", "Suricata IDS");
    await save("Create feed", /^hagezi-rules-test$/);
    await nav("Feed providers");
    await row("HaGeZi");
    await panel.getByRole("tab", { name: "Files" }).click();
    await fill("Search files", "test.rules");
    await field("Select rules/test.rules").check();
    await btn("File actions (1 selected)");
    await choose("Target bundle", "Common IDS rules");
    await btn("Add to bundle");
    assert.match(await panel.innerText(), /In use/);
    await nav("LAN CA");
    const fingerprint = at(".subscription code");
    const before = await fingerprint.innerText();
    await fill("Permitted zones", "invalid");
    assert.ok(await page.getByRole("button", { name: "Review changes" }).isDisabled());
    await fill("Permitted zones", "home.arpa, lab.example");
    await btn("Review changes");
    await btn("Replace root");
    assert.notEqual(await fingerprint.innerText(), before);
    page.once("dialog", (dialog) => dialog.dismiss());
    await at(".manage-nav").getByRole("link", { name: "Backup and recovery" }).click();
    assert.match(page.url(), /#lan-ca$/);
    const download = async (label) => {
      const [file] = await Promise.all([page.waitForEvent("download"), btn(label)]);
      return readFile(await file.path(), "utf8");
    };
    assert.match(await download("Download PEM"), /BEGIN CERTIFICATE/);
    page.once("dialog", (dialog) => dialog.dismiss());
    await at(".manage-nav").getByRole("link", { name: "Backup and recovery" }).click();
    assert.match(page.url(), /#lan-ca$/);
    await btn("I have the root file");
    await nav("Backup and recovery");
    assert.equal(JSON.parse(await download("Download sample")).preview, true);
    await btn("Docker");
    assert.match(await at(".admin-page pre").first().innerText(), /docker run/);
    for (const label of ["Backup and recovery", "LAN CA"]) {
      await page.setViewportSize({ width: 340, height: 640 });
      assert.ok(await at(".admin-page").evaluate((el) => el.scrollWidth <= el.clientWidth), label);
      await page.setViewportSize({ width: 1366, height: 800 });
      if (label === "Backup and recovery") await nav("LAN CA");
    }
    await page.reload();
    console.log("Provider files, bundle builds, LAN CA and backup passed");
  }
  await nav("Browser integration");
  assert.deepEqual(await at(".browser-integration h2").allInnerTexts(), ["Picket extension", "Browser lists"]);
  assert.equal(await at(".extension-build details[open]").count(), 0);
  const subscriptions = at(".subscription:not(.extension-address) code");
  const base = "https://picket.home.arpa:8444/lists/profiles/";
  assert.equal(await at(".grid,.inspector").count(), 0);
  assert.deepEqual(await subscriptions.allTextContents(), [base + "default.txt"]);
  assert.equal(await field("Profile").locator(".profile").innerText(), "Default");
  await choose("Profile", "Kids");
  await page.evaluate(() => {
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: async (text) => (window.copiedURL = text) },
    });
  });
  for (const [name, file] of [
    ["DNS-pruned", "kids.txt"],
    ["Full", "kids-all.txt"],
  ]) {
    await btn(name);
    assert.deepEqual(await subscriptions.allTextContents(), [base + file]);
    await btn("Copy subscription URL");
    assert.equal(await page.evaluate(() => window.copiedURL), base + file);
  }
  for (const name of ["Brave", "Firefox"]) {
    const build = at(".extension-build").filter({ hasText: name });
    if (!(await build.locator("a").count())) {
      assert.match(await build.innerText(), /Build unavailable/);
      continue;
    }
    await build.locator("summary").click();
    const ready = page.waitForEvent("download");
    await build.locator("a").click();
    const file = await ready;
    assert.ok(file.suggestedFilename().endsWith(name === "Brave" ? "-brave.zip" : "-firefox.xpi"));
    const hash = createHash("sha256")
      .update(await readFile(await file.path()))
      .digest("hex");
    assert.equal(hash, await build.locator("code").innerText());
  }
  await nav("IDS integration");
  await choose("Bundle", "Common blocks · Block");
  await btn("Copy Suricata rules URL");
  assert.equal(await page.evaluate(() => window.copiedURL), "https://picket.home.arpa:8444/lists/block-common.rules");
  const feedback = at(".suricata-download.subscription").getByRole("status");
  assert.equal(await feedback.innerText(), "Copied");
  await page.evaluate(() => {
    navigator.clipboard.writeText = async () => { throw new Error("Permission denied"); };
  });
  await btn("Copy Suricata rules URL");
  assert.match(await feedback.innerText(), /select the text instead/);
  await page.evaluate(() => delete navigator.clipboard);
  await nav("Profiles");
  await row("Default");
  assert.doesNotMatch(await panel.innerText(), /Browser lists/);
  const result = panel.locator(".check-result");
  const check = async (name, pattern) => {
    await fill("Domain name", name);
    assert.equal(await result.innerText(), "");
    await field("Domain name").press("Enter");
    assert.match(await result.innerText(), pattern);
  };
  await check("malware.example", /Blocked.*Local IDS rules in Common blocks/s);
  await check("ADS.example.NET.", /Blocked.*HaGeZi Light in Common blocks/s);
  await check("https://example.net", /Invalid name/);
  await check("192.0.2.1", /Invalid name/);
  // An exception in Manual block lifts nothing of another feed.
  await check("cdn.tracker.example.com", /Blocked.*HaGeZi Light in Common blocks/s);
  await check("chat.example.social", /Allowed.*only monitors/s);
  await check("videos.example.tv", /Allowed.*No blocking rule/s);
  await row("Kids");
  assert.equal(await field("Domain name").inputValue(), "");
  assert.equal(await result.innerText(), "");
  await check("videos.example.tv", /Blocked.*Video sites/s);
  await check("learn.videos.example.tv", /Allowed.*Manual allow/s);
  await check("search.example.com", /Rewritten.*Video sites/s);
  await close();
  await nav("Feeds");
  const records = () => page.getByRole("tab", { name: "Records", exact: true }).click();
  await create("feed", "Paged records");
  await fill("One rule per line", Array.from({ length: 52 }, (_, i) => "||item-" + i + ".example^").join("\n"));
  await save("Create feed");
  await records();
  const pager = panel.locator(".feed-records .list-foot");
  const fitsCell = await panel
    .locator(".records .icon")
    .first()
    .evaluate((button) => {
      const cell = button.parentElement;
      const style = getComputedStyle(cell);
      return button.offsetWidth + Number.parseFloat(style.paddingLeft) + Number.parseFloat(style.paddingRight) <= cell.clientWidth;
    });
  assert.ok(fitsCell, "The record edit button must fit without a trailing ellipsis");
  await pager.getByLabel("Next page").click();
  await btn("Edit ||item-51.example^");
  await fill("Rule", "||changed.example^");
  await edit();
  await records();
  assert.equal(await field("Rule").inputValue(), "||changed.example^");
  await pager.getByLabel("Previous page").click();
  await save();
  await fill("Search records", "changed");
  assert.match(await pager.innerText(), /1 matching record/);
  await field("Select this page").check();
  await fill("Search records", "item-2.example");
  assert.equal(await field("Select this page").isChecked(), false);
  await field("Select this page").check();
  await fill("Search records", "");
  assert.equal(await field("Select this page").evaluate((el) => el.indeterminate), true);
  await pager.getByLabel("Next page").click();
  assert.equal(await field("Select ||changed.example^").isChecked(), true);
  await btn("Clear selection");
  await fill("Search records", "changed");
  await field("Select this page").check();
  await btn("Remove 1");
  await btn("Cancel");
  assert.match(await pager.innerText(), /1 matching record/);
  await fill("Search records", "");
  for (const count of [50, 2]) {
    await field("Select this page").check();
    await btn("Remove " + count);
  }
  await save();
  assert.match(await panel.innerText(), /No records yet/);
  await btn("Add");
  await fill("Rule", "||new.example^");
  await save();
  assert.match(await pager.innerText(), /Showing 1 record/);
  await edit();
  await btn("Delete");
  await btn("Delete feed");
  await create("feed", "Study blocks");
  const draftUrl = page.url();
  const manage = at(".manage-nav");
  await btn("Manage");
  await manage.waitFor();
  const glyphs = await at("nav a.navlink > svg").evaluateAll((nodes) => nodes.map((svg) => svg.innerHTML));
  assert.equal(new Set(glyphs).size, glyphs.length, "Each resource has a distinct navigation icon");
  assert.equal(await manage.getByRole("link", { name: "History" }).count(), 0);
  await btn("Collapse Manage");
  const collapsed = await manage.boundingBox();
  await btn("Expand Manage");
  assert.ok((await manage.boundingBox()).width > collapsed.width);
  await btn("Manage");
  assert.equal(page.url(), draftUrl);
  assert.equal(await field("Name").inputValue(), "Study blocks");
  assert.equal(await field("Feed ID").count(), 0);
  await fill("One rule per line", "||example.org^\n||ads.example.org^");
  await choose("Category", "Security");
  await save("Create feed");
  const feedId = currentId();
  assert.match(await panel.innerText(), /2 active records/);
  const download = async (button) => {
    const ready = page.waitForEvent("download");
    await btn(button);
    const file = await ready;
    return {
      name: file.suggestedFilename(),
      buffer: await readFile(await file.path()),
      mimeType: button === "JSON" ? "application/json" : "text/plain",
    };
  };
  const upload = async (file) => {
    await btn("File");
    await panel.locator("input[type=file]").setInputFiles(file);
    await panel.getByText(file.name, { exact: true }).waitFor();
    await panel.getByText("Reading file…").waitFor({ state: "hidden" });
  };
  assert.equal(await panel.getByRole("button", { name: "Export", exact: true }).count(), 0);
  await edit();
  assert.doesNotMatch(await panel.innerText(), /Check against|Safety checks/);
  await btn("Export");
  const json = await download("JSON");
  assert.equal(json.name, "study-blocks.json");
  assert.equal(JSON.parse(json.buffer).feed.id, feedId);
  assert.deepEqual(
    JSON.parse(json.buffer).entries.map((e) => e.raw),
    ["||example.org^", "||ads.example.org^"],
  );
  const list = await download("List file");
  assert.match(list.buffer.toString(), /picket-feed-export: 1/);
  await btn("Import");
  await fill("One rule per line", "||example.org^\n||more.example.org^\n||more.example.org^");
  await save("Merge rules");
  assert.match(await panel.innerText(), /3 active/);
  await btn("Import");
  await choose("Mode", "Replace");
  await fill("One rule per line", "||test.org^\nbad sample");
  await btn("Replace rules");
  assert.match(await at(".inline-footer [role=alert]").innerText(), /line 2/);
  assert.match(await panel.innerText(), /3 active/);
  await upload(json);
  await save("Replace rules");
  assert.match(await panel.innerText(), /2 active/);
  await btn("Import");
  await upload(list);
  await save("Merge rules");
  assert.match(await panel.innerText(), /2 active/);
  await row("HaGeZi Light");
  await btn("Export");
  assert.match(await panel.innerText(), /Sample only/);
  await btn("Import");
  assert.equal(await field("Mode").count(), 0);
  await fill("Picket export", "||test.org^");
  await btn("Merge rules");
  assert.match(await at(".inline-footer [role=alert]").innerText(), /require a Picket export/);
  await upload(list);
  await save("Merge rules");
  assert.match(await panel.innerText(), /184,002 active/);
  await row("Study blocks");
  await fill("Name", "School blocks");
  await save();
  assert.equal(currentId(), feedId);
  await close();
  await findById(feedId, /School blocks/);
  await nav("Bundles");
  await create("bundle", "Study bundle");
  await multi("Source feeds", "School blocks");
  await fill("Name", "common blocks");
  await btn("Create bundle");
  assert.match(await at(".inline-footer [role=alert]").innerText(), /already exists/);
  await fill("Name", "Study bundle");
  await save("Create bundle");
  await nav("Bundles");
  await row("Study bundle");
  await edit();
  assert.match(await panel.innerText(), /School blocks/);
  await expandSettings("Advanced");
  await fill("Memory cap (MiB)", "12");
  assert.ok(await panel.getByRole("button", { name: "Duplicate bundle" }).isDisabled());
  await save();
  await followLink("Duplicate bundle");
  assert.equal(await field("Name").inputValue(), "Study bundle copy");
  assert.equal(await field("Memory cap (MiB)").inputValue(), "12");
  assert.match(await panel.innerText(), /School blocks/);
  await btn("Cancel");
  await nav("Feeds");
  await row("School blocks");
  await edit();
  assert.equal(await page.getByRole("button", { name: "Delete", exact: true }).getAttribute("aria-disabled"), "true");
  console.log("Feed and bundle creation, manual entries, edit and dependencies passed");
  await nav("Upstreams");
  await create("upstream", "Office resolver");
  await field("DNS provider").click();
  await page.getByRole("combobox", { name: "Search DNS providers" }).fill("lan");
  await page.getByRole("option", { name: "+ Add “lan”" }).click();
  await choose("Protocol", "UDP");
  assert.equal(await field("Port").inputValue(), "53");
  await fill("IP address", "192.168.1.53");
  await save("Create upstream");
  await nav("Upstream groups");
  await create("upstream group", "Office DNS");
  await multi("Upstreams", "Office resolver");
  await save("Create upstream group");
  await nav("Forward zones");
  await create("forward zone", "Private names");
  await fill("Domain", "office.example");
  await choose("Upstream group", "Office DNS");
  await save("Create forward zone");
  await nav("Proxies");
  await create("proxy", "Check proxy");
  await fill("IP address and port", "192.0.2.9:443");
  await save("Create proxy");
  await nav("Lookup providers");
  const scopeField = (label) => panel.locator('.multi-choice[data-label="' + label + '"]');
  const defaultSkip = async () => {
    await expandSettings("Lookup scope");
    assert.deepEqual(await scopeField("Skip names in").locator(".tag-text").allTextContents(), [
      "Lookup exclusions",
      "Common allows",
    ]);
  };
  await create("lookup provider", "HTTP reputation");
  assert.equal(await field("ID").count(), 0);
  await defaultSkip();
  await choose("Preset", "Quad9");
  await choose("Module", "http_json");
  assert.equal(await field("Preset").count(), 0);
  assert.equal(await field("Upstream group").count(), 0);
  await defaultSkip();
  await fill("HTTPS URL", "https://lookup.example/check/{domain}");
  await choose("HTTP method", "POST");
  await fill("Verdict path", "$.risk_score");
  await btn("Create lookup provider");
  assert.match(await at(".inline-footer [role=alert]").innerText(), /Block if/);
  await fill("Block if (optional)", ">= 7");
  await multi("Only check names in", "Study bundle");
  await multi("Query types", "MX");
  assert.match(await scopeField("Query types").innerText(), /MX/);
  assert.equal(await scopeField("Query types").locator(".show-tags").count(), 0);
  await multi("Skip names in", "Lookup exclusions");
  await expandSettings("Authentication and routing");
  await choose("Credential", "Partner key");
  assert.equal(await field("Send as").innerText(), "Bearer token");
  await choose("Send as", "Custom header");
  await fill("Header name", "Host");
  await btn("Create lookup provider");
  assert.match(await panel.innerText(), /valid HTTP header/);
  await fill("Header name", "X-API-Key");
  await field("Resolve host through").click();
  assert.ok(await page.getByRole("option", { name: /Office DNS.*Requires DoH or DoT/ }).isDisabled());
  await page.getByRole("option", { name: "Quad9", exact: true }).click();
  await expandSettings("Advanced");
  await fill("Request timeout (ms)", "2300");
  await save("Create lookup provider");
  const httpId = currentId();
  await close();
  await findById(httpId.replaceAll("-", "").toUpperCase(), /HTTP reputation/);
  await edit();
  assert.doesNotMatch(await panel.innerText(), /\bID\b/);
  assert.equal(await field("Module").count(), 0);
  assert.match(await panel.innerText(), /http_json/);
  assert.equal(await field("HTTP method").innerText(), "POST");
  await expandSettings("Authentication and routing");
  assert.equal(await field("Credential").innerText(), "Partner key");
  assert.equal(await field("Header name").inputValue(), "X-API-Key");
  assert.equal(await field("Resolve host through").innerText(), "Quad9");
  await choose("Proxy", "Check proxy");
  assert.equal(await field("Resolve host through").count(), 0);
  assert.match(await panel.innerText(), /proxy resolves/);
  await expandSettings("Advanced");
  assert.equal(await field("Request timeout (ms)").inputValue(), "2300");
  await expandSettings("Lookup scope");
  assert.match(await scopeField("Only check names in").innerText(), /Study bundle/);
  assert.doesNotMatch(await scopeField("Skip names in").innerText(), /Lookup exclusions/);
  await btn("Reset Skip names in to default");
  await defaultSkip();
  await save();
  await nav("Secrets");
  await row("Partner key");
  assert.match(await panel.innerText(), /HTTP reputation/);
  await nav("Bundles");
  await row("Study bundle");
  assert.match(await panel.innerText(), /HTTP reputation/);
  await edit();
  assert.equal(await panel.getByRole("button", { name: "Delete", exact: true }).getAttribute("aria-disabled"), "true");
  await nav("Lookup providers");
  await row("HTTP reputation");
  await edit();
  await defaultSkip();
  await btn("Delete");
  await btn("Delete lookup provider");
  await nav("Proxies");
  await row("Check proxy");
  await edit();
  await btn("Delete");
  await btn("Delete proxy");
  await nav("Lookup providers");
  await create("lookup provider", "Local reputation");
  await defaultSkip();
  await choose("Upstream group", "Office DNS");
  await expandSettings("Verdict rules");
  await btn("Add rule");
  assert.equal(await field("Rule ID").count(), 0);
  assert.equal(await panel.getByLabel(/Score/).count(), 0);
  await btn("Create lookup provider");
  assert.match(await panel.innerText(), /Add a condition/);
  await choose("Add condition", "Extended DNS error");
  await fill("Extended DNS error", "15, 16");
  await choose("Add condition", "Authority SOA");
  await choose("Authority SOA", "Absent");
  await expandSettings("Self-test");
  await fill("Self-test name (optional)", "test.example");
  await choose("Expected verdict", "clean");
  assert.equal(await field("Schedule (UTC)").innerText(), "Every hour");
  await choose("Schedule (UTC)", "Weekly");
  await choose("Run on", "Wednesday");
  await fill("Run at (UTC)", "13:35");
  assert.match(await panel.locator(".schedule").getByRole("status").innerText(), /13:35.*13:35 UTC/);
  await choose("Schedule (UTC)", "Custom cron");
  assert.equal(await field("Cron expression").inputValue(), "35 13 * * 3");
  await fill("Cron expression", "75 * * * *");
  await btn("Create lookup provider");
  assert.match(await at(".inline-footer [role=alert]").innerText(), /schedule/);
  await fill("Cron expression", "35 13 * * 3");
  await save("Create lookup provider");
  assert.match(await panel.innerText(), /No lookups recorded/);
  await btn("Test now");
  assert.match(await panel.innerText(), /Failed.*test.example/s);
  await edit();
  assert.match(await panel.innerText(), /Office DNS/);
  await expandSettings("Self-test");
  assert.equal(await field("Schedule (UTC)").innerText(), "Weekly");
  assert.equal(await field("Run on").innerText(), "Wednesday");
  assert.equal(await field("Run at (UTC)").inputValue(), "13:35");
  await expandSettings("Verdict rules");
  await panel.locator(".rule-toggle").first().click();
  assert.equal(await field("Extended DNS error").inputValue(), "15, 16");
  assert.equal(await field("Authority SOA").innerText(), "Absent");
  const ruleId = (await panel.locator(".rule-edit").getAttribute("id")).slice(5);
  assert.match(ruleId, /^[a-f0-9]{32}$/);
  await close();
  await findById(ruleId, /Local reputation.*Verdict rule 1/s);
  await panel.locator(".name-card").getByLabel("Name", { exact: true }).waitFor();
  await nav("Profiles");
  await create("profile", "Office policy");
  assert.equal(await field("DNS name").inputValue(), "office-policy");
  await fill("DNS name", "staff-all");
  await choose("Upstream group", "Office DNS");
  // It starts with the common bundles.
  await multi("Block bundles", "Common blocks");
  await multi("Block bundles", "Study bundle");
  await expandSettings("Routing and lookups");
  await multi("Forward zones", "Private names");
  await multi("After answering", "Local reputation");
  await multi("After answering", "Quad9");
  await btn("Move Quad9 up");
  await expandSettings("Blocked queries");
  assert.equal(await field("Temporary allows").getAttribute("aria-checked"), "false");
  await field("Temporary allows").click();
  await choose("Block response", "Custom address");
  await btn("Create profile");
  assert.match(await panel.locator("[role=alert]").innerText(), /IPv4 address/);
  await fill("IPv4 address (optional)", "192.0.2.1");
  await fill("IPv6 address (optional)", "2001:db8::1");
  await fill("Blocked reply lifetime (seconds)", "90");
  await expandSettings("DNS answers");
  await fill("Minimum (seconds)", "301");
  await btn("Create profile");
  assert.match(await panel.locator("[role=alert]").innerText(), /longest lifetime/);
  await fill("Maximum (seconds)", "450");
  await choose("Answer checks", "Check every answer");
  await choose("Private reverse lookups", "Send to the upstream group");
  await expandSettings("Traffic alerts");
  await multi("Feed categories", "Privacy");
  await multi("Alert providers", "Local reputation");
  await save("Create profile");
  assert.equal(currentId(), "staff-all-2");
  await check("printer.office.example", /Forwarded.*office.example/s);
  await check("ads.example.org", /Blocked.*School blocks in Study bundle/s);
  await edit();
  assert.equal(await field("DNS name").inputValue(), "staff-all");
  await expandSettings("Routing and lookups");
  assert.deepEqual(await panel.locator(".provider-order span").allTextContents(), ["1. Quad9", "2. Local reputation"]);
  await expandSettings("Blocked queries");
  assert.equal(await field("Temporary allows").getAttribute("aria-checked"), "true");
  assert.equal(await field("IPv6 address (optional)").inputValue(), "2001:db8::1");
  await expandSettings("DNS answers");
  assert.equal(await field("Minimum (seconds)").inputValue(), "301");
  assert.equal(await field("Maximum (seconds)").inputValue(), "450");
  await expandSettings("Traffic alerts");
  for (const text of ["Privacy", "Check every answer", "Local reputation", "Private names", "Office DNS", "Study bundle"])
    assert.ok((await panel.innerText()).includes(text), text);
  await followLink("Duplicate profile");
  assert.equal(await field("Name").inputValue(), "Office policy copy");
  assert.equal(await field("DNS name").inputValue(), "office-policy-copy");
  await expandSettings("Blocked queries");
  assert.equal(await field("IPv4 address (optional)").inputValue(), "192.0.2.1");
  await btn("Reset Block response to default");
  await btn("Reset Temporary allows to default");
  await save("Create profile");
  await edit();
  await expandSettings("Blocked queries");
  assert.equal(await field("Temporary allows").getAttribute("aria-checked"), "false");
  assert.equal(await field("Block response").innerText(), "Null address");
  await expandSettings("DNS answers");
  assert.equal(await field("Maximum (seconds)").inputValue(), "450");
  await btn("Delete");
  await btn("Delete profile");
  await nav("Browser integration");
  await choose("Profile", "Office policy");
  assert.equal(await subscriptions.count(), 0);
  assert.match(await at(".browser-integration").innerText(), /no browser rules/);
  await nav("Lookup providers");
  await row("Local reputation");
  assert.match(await panel.innerText(), /Office policy/);
  await edit();
  assert.equal(await page.getByRole("button", { name: "Delete", exact: true }).getAttribute("aria-disabled"), "true");
  console.log("Upstream, group, forward zone, lookup and profile links passed");
  for (const [section, kind, name, values] of [
    ["Feed providers", "feed provider", "Local lists", { "Download URL": "https://example.org/records.txt" }],
    ["Trust stores", "trust store", "Public roots", {}],
    ["Proxies", "proxy", "Office proxy", { "IP address and port": "192.0.2.9:443" }],
    ["Secrets", "secret", "Preview key", { "Secret value": "example-only" }],
    [
      "SQS queues",
      "SQS queue",
      "Office events",
      { "Access key ID": "EXAMPLEOFFICEKEY01", "Queue URL": "https://sqs.eu-west-1.amazonaws.com/123456789012/office" },
    ],
  ]) {
    await nav(section);
    await create(kind, name);
    if (section === "Secrets") {
      assert.equal(await field("ID").count(), 0);
    }
    for (const [label, value] of Object.entries(values)) await fill(label, value);
    if (section === "SQS queues") await choose("Secret access key", "Edited Preview key");
    await save("Create " + kind);
    await edit();
    if (section === "Secrets") {
      assert.equal(await panel.getByText("ID", { exact: true }).count(), 0);
      assert.equal(await field("Secret value").inputValue(), "");
    }
    await fill("Name", "Edited " + name);
    if (section === "Secrets") await fill("Secret value", "rotation-example");
    await save();
    await close();
    await row("Edited " + name);
    if (section === "Secrets") {
      await edit();
      assert.equal(await field("Secret value").inputValue(), "");
    }
  }
  await close();
  await nav("Settings");
  assert.equal(await at(".grid,.inspector,.system-settings nav").count(), 0);
  assert.equal(await at("nav:visible").count(), 2);
  assert.equal(await field("Configuration history (days)").count(), 0);
  assert.equal(await at(".system-settings .page-heading").getByRole("button", { name: "1 override" }).count(), 1);
  assert.equal(await field("Long-term storage (days)").inputValue(), "60");
  await fill("Short-term storage (days)", "7");
  await fill("Feeds per provider", "60");
  await field("Enable DNSSEC audit").click();
  await save();
  await nav("Settings");
  assert.equal(await field("Short-term storage (days)").inputValue(), "7");
  assert.equal(await field("Feeds per provider").inputValue(), "60");
  assert.equal(await field("Enable DNSSEC audit").getAttribute("aria-checked"), "false");
  await btn("3 overrides");
  assert.equal(await at(".inherited-field").count(), 3);
  assert.equal(await page.getByRole("group", { name: "Short-term storage (days) · Overridden", exact: true }).count(), 1);
  await btn("Reset Short-term storage (days) to default");
  await save();
  await btn("2 overrides");
  assert.equal(await page.getByRole("group", { name: "Short-term storage (days) · Picket default", exact: true }).count(), 1);
  assert.equal(await field("Short-term storage (days)").inputValue(), "3");
  await nav("Client Devices");
  await btn("Filter");
  await btn("Kids");
  await page.keyboard.press("Escape");
  assert.equal(await at(".grid tbody tr").filter({ hasText: "Living room TV" }).count(), 1);
  assert.equal(await at(".grid tbody tr").filter({ hasText: "Weather station" }).count(), 0);
  await btn("Clear profile filter");
  await row("Family laptop");
  await at(".access-source summary").click();
  assert.deepEqual(await at(".access-source code").allTextContents(), ["Picket:Default:kids", "Picket:Default:guests"]);
  await row("Living room TV");
  assert.deepEqual(await at(".access-source code").allTextContents(), ["Picket:Allow:kids"]);
  await close();
  await btn("Filter");
  await btn("Access");
  await btn("Temporary allows");
  await page.keyboard.press("Escape");
  assert.equal(await at(".grid tbody tr").count(), 4);
  await row("Office workstation");
  assert.equal(await at(".client-allow").count(), 2);
  await row("Family tablet");
  assert.equal(await at(".client-allow").count(), 1);
  await btn("Revoke");
  await btn("Revoke access");
  assert.match(await panel.innerText(), /Revocation pending/);
  await at(".client-allow .text-link").click();
  await at(".grid.queries tbody a").first().waitFor();
  let explained = false;
  for (const r of await at(".grid.queries tbody tr").filter({ hasText: "Allowed" }).all()) {
    await r.locator("a").first().click();
    if ((await panel.innerText()).includes("Temporary allow")) {
      explained = true;
      break;
    }
  }
  assert.ok(explained, "The recorded decision survives revocation");
  await page.getByRole("link", { name: "Queries", exact: true }).first().click();
  await at(".decisions button").filter({ hasText: "blocked" }).click();
  const blocked = at(".queries tbody tr")
    .filter({ hasText: "Family tablet" })
    .filter({ hasText: "telemetry.vendor.example" })
    .first();
  await blocked.locator("a").first().click();
  await btn("Allow temporarily");
  await choose("Duration", "72 hours");
  await at(".action-panel").getByRole("button", { name: "Allow for 72 hours" }).click();
  assert.match(await panel.innerText(), /Temporarily allowed/);
  assert.match(await blocked.innerText(), /Blocked/);
  await nav("Client Devices");
  await row("Family tablet");
  await at(".client-allow")
    .filter({ hasText: "telemetry.vendor.example" })
    .getByRole("button", { name: "Revoke", exact: true })
    .click();
  await btn("Revoke access");
  assert.match(await panel.innerText(), /Revocation pending/);
  await nav("Profiles");
  await row("Kids");
  await edit();
  await expandSettings("Blocked queries");
  await field("Temporary allows").click();
  await save();
  await nav("Client Devices");
  await row("Family tablet");
  assert.equal(await at(".client-allow").filter({ hasText: "telemetry.vendor.example" }).count(), 0);
  await page.getByRole("link", { name: "Queries", exact: true }).first().click();
  await at(".decisions button").filter({ hasText: "blocked" }).click();
  await blocked.locator("a").first().click();
  assert.equal(await panel.getByRole("button", { name: "Allow temporarily" }).count(), 0);
  await nav("System status");
  assert.equal(await at(".grid,.inspector").count(), 0);
  assert.equal(await at(".system-status details[open]").count(), 0);
  for (const label of ["Memory", "Cabin", "Background jobs", "Disk capacity"]) {
    const detail = at(".system-status details").filter({ hasText: label });
    await detail.locator("summary").click();
    await detail.locator(".diagnostics").waitFor();
    assert.equal(await at(".system-status details[open]").count(), 1);
    if (label === "Background jobs") {
      await detail.locator(".bars").press("Home");
      assert.match(await detail.locator(".chart-tip").innerText(), /Active jobs\s+\d+/);
      assert.match(await detail.innerText(), /Peak · \d+ active/);
    }
    if (label === "Cabin") {
      await detail.locator(".bars").press("Home");
      assert.match(await detail.locator(".chart-tip").innerText(), / – .*Records lost/s);
    }
  }
  for (const name of ["Safety checks", "DNSSEC audit"])
    assert.equal(await manage.getByRole("link", { name, exact: true }).count(), 0);
  const alerts = () =>
    page
      .getByRole("link", { name: /^Alerts, / })
      .first()
      .click();
  await alerts();
  assert.doesNotMatch(await at(".grid").innerText(), /HaGeZi Light lists names/);
  await row("adblock/fake.txt lists names");
  assert.match(await panel.innerText(), /no current impact on DNS traffic/);
  await panel.getByText("Common warninglist", { exact: true }).click();
  assert.match(await panel.innerText(), /Feeds checked against this bundle/);
  assert.match(await panel.innerText(), /HaGeZi Threat Intelligence Feeds/);
  await followLink("Safety settings");
  await multi("Privacy reference bundles", "Common warninglist");
  await save();
  await alerts();
  await row("HaGeZi Light lists names");
  assert.match(await panel.innerText(), /Block rule/);
  assert.match(await panel.innerText(), /Also listed in/);
  assert.match(await panel.innerText(), /time\.apple\.com/);
  assert.match(await panel.innerText(), /ocsp\.digicert\.com/);
  await nav("Settings");
  await btn("Reset Privacy to default");
  await save();
  await alerts();
  assert.doesNotMatch(await at(".grid").innerText(), /HaGeZi Light lists names/);
  assert.doesNotMatch(await at(".grid").innerText(), /Common allows overrides blocks of bundle Common blocks/);
  assert.match(await at(".grid").innerText(), /HaGeZi Threat Intelligence Feeds lists names/);
  // An allow-only feed is exempt. Adding a blocking use restores checks.
  for (const [bundle, outcome] of [
    ["Common allows", "excluded"],
    ["Common blocks", "Block rule"],
    ["Common allows", "Block rule"],
    ["Common blocks", "Unassigned feed"],
  ]) {
    await nav("Bundles");
    await row(bundle);
    await edit();
    await multi("Source feeds", "adblock/fake.txt");
    await save();
    await alerts();
    if (outcome === "excluded") assert.doesNotMatch(await at(".grid").innerText(), /adblock\/fake\.txt lists names/);
    else {
      await row("adblock/fake.txt lists names");
      await panel.getByText(outcome, { exact: true }).waitFor();
    }
  }
  await row("DNSSEC validation failed for dnssec-failed.example");
  await panel.locator(".quick-actions").getByRole("link", { name: "Search queries" }).click();
  await row("www.dnssec-failed.example");
  assert.match(await panel.innerText(), /Latest DNSSEC check/);
  assert.match(await panel.innerText(), /the A records' signature expired/);
  await followLink("Open alert");
  assert.match(await panel.innerText(), /DNSSEC validation failed for dnssec-failed\.example/);
  console.log("Provider, trust, connection, retention, revocation, safety and DNSSEC checks passed");
  await nav("Feed providers");
  await row("OISD big");
  await edit();
  assert.equal(await field("Cron expression").inputValue(), "17 */6 * * *");
  await choose("Schedule", "Daily");
  await fill("Run at (UTC)", "08:05");
  await save();
  await close();
  await row("OISD big");
  await edit();
  assert.equal(await field("Schedule").innerText(), "Daily");
  assert.equal(await field("Run at (UTC)").inputValue(), "08:05");
  await choose("Schedule", "SQS");
  assert.equal(await field("Run at (UTC)").count(), 0);
  await btn("Cancel");
  await close();
  await row("Emerging Threats Open");
  await edit();
  const preset = field("Preset");
  const version = panel.locator(".inherited-field").filter({ hasText: "Suricata version" }).first();
  assert.ok(
    await version.evaluate(
      (el) =>
        Math.abs(
          el.querySelector(".field-source").getBoundingClientRect().right -
            el.querySelector("input").getBoundingClientRect().right,
        ) < 1,
    ),
  );
  for (const width of [320, 728, 1366]) {
    await page.setViewportSize({ width, height: 800 });
    const sourceBox = await field("Source").boundingBox();
    const presetBox = await preset.boundingBox();
    assert.equal(sourceBox.x, presetBox.x);
    assert.equal(sourceBox.width, presetBox.width);
    assert.ok(sourceBox.y + sourceBox.height < presetBox.y);
    const value = preset.locator(".choice-value");
    assert.match(await value.getAttribute("title"), /blocklist & IDS/);
    assert.ok(
      await value.evaluate((label) => {
        const trigger = label.closest(".choice");
        return (
          label.clientHeight < 25 &&
          trigger.scrollWidth <= trigger.clientWidth + 1 &&
          trigger.getBoundingClientRect().right <= trigger.closest(".field").getBoundingClientRect().right + 1
        );
      }),
    );
    await preset.click();
    await page
      .getByRole("option", { name: /blocklist & IDS/ })
      .first()
      .waitFor();
    assert.ok(await at(".choices").evaluate((menu) => menu.scrollWidth <= menu.clientWidth + 1));
    await page.keyboard.press("Escape");
    await at(".choices").waitFor({ state: "hidden" });
  }
  assert.equal(await field("Suricata version").inputValue(), "8.0.7");
  assert.match(await panel.innerText(), /Preset · Emerging Threats Open/);
  await fill("Suricata version", "7.0.3");
  await save();
  await close();
  await row("Emerging Threats Open");
  await edit();
  await followLink("Duplicate feed provider");
  assert.equal(await field("Name").inputValue(), "Emerging Threats Open copy");
  assert.match(await field("Preset").innerText(), /Emerging Threats Open/);
  await btn("1 override");
  assert.equal(await field("Suricata version").inputValue(), "7.0.3");
  await btn("Reset Suricata version to default");
  assert.doesNotMatch(await panel.innerText(), /No overrides/);
  assert.ok(await field("Suricata version").isVisible());
  assert.equal(await field("Suricata version").inputValue(), "8.0.7");
  await btn("Cancel");
  await btn("1 override");
  assert.equal(await panel.getByRole("button", { name: /Duplicate|Delete/ }).count(), 0);
  assert.equal(await field("Suricata version").inputValue(), "7.0.3");
  assert.equal(await field("Mirror base URL (optional)").count(), 0);
  await btn("Reset Suricata version to default");
  await btn("0 overrides");
  assert.equal(await field("Suricata version").inputValue(), "8.0.7");
  await save();
  await nav("Upstreams");
  await row("Quad9 DoT");
  await edit();
  await followLink("Duplicate upstream");
  assert.equal(await field("Preset").innerText(), "Quad9");
  assert.equal(await panel.locator(".override-filter").innerText(), "0 overrides");
  await choose("Preset", "Cloudflare");
  assert.equal(await field("IP address").inputValue(), "1.1.1.1");
  await btn("Cancel");
  assert.equal(await field("Preset").innerText(), "Quad9");
  await choose("Preset", "Cloudflare");
  assert.equal(await field("IP address").inputValue(), "1.1.1.1");
  await choose("Preset transport", "DoH");
  assert.equal(await field("Port").inputValue(), "443");
  await expandSettings("Connection details");
  await fill("Port", "444");
  await choose("Preset", "Quad9");
  assert.equal(await field("Port").inputValue(), "444");
  await btn("Reset Port to default");
  assert.equal(await field("Port").inputValue(), "853");
  const managed = "Cloudflare DoT 1.1.1.1";
  for (const [server, count] of [
    [managed, 4],
    ["Cloudflare DoT 1.0.0.1", 5],
  ]) {
    await nav("Upstreams");
    await row(server);
    await followLink("Edit Cloudflare group");
    if (count === 4) {
      await expandSettings("Advanced");
      const extras = "Servers outside the preset";
      assert.match(await scopeField(extras).innerText(), /None/);
      await multi(extras, "Quad9 DoT");
      assert.ok(await panel.getByRole("button", { name: "Duplicate upstream group" }).isDisabled());
      assert.match(await panel.innerText(), /These servers can also receive queries/);
      await btn("Cancel");
      assert.match(await scopeField(extras).innerText(), /None/);
      await multi("Preset servers", managed);
      await btn("1 override");
      await btn("Reset Preset servers to default");
      await btn("0 overrides");
      await multi("Preset servers", managed);
    } else await btn("Reset Preset servers to default");
    assert.ok((await panel.innerText()).includes(count + " of 5 included"));
    await save();
    await nav("Upstreams");
    assert.equal(await at(".grid").getByText(managed, { exact: true }).count(), count - 4);
  }
  await nav("Upstream groups");
  await row("Cloudflare");
  await edit();
  await expandSettings("Advanced");
  await field("Optimistic caching").click();
  await btn("Reset Optimistic caching to default");
  assert.equal(await at(".inline-footer").count(), 0);
  await followLink("Duplicate upstream group");
  assert.equal(await field("Name").inputValue(), "Cloudflare copy");
  assert.equal(await field("Preset").innerText(), "Cloudflare");
  assert.match(await panel.innerText(), /5 of 5 included/);
  await btn("Cancel");
  assert.equal(currentId(), "cloudflare");
  await followLink("Duplicate upstream group");
  await fill("Name", "Mixed DNS");
  await expandSettings("Advanced");
  await multi("Servers outside the preset", "Quad9 DoT");
  await multi("Preset servers", managed);
  await choose("Strategy", "Failover");
  await save("Create upstream group");
  const mixedId = currentId();
  assert.match(await panel.innerText(), /No linked records/);
  await edit();
  await followLink("Duplicate upstream group");
  assert.match(await panel.innerText(), /4 of 5 included/);
  assert.equal(await field("Strategy").innerText(), "Failover");
  await expandSettings("Advanced");
  assert.match(await scopeField("Servers outside the preset").innerText(), /Quad9 DoT/);
  await btn("Cancel");
  assert.equal(currentId(), mixedId);
  await nav("Upstreams");
  await row(/^Cloudflare DoT .+ · Mixed DNS$/);
  await followLink("Edit Mixed DNS group");
  assert.equal(currentId(), mixedId);
  await row("Cloudflare");
  assert.match(await panel.innerText(), /5 of 5 included/);
  assert.equal(await field("Strategy").innerText(), "Fastest");
  await expandSettings("Advanced");
  assert.match(await scopeField("Servers outside the preset").innerText(), /None/);
  await row("Mixed DNS");
  await btn("Delete");
  await btn("Delete upstream group");
  await nav("Lookup providers");
  assert.match(await at(".grid thead").innerText(), /Preset/);
  await row("Quad9");
  assert.match(
    await panel.innerText(),
    /Lookup activity.*lookups.*Avg. time.*ms.*Block verdicts.*Quick actions.*Recent queries.*Usage/s,
  );
  assert.equal(await panel.locator(".activity .bucket").count(), 24);
  assert.ok(Number(await panel.locator(".chart-total span").first().innerText()) > 0);
  const failedLookups = panel.locator(".lookup-figures .violet");
  await failedLookups.click();
  assert.match(await panel.locator(".chart-total").innerText(), /^\d+ of \d+ lookups$/);
  await failedLookups.click();
  assert.equal(await panel.locator('.lookup-figures [aria-pressed="true"]').count(), 3);
  const quad9Id = new URL(page.url()).hash.split("/")[1];
  assert.match(quad9Id, /^[a-f0-9-]{36}$/);
  await panel.getByText("View queries", { exact: true }).click();
  await page.getByText("Lookup provider · Quad9", { exact: true }).waitFor();
  assert.ok(await at(".grid tbody a").count());
  await findById(quad9Id, /Quad9/);
  await btn("Test now");
  assert.match(await panel.locator(".quick-actions + .section").innerText(), /Last test · Demo.*Passed.*isitblocked.org/s);
  await btn("Clear cache");
  await choose("Clear on", "Home gateway");
  await page.getByRole("dialog").getByRole("button", { name: "Clear cache", exact: true }).click();
  assert.match(await panel.innerText(), /Cache clear requested.*Home gateway/);
  await close();
  await row("Quad9");
  assert.match(await panel.locator(".quick-actions + .section").innerText(), /Last test · Demo.*Passed.*isitblocked.org/s);
  await edit();
  await expandSettings("Verdict rules");
  assert.equal(await panel.locator(".rule-toggle").count(), 4);
  await panel.getByRole("button", { name: /^Edit rule 1,/ }).click();
  await btn("Finish editing rule 1");
  assert.equal(await panel.locator(".rule-edit").count(), 0);
  await panel.getByRole("button", { name: /^Edit rule 1,/ }).click();
  const inheritedId = (await panel.locator(".rule-edit").getAttribute("id")).slice(5);
  await close();
  await findById(inheritedId, /Quad9.*Verdict rule 1/s);
  await expandSettings("Verdict rules");
  await btn("Move rule 2 up");
  assert.match(await panel.locator(".rule-toggle").first().innerText(), /EDE 16/);
  await save();
  await followLink("Duplicate lookup provider");
  assert.equal(await panel.locator(".panel-head").innerText(), "Duplicate lookup provider");
  assert.equal(await field("Preset").innerText(), "Quad9");
  await btn("1 override");
  assert.match(await panel.locator(".rule-toggle").first().innerText(), /EDE 16/);
  await btn("1 override");
  await save("Create lookup provider");
  assert.doesNotMatch(await panel.innerText(), /Cache clear requested|Cache cleared|Passed/);
  await edit();
  await expandSettings("Verdict rules");
  await panel.locator(".rule-toggle").nth(1).click();
  const copiedId = (await panel.locator(".rule-edit").getAttribute("id")).slice(5);
  assert.notEqual(copiedId, inheritedId);
  await btn("Reset Order and conditions to default");
  assert.match(await panel.locator(".rule-toggle").first().innerText(), /EDE 15/);
  await save();
  await btn("Delete");
  await btn("Delete lookup provider");
  await row("Quad9");
  await edit();
  await expandSettings("Verdict rules");
  assert.match(await panel.locator(".rule-toggle").first().innerText(), /EDE 16/);
  await btn("Reset Order and conditions to default");
  assert.match(await panel.locator(".rule-toggle").first().innerText(), /EDE 15/);
  await save();
  await expandSettings("Self-test");
  assert.equal(await field("Self-test name").inputValue(), "isitblocked.org");
  await choose("Schedule (UTC)", "Every 6 hours");
  await btn("Reset Schedule (UTC) to default");
  assert.equal(await field("Schedule (UTC)").innerText(), "Every hour");
  await defaultSkip();
  await choose("Preset", "NextDNS");
  await defaultSkip();
  assert.equal(await field("Category").innerText(), "Mixed");
  await expandSettings("Advanced");
  await fill("Before answer timeout (ms)", "211");
  const rename = at(".title-rename");
  await rename.click();
  const input = field("Rename");
  assert.ok(await input.evaluate((el) => el.selectionStart === 0 && el.selectionEnd === el.value.length));
  await input.fill("Do not save");
  await input.press("Escape");
  assert.equal(await rename.innerText(), "Quad9");
  await rename.click();
  await input.fill("  ");
  await input.press("Enter");
  await at(".title-edit [role=alert]").waitFor();
  await input.fill("Family lookup");
  await input.press("Enter");
  assert.equal(await field("Name").inputValue(), "Family lookup");
  assert.equal(await field("Before answer timeout (ms)").inputValue(), "211");
  await btn("Cancel");
  assert.equal(await rename.innerText(), "Family lookup");
  assert.equal(await field("Before answer timeout (ms)").inputValue(), "150");
  await choose("Preset", "NextDNS");
  await save();
  await close();
  await row("Family lookup");
  await edit();
  assert.equal(await field("Preset").innerText(), "NextDNS");
  assert.equal(await field("Category").innerText(), "Mixed");
  await nav("Profiles");
  await row("Kids");
  await rename.click();
  await input.fill("School");
  await at(".panel-head").click({ position: { x: 7, y: 7 } });
  assert.equal(await at(".panel-head .profile").innerText(), "School");
  await edit();
  assert.equal(await field("Name").inputValue(), "School");
  const notice = panel.locator(".note").filter({ hasText: "Update clients that use this DNS name" });
  assert.equal(await notice.count(), 0);
  assert.equal(await field("DNS name").inputValue(), "kids");
  await fill("DNS name", "classroom");
  assert.match(await notice.innerText(), /\/dns-query\/kids → \/dns-query\/classroom/);
  assert.match(await notice.innerText(), /kids\.dns\.home\.arpa → classroom\.dns\.home\.arpa/);
  await btn("Cancel");
  assert.equal(await field("DNS name").inputValue(), "kids");
  assert.equal(await notice.count(), 0);
  for (const invalid of ["guests", "bad_id", "study-"]) {
    await fill("DNS name", invalid);
    await btn("Apply Changes");
    await at(".inline-footer [role=alert]").waitFor();
  }
  await fill("DNS name", "classroom");
  await save();
  assert.equal(await notice.count(), 0);
  await nav("Client Devices");
  await row("Family tablet");
  assert.match(await panel.innerText(), /School/);
  await at(".access-source summary").click();
  assert.equal(await at(".access-source code").first().innerText(), "Picket:Default:kids");
  await row("Living room TV");
  assert.equal(await at(".access-source code").first().textContent(), "Picket:Allow:kids");
  await nav("Browser integration");
  await choose("Profile", "School");
  assert.deepEqual(await subscriptions.allTextContents(), [base + "kids.txt"]);
  await nav("Profiles");
  await row("School");
  await edit();
  assert.equal(await field("DNS name").inputValue(), "classroom");
  await expandSettings("Encrypted DNS");
  assert.deepEqual(await subscriptions.allTextContents(), [
    "https://dns.home.arpa:9853/dns-query/classroom",
    "classroom.dns.home.arpa",
  ]);
  assert.equal(await panel.getByText("Profile ID", { exact: true }).count(), 0);
  assert.equal(currentId(), "kids");
  await close();
  await create("profile", "New Kids");
  await fill("DNS name", "kids");
  await save("Create profile");
  assert.equal(currentId(), "kids-2");
  await edit();
  await btn("Delete");
  await btn("Delete profile");
  await nav("Feeds");
  for (const theme of ["dark", "light"]) {
    if (theme === "light") {
      await btn("Switch theme");
      await page.getByRole("menuitemradio", { name: "Light" }).click();
    }
    const colours = await at(".grid .feed-emblem svg").evaluateAll((nodes) =>
      Array.from(new Set(nodes.map((n) => getComputedStyle(n).color))),
    );
    assert.equal(colours.length, 1);
  }
  console.log("Inline names, preset sources, override resets and feed icons passed");
  for (const width of [320, 600, 728]) {
    await page.setViewportSize({ width, height: 600 });
    for (const route of [
      "unifi-devices/new",
      "lookup-providers/new",
      "feed-providers/new",
      "upstreams/new",
      "upstream-groups/new",
      "settings/retention",
      "bundles/new",
      "feeds/new",
    ]) {
      await page.goto(new URL("../../target/console/Picket.html#" + route, import.meta.url).href);
      await at(route.startsWith("settings/") ? ".system-settings .inline-edit" : ".inspector .inline-edit").waitFor();
      assert.ok(
        await page.evaluate(() =>
          Array.from(
            document.querySelectorAll(".page-heading,.inspector,.tab-body,.system-settings,.system-settings .inline-edit"),
          ).every((el) => el.scrollWidth <= el.clientWidth + 1),
        ),
        route + " overflows at " + width,
      );
    }
  }
  await page.setViewportSize({ width: 1366, height: 800 });
  const regularHeights = new Map();
  for (const compact of [false, true]) {
    if (compact) {
      await btn("Account menu");
      const compactRows = page.getByRole("menuitemcheckbox", { name: "Compact rows" });
      assert.equal(await compactRows.getAttribute("aria-checked"), "false");
      await compactRows.click();
      assert.equal(await compactRows.getAttribute("aria-checked"), "true");
      await page.keyboard.press("Escape");
      await at(".console.compact").waitFor();
    } else {
      assert.equal(await at(".console.compact").count(), 0);
    }
    for (const [route, grid = route] of [
      ["queries"],
      ["alerts"],
      ["client-devices", "clients"],
      ["unifi-devices", "unifi"],
      ["profiles"],
      ["feeds"],
      ["networks"],
      ["bundles"],
      ["feed-providers", "providers"],
      ["lookup-providers", "lookups"],
      ["upstreams"],
      ["upstream-groups", "groups"],
      ["forward-zones", "zones"],
      ["trust-stores", "stores"],
      ["proxies"],
      ["secrets"],
      ["sqs-queues", "queues"],
      ["plugins"],
    ]) {
      await page.goto(new URL("../../target/console/Picket.html#" + route, import.meta.url).href);
      const cells = at(".grid." + grid + " tbody tr td:first-child");
      await cells.first().waitFor();
      assert.equal(await at(".console.compact").count(), compact ? 1 : 0, route + " compact class");
      const cellHeight = (await cells.first().boundingBox()).height;
      if (!compact) regularHeights.set(route, cellHeight);
      else assert.ok(cellHeight < regularHeights.get(route), `${route} compact height (${cellHeight}) < regular (${regularHeights.get(route)})`);
      assert.ok(
        await cells.evaluateAll((nodes) =>
          nodes.every((td) => {
            const icon = td.querySelector(".name > svg,.feed-emblem > svg,.device-label > svg");
            const box = icon?.getBoundingClientRect();
            return box?.width === 18 && box.height === 18;
          }),
        ),
        route + " row icon size, compact=" + compact,
      );
    }
  }
  for (const [section, kind, name] of [
    ["SQS queues", "SQS queue", "Edited Office events"],
    ["Profiles", "profile", "Office policy"],
    ["Lookup providers", "lookup provider", "Local reputation"],
    ["Forward zones", "forward zone", "Private names"],
    ["Upstream groups", "upstream group", "Office DNS"],
    ["Upstreams", "upstream", "Office resolver"],
    ["Feed providers", "feed provider", "Edited Local lists"],
    ["Trust stores", "trust store", "Edited Public roots"],
    ["Proxies", "proxy", "Edited Office proxy"],
    ["Secrets", "secret", "Edited Preview key"],
    ["Bundles", "bundle", "Study bundle"],
    ["Feeds", "feed", "School blocks"],
  ]) {
    await nav(section);
    await row(name);
    await edit();
    await fill("Name", name + " 2");
    await save();
    await close();
    await row(name + " 2");
    if (section === "Secrets") assert.match(await panel.locator(".facts dd").first().innerText(), /^[0-9a-f]{16}$/);
    await edit();
    await btn("Delete");
    await btn("Delete " + kind);
    assert.equal(
      await at(".grid")
        .getByText(name + " 2")
        .count(),
      0,
    );
  }
  console.log("Edited and deleted all twelve user-created resources");
  await page.goto(new URL("../../target/console/Picket.html#unifi-devices", import.meta.url).href);
  for (const fromRequest of [true, false]) {
    await followLink("New gateway");
    if (fromRequest) await choose("Registration", "garage-gateway");
    else {
      await fill("Name", "Test gateway");
      await fill("Key fingerprint", "bad key");
      await btn("Register gateway");
      await at(".inline-footer [role=alert]").waitFor();
      await fill("Key fingerprint", keyOf(`key:${EDGE_HOME}`));
      await btn("Register gateway");
      assert.match(await at(".inline-footer [role=alert]").innerText(), /already registered/);
      await fill("Key fingerprint", "SHA256:" + "B".repeat(42) + "A");
    }
    const setup = await panel.locator(".subscription code").allInnerTexts();
    await save(fromRequest ? "Approve gateway" : "Register gateway");
    assert.match(await panel.innerText(), /Waiting for the first report/);
    assert.equal(setup.length, 2);
    assert.deepEqual(await panel.locator(".subscription code").allInnerTexts(), setup);
    await page.getByRole("tab", { name: "Settings" }).click();
    await fill("Gateway name", "Spare gateway");
    await save();
    await close();
    await row("Spare gateway");
    await page.getByRole("tab", { name: "Settings" }).click();
    await btn("Delete gateway");
    await page.getByRole("dialog").getByRole("button", { name: "Delete gateway" }).click();
    assert.equal(await at(".grid").getByText("Spare gateway").count(), 0);
  }
  await nav("Trust stores");
  await row("Home CA");
  const pem = HOME_CA_PEM.match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/)[0];
  const bundle = panel.locator(".certificate-row");
  assert.deepEqual(await bundle.locator("bdi").allTextContents(), ["Home CA", "Home CA 2027"]);
  assert.equal(await bundle.locator("time").first().getAttribute("datetime"), new X509Certificate(pem).validToDate.toISOString());
  await edit();
  const certificates = "Additional CA certificates (PEM)";
  for (const [text, expected] of [
    ["", /Paste one or more certificates/],
    ["-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", /never paste a key/],
    [pem + "\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", /Certificate 2 is invalid/],
  ]) {
    await fill(certificates, text);
    await btn("Apply Changes");
    assert.match(await panel.innerText(), expected);
    assert.equal(await field(certificates).inputValue(), text);
  }
  await btn("Cancel");
  assert.equal((await field(certificates).inputValue()).trim(), HOME_CA_PEM.trim());
  await fill(certificates, pem);
  await save();
  await page.getByRole("tab", { name: "Overview" }).click();
  assert.deepEqual(await bundle.locator("bdi").allTextContents(), ["Home CA"]);
  // Alter a signature byte. Only Core can inspect this unfamiliar certificate.
  const other = pem.replace(/([A-Za-z0-9])(?=[\w+/]{6}={0,2}\s*-----END)/, (c) => c === "A" ? "B" : "A");
  assert.notEqual(other, pem);
  await edit();
  await fill(certificates, pem + "\n" + other);
  await save();
  await page.getByRole("tab", { name: "Overview" }).click();
  assert.deepEqual(await bundle.locator("bdi").allTextContents(), ["Home CA", "Certificate 2"]);
  assert.match(await bundle.last().innerText(), /Requires Core/);
  await edit();
  await btn("Delete");
  await btn("Delete trust store");
  console.log("Trust store names, expiry, invalid bundles and replacement passed");
  await nav("Secrets");
  await create("secret", "Office console");
  assert.equal(await field("ID").count(), 0);
  await fill("Secret value", "demo-example");
  await save("Create secret");
  const secretId = new URL(page.url()).hash.split("/")[1];
  await close();
  await findById(secretId, /Office console/);
  await close();
  await create("secret", "Backup Office key");
  await fill("Secret value", "backup-example");
  await save("Create secret");
  await close();
  await nav("Trust stores");
  await create("trust store", "Lab CA");
  await fill("Additional CA certificates (PEM) (optional)", HOME_CA_PEM);
  await save("Create trust store");
  assert.equal(await bundle.count(), 2);
  await close();
  await nav("UniFi Devices");
  await at(".grid tbody a")
    .filter({ hasText: /^Office(Guard|$)/ })
    .click();
  await edit();
  await fill("Console URL", "http://office.example");
  await choose("API key secret", "Office console");
  await fill("Console certificate fingerprint", "ab".repeat(32));
  await btn("Apply Changes");
  assert.match(await panel.innerText(), /https:\/\//);
  await fill("Console URL", "https://office.example");
  const verifyWith = "Trust store";
  assert.equal(await panel.getByRole("button", { name: "PEM", pressed: true }).count(), 1);
  await btn("CA");
  await choose(verifyWith, "+ Create trust store");
  await page.getByRole("dialog").getByRole("button", { name: "Cancel", exact: true }).click();
  assert.equal(await field("Console URL").inputValue(), "https://office.example");
  assert.equal(await field("Console certificate fingerprint").count(), 0);
  await btn("Apply Changes");
  assert.match(await panel.innerText(), /Select a trust store/);
  await choose(verifyWith, "Lab CA");
  await save();
  await edit();
  if (!(await field(verifyWith).isVisible())) await panel.locator("summary").filter({ hasText: "General" }).click();
  assert.equal(await field(verifyWith).innerText(), "Lab CA");
  await btn("PEM");
  const fingerprint = new X509Certificate(pem).fingerprint256.replaceAll(":", "").toLowerCase();
  await fill("Console certificate fingerprint", pem + "\n" + pem);
  await btn("Apply Changes");
  assert.match(await panel.innerText(), /one PEM certificate|64 hexadecimal/);
  await fill("Console certificate fingerprint", "abc");
  await btn("Apply Changes");
  assert.match(await panel.innerText(), /64 hexadecimal/);
  await fill("Console certificate fingerprint", "AB:".repeat(31) + "AB");
  await save();
  await edit();
  if (!(await field("Console certificate fingerprint").isVisible())) await panel.locator("summary").filter({ hasText: "General" }).click();
  assert.equal(await field("Console certificate fingerprint").inputValue(), "ab".repeat(32));
  await fill("Console certificate fingerprint", pem);
  await page.waitForFunction(
    (expected) => document.querySelector('textarea[aria-label="Console certificate fingerprint"]').value === expected,
    fingerprint,
  );
  await save();
  await nav("Secrets");
  await row("Office console");
  const connectionId = page.url().split("#secrets/")[1].split("/")[0];
  assert.equal(connectionId, secretId);
  assert.match(await panel.innerText(), /Office gateway/);
  await edit();
  assert.equal(await panel.getByRole("button", { name: "Delete", exact: true }).isDisabled(), true);
  await fill("Name", "partner KEY");
  await btn("Apply Changes");
  assert.match(await panel.innerText(), /already exists/);
  await fill("Name", "Office console renamed");
  await save();
  assert.equal(page.url().split("#secrets/")[1].split("/")[0], connectionId);
  await close();
  await row("Home gateway UniFi API key");
  await edit();
  await fill("Secret value", "another-example");
  assert.match(await panel.innerText(), /pauses assignments/);
  await save();
  await nav("Networks");
  await row("Home");
  await followLink("Review settings");
  await save("Confirm settings");
  await close();
  assert.match(await at(".grid tbody tr").filter({ hasText: "Home gateway" }).first().innerText(), /Redirected/);
  await nav("UniFi Devices");
  await row("Office gateway");
  await edit();
  if (!(await field("API key secret").isVisible())) await panel.locator("summary").filter({ hasText: "General" }).click();
  assert.equal(await field("API key secret").innerText(), "Office console renamed");
  await choose("API key secret", "Backup Office key");
  await save();
  await nav("Secrets");
  await row("Office console renamed");
  await edit();
  await btn("Delete");
  await btn("Delete secret");
  console.log("UniFi setup, certificate validation, rotation, confirmation and secret replacement passed");
  await nav("UniFi Devices");
  await page.reload();
  await followLink("New gateway");
  await choose("Registration", "garage-gateway");
  await btn("Dismiss request");
  await btn("Dismiss");
  await followLink("New gateway");
  assert.equal(await field("Registration").count(), 0);
  await close();
  {
    await page.reload();
    const overview = () => page.getByRole("tab", { name: "Overview", exact: true }).click();
    const named = () => panel.getByText("Named DoH / DoT", { exact: true }).locator("..").locator(".profile").allTextContents();
    await nav("Client Devices");
    await row("Living room TV");
    await edit();
    await field("Default profile").click();
    assert.equal(await page.getByRole("option", { name: "Network default", exact: true }).getAttribute("aria-selected"), "true");
    await page.getByRole("option", { name: "None", exact: true }).click();
    await save();
    await overview();
    assert.deepEqual(await named(), ["Kids"]);
    assert.deepEqual(await at(".access-source code").allTextContents(), ["Picket:Default:none", "Picket:Allow:kids"]);
    assert.match(await panel.innerText(), /Default profile\s+None\s+Assigned by\s+Client group/);
    await edit();
    await choose("Default profile", "Network default");
    await save();
    await overview();
    assert.deepEqual(await named(), ["Default", "Guests", "Kids"]);
    assert.deepEqual(await at(".access-source code").allTextContents(), ["Picket:Allow:kids"]);
    await nav("Networks");
    await row("Home");
    await edit();
    await choose("Default profile", "None");
    await multi("Additional profiles", "Guests");
    await multi("Additional profiles", "Kids");
    await save();
    await overview();
    assert.match(await panel.innerText(), /Default profile\s+None\s+Additional profiles\s+Kids/);
    assert.match(await panel.locator(".note").filter({ hasText: "Network alert" }).innerText(), /DNS protection interrupted/);
    assert.doesNotMatch(await panel.locator("section").filter({ hasText: "Network status" }).innerText(), /IPv4|IPv6|DNS protection/);
    await nav("Client Devices");
    await row("Office workstation");
    assert.match(await panel.innerText(), /Default profile\s+None\s+Assigned by\s+Network default/);
    assert.deepEqual(await named(), ["Kids"]);
    await row("Living room TV");
    assert.deepEqual(await named(), ["Kids"]);
    await row("Family tablet");
    assert.match(await panel.innerText(), /Default profile\s+Kids/);
    await nav("Networks");
    await row("Home");
    await edit();
    await choose("Default profile", "Unmanaged");
    await save();
    await overview();
    assert.match(await panel.innerText(), /Default profile\s+Unmanaged\s+Additional profiles\s+None/);
    assert.doesNotMatch(await panel.locator("section").filter({ hasText: "Network status" }).innerText(), /IPv4|IPv6|DNS protection/);
    await nav("Profiles");
    await create("profile", "None");
    await save("Create profile");
    assert.equal(currentId(), "none-2");
    await close();
    console.log("Client and network defaults, named access and reserved ID passed");
  }
  for (const width of [1366, 710, 390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    let reference;
    for (const [route, grid = route] of [["unifi-devices", "unifi"], ["feeds"], ["client-devices", "clients"], ["alerts"], ["bundles"], ["feed-providers", "providers"]]) {
      await page.goto(new URL("../../target/console/Picket.html#" + route, import.meta.url).href);
      await at(".grid." + grid).waitFor();
      const { y, height } = await at(".toolbar .segments").boundingBox();
      reference ??= { y, height };
      assert.deepEqual({ y, height }, reference, route + " quick filters at " + width);
    }
  }
  assert.deepEqual(errors, []);
  console.log(engine.name(), "management workflows passed");
} finally {
  await browser.close();
}
