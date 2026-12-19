// Exercise the same forms when opened directly and from a parent draft.
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { chromium, firefox } from "playwright-core";
import { HOME_CA_PEM } from "../demo/home-ca.ts";

const browser = await (process.argv.includes("--firefox") ? firefox : chromium).launch();
try {
  const page = await browser.newPage({ timezoneId: "Australia/Brisbane" });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.setDefaultTimeout(5000);
  const open = async (route) => {
    await page.goto(new URL("../../target/console/Picket.html#" + route, import.meta.url).href);
    await page.reload();
    await page.locator("aside").waitFor();
  };
  const panel = page.locator(".inspector").last();
  const field = (name) => panel.getByLabel(name, { exact: true }).first();
  const button = (name) => panel.getByRole("button", { name, exact: true });
  const choose = async (name, value) => {
    await field(name).click();
    await page.getByRole("option", { name: value, exact: true }).click();
  };
  const auth = () => panel.locator("summary").filter({ hasText: "Authentication and routing" }).click();
  await open("providers/partner-threats/settings");
  await field("Name").fill("Private feeds");
  await auth();
  const parentBody = page.locator(".inspector").first().locator(".tab-body");
  await field("Proxy").scrollIntoViewIfNeeded();
  const scrollBefore = await parentBody.evaluate((el) => {
    if (!el.scrollTop) el.scrollTop = Math.min(80, Math.max(0, el.scrollHeight - el.clientHeight));
    return el.scrollTop;
  });
  assert.ok(scrollBefore > 0);
  await choose("Proxy", "+ Create proxy");
  await field("Name").fill("Office proxy");
  await field("IP address and port").fill("192.0.2.10:443");
  await auth();
  await choose("Password", "+ Create secret");
  await field("Name").fill("Office password");
  await field("Secret value").fill("example");
  await button("Create secret").click();
  await page.locator('[aria-label="Password"]:focus').waitFor();
  assert.equal(await field("Password").innerText(), "Office password");
  await field("Username").fill("test");
  await choose("Trust store", "+ Create trust store");
  await button("Cancel").click();
  await page.locator('[aria-label="Trust store"]:focus').waitFor();
  assert.equal(await field("Name").inputValue(), "Office proxy");
  assert.equal(await field("Trust store").innerText(), "Mozilla roots");
  await choose("Trust store", "+ Create trust store");
  await field("Name").fill("Office roots");
  await field("Additional CA certificates (PEM)").fill("invalid");
  await button("Create trust store").click();
  await panel.getByRole("alert").waitFor();
  assert.equal(await field("Name").inputValue(), "Office roots");
  await field("Additional CA certificates (PEM)").fill(HOME_CA_PEM);
  await button("Create trust store").click();
  assert.equal(await field("Trust store").innerText(), "Office roots");
  await field("Reachable from Core").click();
  await button("Create proxy").click();
  assert.match(await panel.getByRole("alert").innerText(), /reachable from Core/);
  // Verify rejected nested creation + cancel leaves catalogue, selection, draft, scroll and focus intact.
  await button("Cancel").click();
  await page.locator('[aria-label="Proxy"]:focus').waitFor();
  assert.equal(await parentBody.evaluate((el) => el.scrollTop), scrollBefore);
  assert.equal(await field("Proxy").innerText(), "Direct");
  assert.equal(await field("Name").inputValue(), "Private feeds");
  await field("Proxy").click();
  assert.equal(await page.getByRole("option", { name: "Office proxy", exact: true }).count(), 0);
  await page.getByRole("option", { name: "+ Create proxy", exact: true }).click();
  await field("Name").fill("Office proxy");
  await field("IP address and port").fill("192.0.2.10:443");
  await button("Create proxy").click();
  await page.locator('[aria-label="Proxy"]:focus').waitFor();
  assert.equal(await parentBody.evaluate((el) => el.scrollTop), scrollBefore);
  assert.equal(await field("Proxy").innerText(), "Office proxy");
  assert.equal(await field("Name").inputValue(), "Private feeds");
  assert.equal(new URL(page.url()).hash, "#providers/partner-threats/settings");
  // Cancelling parent keeps the independently created proxy in the catalogue.
  await button("Cancel").click();
  assert.equal(await field("Proxy").innerText(), "Direct");
  await field("Proxy").click();
  await page.getByRole("option", { name: "Office proxy", exact: true }).click();
  await field("Name").fill("Private feeds");
  await button("Apply Changes").click();
  await page.locator(".toast").getByText("Changes saved").waitFor();
  // Verify trust store Updated timestamp is exposed as a keyboard/touch time trigger in the inspector.
  await page.locator('.manage-nav a[href="#stores"]').click();
  await page.locator(".grid tbody a").filter({ hasText: "Office roots" }).click();
  const updatedTrigger = panel.locator(".facts div").filter({ hasText: "Updated" }).locator(".time-trigger");
  await updatedTrigger.click();
  await page.locator(".time-hint").filter({ hasText: /UTC/ }).waitFor();
  await page.keyboard.press("Escape");
  await open("new/zones");
  await field("Name").fill("Office");
  await field("Domain").fill("office.example");
  await choose("Upstream group", "+ Create upstream group");
  await field("Name").fill("Local group");
  await choose("Preset", "Quad9");
  await button("Create upstream group").click();
  assert.equal(await field("Upstream group").innerText(), "Local group");
  assert.equal(await field("Domain").inputValue(), "office.example");
  await button("Create forward zone").click();
  await page.waitForURL(/#zones\//);
  console.log("Nested creation, inline errors, cancellation and draft restoration passed");

  await open("providers/hagezi/files");
  await field("Select examples/community.rules").check();
  await field("Select examples/domains.txt").check();
  await button("File actions (2 selected)").click();
  assert.match(await panel.innerText(), /Detected · Suricata IDS/);
  assert.ok(await button("Create feeds").isDisabled());
  await choose("Format for examples/domains.txt", "Plain");
  await choose("Target bundle", "Common blocks");
  await button("Add to bundle").click();
  await panel.getByText("examples/domains.txt", { exact: true }).click();
  await page.waitForURL(/#feeds\//);
  assert.match(await panel.innerText(), /plain/i);
  await open("new/feeds");
  await field("Name").fill("Sample");
  await choose("Source", "HaGeZi");
  await field("Repository file").fill("hosts/light.txt");
  assert.match(await panel.innerText(), /Detected format\s+Hosts/);
  assert.equal(await field("Format").count(), 0);
  await field("Repository file").fill("examples/domains.txt");
  await button("Create feed").click();
  assert.match(await panel.getByRole("alert").innerText(), /Choose the file format/);
  await choose("Format", "Plain");
  await button("Create feed").click();
  await page.waitForURL(/#feeds\//);
  console.log("Mixed file detection and manual selection passed");

  await open("alerts/102");
  await button("Close details").click();
  await page.locator(".segments button").filter({ hasText: "Resolved" }).click();
  const icons = page.locator(".workspace tbody .name svg");
  assert.ok(await icons.count() > 1);
  assert.equal(await page.locator(".workspace tbody .name svg.gray").count(), await icons.count());
  const resolved = page.locator(".workspace tbody tr").filter({ hasText: "apply saved settings" });
  // Table cells must not add per-cell tab stops for timestamps.
  assert.equal(await page.locator(".workspace tbody .time-trigger").count(), 0);
  const lastSeen = resolved.locator("time");
  await lastSeen.hover();
  const tooltip = page.locator(".time-hint");
  const exact = new Date(await lastSeen.getAttribute("datetime"));
  const title = await tooltip.innerText();
  const brisbane = new Date(exact.getTime() + 10 * 3600000);
  assert.ok(title.includes(brisbane.toISOString().slice(11, 19) + " UTC+10:00\n"));
  assert.ok(title.endsWith(exact.toISOString().slice(11, 19) + " UTC"));
  assert.doesNotMatch(title, /local/);
  const tab = page.context().waitForEvent("page");
  await lastSeen.click({ button: "middle" });
  const opened = await tab;
  await opened.locator(".inspector").waitFor();
  assert.ok(opened.url().endsWith(await resolved.locator("td:first-child > a").getAttribute("href")));
  await opened.close();
  await resolved.locator("td:first-child > a").click();
  const icon = resolved.locator(".name svg").first();
  const detailIcon = panel.locator(".identity svg");
  assert.equal(await detailIcon.getAttribute("class"), await icon.getAttribute("class"));
  const colour = (svg) => svg.evaluate((el) => getComputedStyle(el).color);
  assert.equal(await colour(detailIcon), await colour(icon));
  assert.match(await panel.innerText(), /port was in use.*confirmed the settings were active/s);
  await page.getByRole("tab", { name: "History" }).click();
  const history = panel.locator(".check-history time");
  assert.deepEqual(await history.allInnerTexts(), ["2h ago", "3h ago"]);
  await history.last().hover();
  await page.locator(".time-hint").filter({ hasText: exact.toISOString().slice(11, 19) + " UTC" }).waitFor();
  assert.equal(await tooltip.innerText(), title);
  await open("alerts/102");
  assert.match(await panel.innerText(), /blocked .* by a security feed/);
  assert.equal(await panel.locator(".identity svg.gray").count(), 0);
  await page.getByRole("tab", { name: "Recorded evidence" }).click();
  const relative = panel.locator(".facts time").first();
  await relative.hover();
  await tooltip.waitFor();
  assert.ok((await tooltip.innerText()).includes(new Date(await relative.getAttribute("datetime")).toISOString().slice(11, 19) + " UTC"));
  await page.mouse.move(0, 0);
  await tooltip.waitFor({ state: "hidden" });
  // Keyboard access to exact timestamp in inspector without hover.
  const trigger = panel.locator(".facts .time-trigger").first();
  assert.notEqual(await trigger.getAttribute("aria-haspopup"), "dialog");
  await trigger.focus();
  await trigger.press("Enter");
  await tooltip.waitFor();
  assert.match(await tooltip.innerText(), /UTC\+10:00\n[^\n]+ UTC$/);
  await page.keyboard.press("Escape");
  await tooltip.waitFor({ state: "hidden" });
  // Diagnostics uses a single roving tab stop for timestamps and supports keyboard/touch access.
  await page.goto(new URL("../../target/console/Picket.html#diagnostics", import.meta.url).href);
  await page.reload();
  await page.locator(".log-lines tbody .time-trigger").first().waitFor();
  assert.equal(await page.locator('.log-lines tbody .time-trigger[tabindex="0"]').count(), 1);
  const diagFirst = page.locator('.log-lines tbody .time-trigger[tabindex="0"]');
  await diagFirst.focus();
  await diagFirst.press("ArrowDown");
  assert.equal(await page.locator('.log-lines tbody tr:nth-child(2) .time-trigger[tabindex="0"]').count(), 1);
  await tooltip.waitFor();
  assert.ok((await tooltip.innerText()).includes("UTC+10:00\n"));
  await page.keyboard.press("Escape");
  await tooltip.waitFor({ state: "hidden" });
  await page.keyboard.press("Enter");
  await tooltip.waitFor();
  await page.keyboard.press("Escape");
  await tooltip.waitFor({ state: "hidden" });
  // Clicking another row updates the roving tab stop.
  await page.locator(".log-lines tbody tr:nth-child(4) .time-trigger").click();
  assert.equal(await page.locator('.log-lines tbody tr:nth-child(4) .time-trigger[tabindex="0"]').count(), 1);
  assert.equal(await page.locator('.log-lines tbody .time-trigger[tabindex="0"]').count(), 1);
  await page.keyboard.press("Escape");
  // Touch tap access to exact timestamp on a touch context.
  const touchPage = await browser.newPage({ timezoneId: "Australia/Brisbane", hasTouch: true, viewport: { width: 390, height: 844 } });
  try {
    await touchPage.goto(new URL("../../target/console/Picket.html#alerts/102/evidence", import.meta.url).href);
    const touchTrigger = touchPage.locator(".inspector .facts .time-trigger").first();
    await touchTrigger.tap();
    const touchTip = touchPage.locator(".time-hint");
    await touchTip.waitFor();
    assert.ok((await touchTip.innerText()).includes("UTC+10:00\n"));
    await touchTrigger.tap();
    await touchTip.waitFor({ state: "hidden" });
  } finally {
    await touchPage.close();
  }
  await open("alerts/102/evidence");
  await button("Export evidence").hover();
  await page.getByRole("tooltip").filter({ hasText: "JSON file" }).waitFor();
  assert.equal(await panel.locator(".quick-actions .action").count(), 3);
  const json = page.waitForEvent("download");
  await button("Export evidence").click();
  const exported = JSON.parse(await readFile(await (await json).path(), "utf8"));
  assert.equal(await panel.locator(".rule").first().innerText(), exported.evidence.items[0].match.rule);
  const packet = Buffer.from(exported.evidence.items[0].response, "base64");
  assert.equal(packet.length, 56);
  assert.equal(packet.readUInt16BE(6), 1);
  assert.equal(packet.subarray(12, 36).toString("ascii"), "\x0amalware-c2\x07example\x03org\x00");
  assert.equal(packet.readUInt32BE(52), 0);
  assert.equal(exported.evidence.items[0].response, packet.toString("base64"));
  await button("Next page").click();
  assert.equal(await button("Raw DNS response · 56 bytes").count(), 0);
  assert.deepEqual(errors, []);
  console.log("Blocked security domain and retained DNS bytes passed");

  // Exercise untrusted data through the real standalone build, without app test hooks.
  const dir = await mkdtemp(join(tmpdir(), "picket-evidence-"));
  try {
    const file = pathToFileURL(join(dir, "fixture.html"));
    const html = await readFile(new URL("../../target/console/Picket.html", import.meta.url), "utf8");
    await writeFile(file, html
      .replaceAll("CN=Home CA", "CN=Home\u202e\u200b CA")
      .replaceAll("examples/community.rules", "examples/community\u202e\u200b.rules")
      .replaceAll("Download timed out after 30 seconds.", "Timeout\u202e\u0085")
      .replaceAll(packet.toString("base64"), "invalid-base64!"));
    await page.goto(file.href + "#stores/home-ca");
    assert.equal(await panel.locator(".certificate-row bdi").first().innerText(), "Home\\u{202e}\\u{200b} CA");
    await page.goto(file.href + "#alerts/102/evidence");
    await panel.getByText("malware-c2[.]example[.]org", { exact: true }).first().waitFor();
    const download = page.waitForEvent("download");
    await button("Export evidence").click();
    const raw = JSON.parse(await readFile(await (await download).path(), "utf8"));
    assert.equal(raw.evidence.items[0].response, "invalid-base64!");
    await page.goto(file.href + "#providers/partner-threats");
    await panel.locator("summary").filter({ hasText: "Previous checks" }).click();
    assert.equal(await panel.getByText("Timeout\\u{202e}\\x85", { exact: true }).count(), 3);
    await page.goto(file.href + "#providers/hagezi/files");
    const path = "examples/community\\u{202e}\\u{200b}.rules";
    await field("Select " + path).check();
    await button("File actions (1 selected)").click();
    await button("Create feeds").click();
    const feed = panel.getByRole("link", { name: path, exact: true });
    assert.equal(await feed.getAttribute("title"), "Open HaGeZi · " + path);
    await feed.click();
    await page.waitForURL(/#feeds\//);
    assert.equal(await panel.locator(".panel-head").innerText(), "HaGeZi · " + path);
    assert.doesNotMatch(await page.locator(".workspace").innerText(), /[\u202e\u200b]/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }

  await page.addInitScript(() => Object.defineProperty(navigator, "clipboard", { value: { writeText: async () => {} } }));
  await page.clock.install();
  await page.goto(new URL("../../target/console/Picket.html#browser", import.meta.url).href);
  const copy = page.getByRole("button", { name: "Copy subscription URL" });
  const feedback = page.locator(".subscription:not(.extension-address)").getByRole("status");
  await copy.click();
  await feedback.getByText("Copied").waitFor();
  await page.clock.fastForward(3000);
  await copy.click();
  await page.clock.fastForward(2000);
  assert.equal(await feedback.innerText(), "Copied");
  await page.clock.fastForward(2100);
  assert.equal(await feedback.innerText(), "");
  assert.deepEqual(errors, []);
  console.log("Certificate controls, malformed DNS bytes and repeated copy feedback passed");
} finally {
  await browser.close();
}
