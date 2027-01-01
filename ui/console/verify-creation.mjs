import { PARTNER_THREATS } from "../demo/ids.ts";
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
  const consoleFile = new URL("../../target/console/Picket.html", import.meta.url);
  const open = async (route, file = consoleFile) => {
    await page.goto(file.href + "#" + route);
    // A fragment change alone leaves the previous case's console session running.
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
  await open(`feed-providers/${PARTNER_THREATS}/settings`);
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
  await field("Additional CA certificates (PEM) (optional)").fill("invalid");
  await button("Create trust store").click();
  await panel.getByRole("alert").waitFor();
  assert.equal(await field("Name").inputValue(), "Office roots");
  await field("Additional CA certificates (PEM) (optional)").fill(HOME_CA_PEM);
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
  assert.equal(new URL(page.url()).hash, `#feed-providers/${PARTNER_THREATS}/settings`);
  // Cancelling parent keeps the independently created proxy in the catalogue.
  await button("Cancel").click();
  assert.equal(await field("Proxy").innerText(), "Direct");
  await field("Proxy").click();
  await page.getByRole("option", { name: "Office proxy", exact: true }).click();
  await field("Name").fill("Private feeds");
  await button("Apply Changes").click();
  await page.locator(".toast").getByText("Changes saved").waitFor();
  // Verify trust store Updated timestamp is exposed as a keyboard/touch time trigger in the inspector.
  await page.locator('.manage-nav a[href="#trust-stores"]').click();
  await page.locator(".grid tbody a").filter({ hasText: "Office roots" }).click();
  const updatedTrigger = panel.locator(".facts div").filter({ hasText: "Updated" }).locator(".time-trigger");
  await updatedTrigger.click();
  await page.locator(".time-hint").filter({ hasText: /UTC/ }).waitFor();
  await page.keyboard.press("Escape");
  await open("forward-zones/new");
  await field("Name").fill("Office");
  await field("Domain").fill("office.example");
  await choose("Upstream group", "+ Create upstream group");
  await field("Name").fill("Local group");
  await choose("Preset", "Quad9");
  await button("Create upstream group").click();
  assert.equal(await field("Upstream group").innerText(), "Local group");
  assert.equal(await field("Domain").inputValue(), "office.example");
  await button("Create forward zone").click();
  await page.waitForURL(/#forward-zones\/(?!new)/);
  console.log("Nested creation, inline errors, cancellation and draft restoration passed");

  await open("feed-providers/new");
  await field("Name").fill("Group lists");
  await choose("Source", "GitLab");
  assert.equal(await field("GitLab server").inputValue(), "https://gitlab.com");
  await field("Project path").fill("lists");
  await button("Create feed provider").click();
  assert.match(await panel.getByRole("alert").innerText(), /group\/project/);
  // The refused field gets the focus a frame later: it would take over what is typed elsewhere.
  await page.locator('[aria-label="Project path"]:focus').waitFor();
  await field("Project path").fill("group/sub/lists");
  await field("Folder (optional)").fill("dns");
  await button("Create feed provider").click();
  await page.waitForURL(/#feed-providers\/(?!new)/);
  await panel.getByRole("tab", { name: "Settings", exact: true }).click();
  assert.equal(await field("Project path").inputValue(), "group/sub/lists");
  assert.equal(await field("Folder (optional)").inputValue(), "dns");
  console.log("GitLab source passed");

  await open("feed-providers/hagezi/files");
  await field("Select examples/community.rules").check();
  await field("Select examples/domains.txt").check();
  await button("File actions (2 selected)").click();
  assert.match(await panel.innerText(), /Detected · Suricata IDS/);
  assert.ok(await button("Create feeds").isDisabled());
  await choose("Format for examples/domains.txt", "Plain");
  await choose("Target bundle", "Common blocks");
  await button("Add to bundle").click();
  await panel.getByText("examples/domains.txt", { exact: true }).click();
  await page.waitForURL(/#feeds\/(?!new)/);
  assert.match(await panel.innerText(), /plain/i);
  await open("feeds/new");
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
  await page.waitForURL(/#feeds\/(?!new)/);
  console.log("Mixed file detection and manual selection passed");

  await open("alerts/102");
  await button("Close details").click();
  await page.locator(".segments button").filter({ hasText: "Resolved" }).click();
  const icons = page.locator(".workspace tbody .name svg");
  assert.ok(await icons.count() > 1);
  assert.equal(await page.locator(".workspace tbody .name svg.gray").count(), await icons.count());
  const resolved = page.locator(".workspace tbody tr").filter({ hasText: "new configuration into service" });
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
  assert.match(await panel.innerText(), /removing the firewall rules first.*confirmed the settings were active/s);
  await page.getByRole("tab", { name: "History" }).click();
  const history = panel.locator(".check-history time");
  assert.deepEqual(await history.allInnerTexts(), ["2h ago", "3h ago"]);
  await history.last().hover();
  await page.locator(".time-hint").filter({ hasText: exact.toISOString().slice(11, 19) + " UTC" }).waitFor();
  assert.equal(await tooltip.innerText(), title);
  await open("alerts/102");
  assert.match(await panel.innerText(), /blocked .* by a feed its profile alerts on/);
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
  // Wait for the previous row's closing popover to finish unmounting before asserting the single active tooltip.
  await page.waitForFunction(() => document.querySelectorAll(".time-hint").length === 1);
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

  // Under 600px Diagnostics preserves column headings in the accessibility tree while visually hiding thead.
  await page.setViewportSize({ width: 500, height: 768 });
  assert.deepEqual(await page.getByRole("columnheader").allInnerTexts(), ["Date and time", "Severity", "Message"]);
  const diagSnapshot = await page.locator(".log-lines").ariaSnapshot();
  assert.match(diagSnapshot, /columnheader "Date and time"/);
  assert.match(diagSnapshot, /columnheader "Severity"/);
  assert.match(diagSnapshot, /columnheader "Message"/);
  const narrowDiag = await page.locator(".grid-scroll").evaluate((scroll) => {
    const theadRect = scroll.querySelector(".log-lines thead")?.getBoundingClientRect();
    return {
      overflow: scroll.scrollWidth > scroll.clientWidth,
      theadW: theadRect?.width ?? 999,
      theadH: theadRect?.height ?? 999,
    };
  });
  assert.equal(narrowDiag.overflow, false);
  assert.ok(narrowDiag.theadW <= 1 && narrowDiag.theadH <= 1, JSON.stringify(narrowDiag));
  await page.setViewportSize({ width: 1366, height: 768 });

  // Visible keyboard focus on global search input (after ArrowDown + ArrowUp) and time-range options in both themes.
  for (const theme of ["light", "dark"]) {
    await page.getByRole("button", { name: "Switch theme" }).click();
    await page.getByRole("menuitemradio", { name: theme === "light" ? "Light" : "Dark" }).click();
    assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), theme);

    await page.getByRole("button", { name: "Search Picket" }).click();
    const findInput = page.locator(".find-input input");
    await findInput.waitFor();
    await findInput.fill("Home");
    await page.locator(".matches a, .matches button").first().waitFor();
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("ArrowUp");
    const searchFocus = await findInput.evaluate((el) => {
      const cs = getComputedStyle(el);
      return { active: document.activeElement === el, outlineStyle: cs.outlineStyle, outlineWidth: cs.outlineWidth };
    });
    assert.equal(searchFocus.active, true);
    assert.equal(searchFocus.outlineStyle, "solid");
    assert.equal(searchFocus.outlineWidth, "2px");
    await page.keyboard.press("Escape");

    await page.locator('.navlink[href^="#queries"]').click();
    await page.getByLabel("Time range").focus();
    await page.keyboard.press("Enter");
    await page.locator(".time-picker .option").first().waitFor();
    const activeOption = page.locator('.time-picker .option[aria-pressed="true"]');
    // Tab until an inactive option is focused so we verify focus vs active preset distinction.
    for (let i = 0; i < 8; i++) {
      await page.keyboard.press("Tab");
      const onInactive = await page
        .locator('.time-picker .option[aria-pressed="false"]')
        .evaluateAll((els) => els.includes(document.activeElement));
      if (onInactive) break;
    }
    const timeOptions = await page.locator(".time-picker .option").evaluateAll((els) =>
      els.map((el) => {
        const cs = getComputedStyle(el);
        return {
          pressed: el.getAttribute("aria-pressed"),
          active: document.activeElement === el,
          outlineStyle: cs.outlineStyle,
          outlineWidth: cs.outlineWidth,
          bg: cs.backgroundColor,
          color: cs.color,
        };
      }),
    );
    const focusedOpt = timeOptions.find((o) => o.active);
    const activePreset = timeOptions.find((o) => o.pressed === "true");
    assert.ok(focusedOpt, "expected an inactive time-range option to receive focus");
    assert.ok(activePreset, "expected an active time-range preset");
    assert.equal(focusedOpt.pressed, "false");
    assert.equal(focusedOpt.outlineStyle, "solid");
    assert.equal(focusedOpt.outlineWidth, "2px");
    assert.equal(activePreset.outlineStyle, "none");
    assert.notEqual(focusedOpt.bg, activePreset.bg);
    assert.notEqual(focusedOpt.color, activePreset.color);
    for (let i = 0; i < 8; i++) {
      if (await activeOption.evaluate((el) => document.activeElement === el)) break;
      await page.keyboard.press("Tab");
    }
    const activeFocused = await activeOption.evaluate((el) => {
      const cs = getComputedStyle(el);
      return { active: document.activeElement === el, outlineStyle: cs.outlineStyle, outlineWidth: cs.outlineWidth };
    });
    assert.equal(activeFocused.active, true);
    assert.equal(activeFocused.outlineStyle, "solid");
    assert.equal(activeFocused.outlineWidth, "2px");
    await page.keyboard.press("Escape");
  }
  await page.getByRole("button", { name: "Switch theme" }).click();
  await page.getByRole("menuitemradio", { name: "Auto" }).click();

  // Disabled provider Check now exposes its explanation to keyboard without starting a check.
  await open("feed-providers/hagezi/settings");
  await panel.getByRole("switch", { name: "Enabled" }).click();
  await button("Apply Changes").click();
  await panel.getByRole("tab", { name: "Overview", exact: true }).click();
  const disabledCheck = panel.locator(".quick-actions").getByRole("button", { name: "Check now" });
  await disabledCheck.waitFor();
  assert.equal(await disabledCheck.getAttribute("aria-disabled"), "true");
  assert.equal(await disabledCheck.evaluate((el) => el.disabled), false);
  await panel.getByRole("tab", { name: "Overview", exact: true }).focus();
  const focusStop = () => disabledCheck.evaluate((check) => {
    const active = document.activeElement;
    if (active === check) return "Check now";
    if (active.matches(".time-trigger")) return "timestamp";
    if (active.matches('[role="tab"][aria-selected="true"]')) return "Overview";
    if (active.matches('[role="tabpanel"]')) return "tab panel";
    return active.tagName;
  });
  const focusPath = [await focusStop()];
  for (let i = 0; i < 20; i++) {
    // One Tab must leave the open Last check hint. Rapid presses can mask a focus loop.
    const leavingTimestamp = focusPath.at(-1) === "timestamp";
    if (leavingTimestamp) await tooltip.waitFor();
    await page.keyboard.press("Tab");
    const stop = await focusStop();
    focusPath.push(stop);
    if (leavingTimestamp || stop === "Check now") break;
  }
  assert.deepEqual(focusPath.slice(-2), ["timestamp", "Check now"], `Tab path: ${focusPath.join(" -> ")}`);
  await tooltip.waitFor({ state: "hidden" });
  assert.equal(await focusStop(), "Check now", `Focus after Tab path: ${focusPath.join(" -> ")}`);
  const checkHint = page.getByRole("tooltip").filter({ hasText: "Enable this provider in Settings to check it." });
  await checkHint.waitFor();
  await page.keyboard.press("Escape");
  await checkHint.waitFor({ state: "hidden" });
  await page.keyboard.press("Enter");
  await checkHint.waitFor();
  await page.keyboard.press("Space");
  await checkHint.waitFor({ state: "hidden" });
  assert.equal(await page.getByText("Checking…").count(), 0);

  // A hint reopened by hover must also let Tab through and close.
  await page.keyboard.press("Shift+Tab");
  assert.equal(await focusStop(), "timestamp");
  await tooltip.waitFor();
  await page.keyboard.press("Escape");
  await tooltip.waitFor({ state: "hidden" });
  await panel.locator(".time-trigger:focus").hover();
  await tooltip.waitFor();
  await page.keyboard.press("Tab");
  assert.equal(await focusStop(), "Check now");
  await tooltip.waitFor({ state: "hidden" });

  // Restore HaGeZi enabled state for subsequent steps.
  await panel.getByRole("tab", { name: "Settings", exact: true }).click();
  await panel.getByRole("switch", { name: "Enabled" }).click();
  await button("Apply Changes").click();

  // Keyboard access to full timestamp in Last test (Proxies).
  await page.locator('.manage-nav a[href="#proxies"]').click();
  await page.locator(".grid tbody a").filter({ hasText: "Outbound proxy" }).click();
  await panel.locator(".quick-actions").getByRole("button", { name: "Test connection" }).click();
  const proxyLastTest = panel.locator(".quick-actions + .section");
  await proxyLastTest.getByText("Last test · Demo", { exact: true }).waitFor();
  const lastTestTrigger = proxyLastTest.locator(".time-trigger");
  assert.equal(await lastTestTrigger.evaluate((el) => el.tabIndex), 0);
  await panel.locator(".quick-actions button").first().focus();
  await page.keyboard.press("Tab");
  assert.equal(await lastTestTrigger.evaluate((el) => document.activeElement === el), true);
  await tooltip.waitFor();
  assert.match(await tooltip.innerText(), /UTC\+10:00\n[^\n]+ UTC$/);
  await page.keyboard.press("Escape");
  await tooltip.waitFor({ state: "hidden" });

  // Touch tap access to exact timestamp (inspector + Last test) and disabled Check now on a touch context.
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

    // Touch access to disabled Check now without starting a check.
    await touchPage.goto(new URL("../../target/console/Picket.html#feed-providers/hagezi/settings", import.meta.url).href);
    await touchPage.reload();
    await touchPage.getByRole("switch", { name: "Enabled" }).tap();
    await touchPage.getByRole("button", { name: "Apply Changes" }).tap();
    await touchPage.getByRole("tab", { name: "Overview", exact: true }).tap();
    const touchCheck = touchPage.locator(".quick-actions").getByRole("button", { name: "Check now" });
    await touchCheck.waitFor();
    const box = await touchCheck.boundingBox();
    assert.ok(box);
    await touchPage.touchscreen.tap(box.x + box.width / 2, box.y + box.height / 2);
    const touchCheckTip = touchPage.getByRole("tooltip").filter({ hasText: "Enable this provider in Settings to check it." });
    await touchCheckTip.waitFor();
    assert.equal(await touchPage.getByText("Checking…").count(), 0);
    await touchPage.touchscreen.tap(box.x + box.width / 2, box.y + box.height / 2);
    await touchCheckTip.waitFor({ state: "hidden" });

    // Touch access to full timestamp in Last test.
    await touchPage.goto(new URL("../../target/console/Picket.html#proxies", import.meta.url).href);
    await touchPage.reload();
    await touchPage.locator(".grid tbody a").filter({ hasText: "Outbound proxy" }).tap();
    await touchPage.locator(".quick-actions").getByRole("button", { name: "Test connection" }).tap();
    const touchLastTest = touchPage.locator(".quick-actions + .section");
    await touchLastTest.getByText("Last test · Demo", { exact: true }).waitFor();
    const touchLastTime = touchLastTest.locator(".time-trigger");
    await touchLastTime.tap();
    await touchTip.waitFor();
    assert.match(await touchTip.innerText(), /UTC\+10:00\n[^\n]+ UTC$/);
    await touchLastTime.tap();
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
  assert.equal(packet.subarray(12, 36).toString("ascii"), "\x02c2\x0bmalware-hub\x07example\x00");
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
    const html = await readFile(consoleFile, "utf8");
    await writeFile(file, html
      .replaceAll("CN=Home CA", "CN=Home\u202e\u200b CA")
      .replaceAll("examples/community.rules", "examples/community\u202e\u200b.rules")
      .replaceAll("timed out waiting for the response", "Timeout\u202e\u0085")
      .replaceAll(packet.toString("base64"), "invalid-base64!"));
    await open("trust-stores/home-ca", file);
    assert.equal(await panel.locator(".certificate-row bdi").first().innerText(), String.raw`Home\u{202e}\u{200b} CA`);
    await open("alerts/102/evidence", file);
    await panel.getByText("c2[.]malware-hub[.]example", { exact: true }).first().waitFor();
    const download = page.waitForEvent("download");
    await button("Export evidence").click();
    const raw = JSON.parse(await readFile(await (await download).path(), "utf8"));
    assert.equal(raw.evidence.items[0].response, "invalid-base64!");
    await open(`feed-providers/${PARTNER_THREATS}`, file);
    await panel.locator("summary").filter({ hasText: "Previous checks" }).click();
    assert.equal(await panel.getByText(String.raw`every file failed: Timeout\u{202e}\x85`, { exact: true }).count(), 6);
    await open("feed-providers/hagezi/files", file);
    const path = String.raw`examples/community\u{202e}\u{200b}.rules`;
    await field("Select " + path).check();
    await button("File actions (1 selected)").click();
    await button("Create feeds").click();
    const feed = panel.getByRole("link", { name: path, exact: true });
    assert.equal(await feed.getAttribute("title"), "Open " + path);
    await feed.click();
    await page.waitForURL(/#feeds\/(?!new)/);
    assert.equal(await panel.locator(".panel-head").innerText(), path);
    assert.doesNotMatch(await page.locator(".workspace").innerText(), /[\u202e\u200b]/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }

  await page.addInitScript(() => Object.defineProperty(navigator, "clipboard", { value: { writeText: async () => {} } }));
  await page.clock.install();
  await page.goto(new URL("../../target/console/Picket.html#browser-integration", import.meta.url).href);
  const copy = page.getByRole("button", { name: "Copy subscription URL" });
  const feedback = page.locator(".subscription:not(.extension-address)").getByRole("status");
  await copy.waitFor();
  await page.clock.pauseAt((await page.evaluate(() => Date.now())) + 1000);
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
