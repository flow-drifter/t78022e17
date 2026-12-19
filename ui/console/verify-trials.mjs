// Offline feed trials use the same profile, bundle and log screens as ordinary trials.
import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { chromium, firefox } from "playwright-core";

const engine = process.argv.includes("--firefox") ? firefox : chromium;
const browser = await engine.launch();
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 860 } });
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  const at = (selector) => page.locator(selector);
  const button = (name, root = page) => root.getByRole("button", { name, exact: true });
  const choice = async (name, value) => {
    await page.getByLabel(name, { exact: true }).last().click();
    await page.getByRole("option", { name: value, exact: true }).click();
  };
  const panel = at(".action-panel");
  const summary = at(".section:has(.trial-stats)");
  const badge = at(".trial-name");
  const go = async (hash) => {
    await page.goto(new URL("../../target/console/Picket.html#" + hash, import.meta.url).href);
    await page.waitForURL((url) => url.hash.startsWith("#" + hash));
  };
  async function start() {
    await go("feeds/kids-video");
    await button("Start trial").click();
    await choice("Profile", "Guests");
    assert.match(await panel.innerText(), /even when query logging is off/);
    assert.equal(await panel.locator(".note").count(), 0);
    await choice("Profile", "Default");
    assert.equal(await panel.locator(".note").count(), 0);
    await button("Start trial", panel).click();
    await summary.getByText("Video sites", { exact: true }).first().waitFor();
    assert.deepEqual(await summary.locator(".trial-stats b").allInnerTexts(), ["0", "0", "0"]);
    assert.match(await summary.innerText(), /Earlier queries excluded/);
    await go("bundles");
    await badge.waitFor();
    assert.match(await badge.innerText(), /Video sites\s*Trial/);
    await go("profiles/default");
    await summary.waitFor();
  }
  async function stop() {
    await button("Stop trial", summary).click();
    await button("Stop trial", page.getByRole("dialog")).click();
    await go("bundles");
    await at(".grid tbody").getByText("Common blocks").waitFor();
    assert.equal(await badge.count(), 0);
  }

  await go("bundles/block-kids");
  await at(".identity").getByText("Rebuild pending").waitFor();
  await page.getByText("Check a name", { exact: true }).last().click();
  await page.getByLabel("Domain name").last().fill("messages.example.social");
  await button("Check").click();
  assert.match(await at(".check-result").innerText(), /published rules/);
  await button("Build now").click();
  await at(".identity").getByText("Built", { exact: true }).waitFor({ timeout: 9000 });
  assert.doesNotMatch(await at(".check-result").innerText(), /published rules/);

  await start();
  await stop();
  assert.doesNotMatch(await at(".grid tbody").innerText(), /Video sites/);
  await start();
  await button("Enforce", summary).click();
  await choice("Block bundle", "Common blocks");
  assert.deepEqual(await panel.locator(".profile").allInnerTexts(), ["Default", "Kids", "Guests"]);
  await button("Enforce", panel).click();
  await go("feeds/kids-video");
  await at(".linkrow").filter({ hasText: "Common blocks" }).first().waitFor();
  assert.equal(await badge.count(), 0);

  await page.reload();
  await start();
  await button("Enforce", summary).click();
  await button("Enforce", panel).click();
  await go("bundles");
  await at(".grid tbody").getByText("Video sites", { exact: true }).waitFor();
  assert.equal(await badge.count(), 0);
  await go("profiles/default/settings");
  assert.match(await at('.multi-choice[data-label="Block bundles"]:visible').innerText(), /Video sites/);

  await page.reload();
  await start();
  await go("profiles/kids/settings");
  await at('.multi-choice[data-label="Block bundles"]:visible').click();
  await at(".multi-options").getByRole("option", { name: "Video sites", exact: true }).click();
  await page.keyboard.press("Escape");
  await button("Apply Changes").click();
  await go("profiles/default");
  await stop();
  assert.match(await at(".grid tbody").innerText(), /Video sites/);
  // Follow replays the same sample requests after each reload. Compare the same
  // time slice with a restricted profile, then with normal logging turned off.
  await page.clock.install();
  for (const off of [false, true]) {
    await go("bundles");
    await page.reload();
    await at(".grid tbody").getByText("Common blocks").waitFor();
    if (off) {
      await go("profiles/guests/settings");
      await choice("Query log", "No queries");
      await button("Apply Changes").click();
      await page.getByText("Changes saved", { exact: true }).waitFor();
    }
    await go("feeds/kids-social");
    await button("Start trial").click();
    await choice("Profile", "Guests");
    await button("Start trial", panel).click();
    await summary.waitFor();
    const follow = async () => {
      await go("queries");
      await page.getByRole("switch", { name: "Follow", exact: true }).click();
      await page.clock.runFor(51000);
      await page.getByRole("switch", { name: "Follow", exact: true }).click();
      const file = page.waitForEvent("download");
      await button("Export matching queries as JSON").click();
      const report = JSON.parse(await readFile(await (await file).path(), "utf8"));
      return report.queries.filter((q) => q.profile === "guests" && q.id.startsWith("live-"));
    };
    const rows = await follow();
    assert.ok(rows.some((q) => q.trials.length && q.qname === "photos.example.cloud"));
    assert.ok(rows.every((q) => q.trials.length || (!off && q.decision !== "allow")));
    assert.equal(rows.some((q) => q.decision === "block"), !off);
    await go("profiles/guests");
    await stop();
    if (off) assert.deepEqual(await follow(), rows);
  }
  assert.deepEqual(errors, []);
  console.log(engine.name(), "Rebuild status, trial creation, cleanup, shared use, enforcement and restricted logging passed");
} finally {
  await browser.close();
}
