// Offline feed trials use the same profile, bundle and log screens as ordinary trials.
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
    assert.match(await panel.innerText(), /only blocked and problem queries/);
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
  assert.deepEqual(errors, []);
  console.log(engine.name(), "Rebuild status, trial creation, cleanup, shared use and both enforcement paths passed");
} finally {
  await browser.close();
}
