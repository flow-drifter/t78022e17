import { EXAMPLE_THREATS } from "../demo/ids.ts";
// Uploads, replaces and removes a plugin, and adds a provider with it.
import assert from "node:assert/strict";
import { chromium, firefox } from "playwright-core";

const browser = await (process.argv.includes("--firefox") ? firefox : chromium).launch();
const base = new URL("../../target/console/Picket.html", import.meta.url).href;
const program = (name, size = 2_000_000) => ({ name, mimeType: "application/octet-stream", buffer: Buffer.alloc(size, 1) });

try {
  const errors = [];
  async function start(route, options = {}) {
    const page = await browser.newPage({ viewport: { width: 1366, height: 850 }, ...options });
    page.on("pageerror", (e) => errors.push(e.message));
    page.on("request", (r) => !/^(file|data|blob):/.test(r.url()) && errors.push("request " + r.url()));
    page.setDefaultTimeout(8000);
    await page.goto(base + "#" + route);
    await page.locator("main").waitFor({ state: "attached" });
    return page;
  }
  const panelOf = (page) => page.locator(".inspector").last();
  const button = (page, name) => panelOf(page).getByRole("button", { name, exact: true });
  async function choose(page, label, option) {
    await panelOf(page).getByRole("combobox", { name: label, exact: true }).click();
    await page.getByRole("option", { name: option, exact: true }).click();
  }
  async function upload(page, name) {
    await panelOf(page).getByLabel("Plugin file").setInputFiles(program(name));
    await button(page, "Upload").click();
  }
  const row = (page, name) => page.locator(".grid tbody tr").filter({ hasText: name });
  const inside = async (page) => assert.equal(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 0);

  // The list and the panel of one that waits.
  const page = await start("plugins");
  assert.match(await row(page, "Example list").innerText(), /1\.4\.0[^]*Running[^]*Example threats/);
  assert.match(await row(page, "office_lists").innerText(), /Waiting[^]*The plugin's file isn't there/);
  await row(page, "office_lists").locator("a").first().click();
  assert.match(await panelOf(page).innerText(), /This plugin can't run[^]*its providers wait/i);
  await panelOf(page).getByRole("link", { name: "Office list" }).click();
  await panelOf(page).getByText("Waiting for its plugin").waitFor();
  assert.equal(await button(page, "Check now").getAttribute("aria-disabled"), "true");
  await panelOf(page).getByRole("tab", { name: "Settings" }).click();
  assert.equal(await panelOf(page).getByLabel("List URL", { exact: true }).count(), 0);
  await panelOf(page).getByRole("link", { name: "Open plugin" }).click();
  assert.match(page.url(), /#plugins\/office_lists/);

  // What each kind of plugin used, with bars. The series and the page have to mean the same plugin.
  for (const id of ["example_list", "name_reputation"]) {
    const usage = await start(`plugins/${id}/performance`);
    for (const label of ["CPU", "Memory"]) {
      const chart = panelOf(usage).getByRole("slider", { name: "Plugin " + label, exact: true });
      await chart.waitFor();
      const bars = chart.locator(".bar-stack");
      assert.ok(await bars.count() > 0, `${id} has no bars for ${label}`);
    }
    await usage.close();
  }

  // Its log is Core's, with only its lines.
  const logs = await start("plugins/example_list");
  await panelOf(logs).getByRole("link", { name: "Plugin logs" }).click();
  await logs.getByText("entries, 12 new").first().waitFor();
  assert.deepEqual([...new Set(await logs.locator(".log-lines tbody small").allTextContents())], ["Example list · plugin"]);
  assert.match(decodeURIComponent(logs.url()), /component=plugin:example_list/);
  await logs.close();

  // Its replacement: an unusable file, then one that brings it back.
  await button(page, "Replace").click();
  await upload(page, "office_lists-broken-1.0.0");
  await panelOf(page).getByRole("progressbar").waitFor();
  await panelOf(page).getByRole("alert").filter({ hasText: "another processor" }).waitFor();
  await panelOf(page).locator('[aria-label="Choose the plugin"]:focus').waitFor();
  await upload(page, "office_lists-0.9.1");
  await panelOf(page).getByText("Older than the installed one").waitFor();
  assert.equal(await panelOf(page).getByRole("region", { name: "Check before you install" }).evaluate((el) => el === document.activeElement), true);
  await button(page, "Cancel").click();
  await panelOf(page).getByText("This plugin can't run").waitFor();
  // Closing the form gives the focus back to what opened it.
  await page.locator("button:focus", { hasText: "Replace" }).waitFor();
  await button(page, "Replace").click();
  await upload(page, "office_lists-1.0.0");
  await panelOf(page).getByText("Max age days: 30 → 14").waitFor();
  assert.equal(await panelOf(page).getByText("Secrets would go to another host").count(), 0);
  await button(page, "Install").click();
  await row(page, "office_lists").filter({ hasText: "1.0.0" }).filter({ hasText: "Running" }).waitFor();
  assert.equal(await panelOf(page).getByText("This plugin can't run").count(), 0);

  // A new plugin, with the keyboard.
  await page.getByRole("link", { name: "Upload plugin" }).focus();
  await page.keyboard.press("Enter");
  await upload(page, "example_list-1.4.0");
  await panelOf(page).getByText("This very file is installed and runs").waitFor();
  await page.keyboard.press("Tab");
  await button(page, "Done").click();
  await page.getByRole("link", { name: "Upload plugin" }).click();
  await upload(page, "example_list-2.0.0");
  await panelOf(page).getByText("That host would get the secret partner-key.").waitFor();
  await button(page, "Cancel").click();
  await page.getByRole("link", { name: "Upload plugin" }).click();
  await upload(page, "new-lists-3.1.0");
  await panelOf(page).getByText("None. This plugin is new.").waitFor();
  await button(page, "Install").press("Enter");
  await page.waitForURL(/#plugins\/new_lists/);

  // A provider with it: the form comes from the plugin's own description.
  await page.locator('.manage-nav a[href="#feed-providers"]').click();
  await page.getByRole("link", { name: "New feed provider" }).click();
  await panelOf(page).getByLabel("Name", { exact: true }).first().fill("New threats");
  await choose(page, "Source", "new_lists · plugin");
  await button(page, "Create feed provider").click();
  await panelOf(page).getByRole("alert").filter({ hasText: "Enter a value for List URL." }).waitFor();
  await panelOf(page).getByLabel("List URL", { exact: true }).fill("https://lists.example/new");
  await panelOf(page).getByLabel("Tags (optional)", { exact: true }).fill("malware\nphishing");
  await choose(page, "Access key (optional)", "Partner key");
  await choose(page, "Region", "europe");
  await button(page, "Create feed provider").click();
  await page.waitForURL(/#feed-providers\/(?!new)/);
  await panelOf(page).getByRole("tab", { name: "Settings" }).click();
  assert.equal(await panelOf(page).getByLabel("Tags (optional)", { exact: true }).inputValue(), "malware\nphishing");
  const region = panelOf(page).getByRole("group", { name: "Region · Overridden" });
  await region.getByRole("button", { name: "Reset Region to default" }).click();
  await button(page, "Apply Changes").click();
  await panelOf(page).getByRole("group", { name: "Region · Plugin default" }).waitFor();
  await button(page, "Apply Changes").waitFor({ state: "detached" });

  // The removal names who will wait. The plugin comes back with the same provider.
  await page.locator('.manage-nav a[href="#plugins"]').click();
  await row(page, "new_lists").locator("a").first().click();
  await panelOf(page).getByRole("tab", { name: "Settings" }).click();
  await button(page, "Remove plugin").click();
  const dialog = page.getByRole("dialog", { name: "Remove new_lists?" });
  assert.match(await dialog.innerText(), /New threats[^]*It waits until the plugin is uploaded again/);
  await dialog.getByRole("button", { name: "Remove", exact: true }).click();
  await row(page, "new_lists").filter({ hasText: "was removed" }).waitFor();
  await page.locator('.navlink[href="#alerts"]').click();
  await row(page, "Plugin new_lists can't run").locator("a").first().click();
  await panelOf(page).getByRole("link", { name: /^new_lists/ }).click();
  await button(page, "Replace").click();
  await upload(page, "new_lists-3.1.0");
  await button(page, "Install").click();
  await row(page, "new_lists").filter({ hasText: "Running" }).waitFor();

  // A plugin in the place of a built-in module, and the way back.
  await page.getByRole("link", { name: "Upload plugin" }).click();
  await upload(page, "github-9.0.0");
  await panelOf(page).getByText("Picket's own version, ").waitFor();
  await button(page, "Install").click();
  await panelOf(page).getByText("It runs in the place of Picket’s own version").waitFor();
  await panelOf(page).getByRole("tab", { name: "Settings" }).click();
  await button(page, "Go back to the built-in version").click();
  const back = page.getByRole("dialog", { name: "Go back to the built-in version?" });
  await back.getByRole("button", { name: "Go back", exact: true }).click();
  await row(page, "github").waitFor({ state: "detached" });
  await page.close();

  // Off and on again: the providers wait without an alert, or Picket's own version runs.
  const power = await start("plugins/example_list");
  await button(power, "Switch off").click();
  const switchOff = power.getByRole("dialog", { name: "Switch Example list off?" });
  assert.match(await switchOff.innerText(), /Example threats[^]*until the plugin is switched on/);
  // The plugin is off before the dialog has closed, which must not ask the opposite then.
  const asked = await power.evaluateHandle(() => {
    const titles = new Set();
    const look = () => titles.add(document.querySelector("[role=dialog] h2")?.textContent ?? "closed");
    look();
    new MutationObserver(look).observe(document.body, { subtree: true, childList: true, characterData: true });
    return titles;
  });
  await switchOff.getByRole("button", { name: "Switch off", exact: true }).click();
  await panelOf(power).getByText("This plugin is switched off").waitFor();
  await power.getByRole("dialog").waitFor({ state: "detached" });
  assert.deepEqual(await asked.evaluate((titles) => [...titles]), ["Switch Example list off?", "closed"]);
  // The button is another one now, and has the focus still.
  await power.locator("button:focus", { hasText: "Switch on" }).waitFor();
  await row(power, "Example list").filter({ hasText: "Switched off" }).waitFor();
  await panelOf(power).getByRole("link", { name: "Example threats" }).click();
  await panelOf(power).getByText("Its plugin is switched off").waitFor();
  await power.goto(base + "#alerts");
  assert.equal(await row(power, "Plugin Example list can't run").filter({ hasText: "Open" }).count(), 0);
  await power.goto(base + "#plugins/example_list");
  await button(power, "Switch on").press("Enter");
  await power.getByRole("dialog").getByRole("button", { name: "Switch on", exact: true }).click();
  await row(power, "Example list").filter({ hasText: "Running" }).waitFor();
  await power.close();

  // A lookup plugin: its process, its provider, a new provider, and where profiles offer them.
  const lookups = await start("plugins/name_reputation");
  assert.match(await panelOf(lookups).innerText(), /Process[^]*Running[^]*22\.0 MiB[^]*1 since Picket started/i);
  await panelOf(lookups).getByRole("link", { name: "Name reputation" }).click();
  await lookups.waitForURL(/#lookup-providers\/name-reputation/);
  await panelOf(lookups).getByRole("tab", { name: "Settings" }).click();
  assert.equal(await panelOf(lookups).getByLabel("Server", { exact: true }).inputValue(), "https://reputation.example");
  assert.equal(await panelOf(lookups).getByText(/Verdict rules|Self-test|Failure mode/).count(), 0);
  await lookups.goto(base + "#lookup-providers/new");
  await panelOf(lookups).getByLabel("Name", { exact: true }).first().fill("Second opinion");
  await choose(lookups, "Module", "Example reputation · plugin");
  await panelOf(lookups).getByLabel("Server", { exact: true }).fill("https://second.example");
  await choose(lookups, "Access key", "Partner key");
  await button(lookups, "Create lookup provider").click();
  await lookups.waitForURL(/#lookup-providers\/(?!new)/);
  await row(lookups, "Second opinion").filter({ hasText: "Example reputation · plugin" }).waitFor();
  await lookups.locator('.manage-nav a[href="#plugins"]').click();
  await row(lookups, "Example reputation").locator("a").first().click();
  await panelOf(lookups).getByRole("tab", { name: "Settings" }).click();
  await button(lookups, "Remove plugin").click();
  const removal = lookups.getByRole("dialog", { name: "Remove Example reputation?" });
  assert.match(await removal.innerText(), /2 providers[^]*They wait[^]*new names aren’t looked up until then/);
  await removal.getByRole("button", { name: "Remove", exact: true }).click();
  await lookups.locator('.navlink[href="#alerts"]').click();
  await row(lookups, "2 lookup providers wait for it").locator("a").first().click();
  await panelOf(lookups).getByRole("link", { name: /^Name reputation/ }).click();
  await panelOf(lookups).getByText("Waiting for its plugin").waitFor();
  await lookups.close();

  // On phones everything fits, and a touch is enough.
  for (const width of [320, 390]) {
    const phone = await start("plugins", { viewport: { width, height: 740 }, ...(process.argv.includes("--firefox") ? {} : { isMobile: true }), hasTouch: true });
    await inside(phone);
    for (const route of ["plugins/office_lists", "plugins/example_list/settings", "plugins/new", `feed-providers/${EXAMPLE_THREATS}/settings`, "plugins/name_reputation", "lookup-providers/name-reputation/settings"]) {
      await phone.goto(base + "#" + route);
      await panelOf(phone).waitFor();
      await inside(phone);
      const wide = await panelOf(phone).evaluate((panel) => {
        const right = panel.getBoundingClientRect().right;
        return [...panel.querySelectorAll("button, input, textarea, p, dd, pre")].filter((el) => el.getBoundingClientRect().right > right + 1).map((el) => el.outerHTML.slice(0, 90));
      });
      assert.deepEqual(wide, [], `${route} at ${width}px`);
    }
    await phone.close();
  }

  assert.deepEqual(errors, []);
} finally {
  await browser.close();
}
