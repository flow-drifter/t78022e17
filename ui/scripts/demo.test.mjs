// The demo in Chromium: the live console in front of the simulated Core (simulator/), built and served with Core's
// Content-Security-Policy. No request may leave the page, and no page may ask for what the simulator doesn't have.
import assert from "node:assert/strict";
import { readFile, rm } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { after, before, test } from "node:test";
import { chromium } from "playwright-core";
import { build, preview } from "vite";

const mode = "demo";
/** A folder of its own, so that two runs at once don't share one. */
const outDir = path.resolve(`../target/demo-${process.pid}`);
const PAGES = [
  "overview", "queries", "alerts", "client-devices", "unifi-devices", "networks", "profiles", "feeds", "bundles", "feed-providers", "lookup-providers",
  "browser-integration", "ids-integration", "upstreams", "upstream-groups", "forward-zones", "trust-stores", "lan-ca", "status", "diagnostics", "settings",
  "administration", "backup", "plugins", "proxies", "secrets", "sqs-queues",
];
/** Tabs of the browser that work at the same time. */
const TABS = 4;

let server;
let url;
let browser;

before(async () => {
  const source = await readFile("../apps/picket-core/src/web/protect.rs", "utf8");
  const policy = source.match(/pub const CSP: &str = "([^"]+)"/)?.[1];
  assert.ok(policy, "Core CSP unavailable");
  await build({ mode, logLevel: "silent", build: { outDir } });
  server = await preview({ mode, build: { outDir }, preview: { host: "127.0.0.1", port: 0, headers: { "Content-Security-Policy": policy } } });
  url = server.resolvedUrls.local[0].replace(/\/$/, "");
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  await server?.close();
  await rm(outDir, { recursive: true, force: true });
});

/** A tab that notes what goes wrong in it, and everything it asks a server for but the page itself. */
async function open(t, options = {}) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 }, ...options });
  t.after(() => context.close());
  const page = await context.newPage();
  const errors = [];
  const note = (text) => errors.push(`${page.url().slice(url.length)}: ${text}`);
  page.on("pageerror", (error) => note(error.message));
  page.on("console", (message) => message.type() === "error" && note(message.text()));
  page.on("request", (request) => ["fetch", "xhr"].includes(request.resourceType()) && note(`asked for ${request.url()}`));
  page.on("websocket", (socket) => note(`opened ${socket.url()}`));
  page.setDefaultTimeout(15_000);
  return { page, errors };
}

/** Goes to an address as a click on a link does, and waits until the page has what it shows. */
async function go(page, address) {
  await page.evaluate((to) => {
    history.pushState(null, "", to);
    dispatchEvent(new PopStateEvent("popstate", { state: null }));
  }, address);
  await loaded(page);
}

async function loaded(page) {
  await page.locator("main.workspace h1").waitFor();
  const loading = "[aria-busy=true], .skeleton, .placeholder";
  await page.waitForFunction((busy) => ![...document.querySelectorAll(busy)].some((el) => el.checkVisibility()), loading).catch((error) => {
    throw new Error(`${page.url()} still loads`, { cause: error });
  });
}

const chooseSample = (page, name) =>
  page.locator(".avatar").click().then(() => page.getByRole("menuitemradio", { name, exact: true }).click());

/** What nobody should read on a page: the traces of a missing value, and notes that a read failed. */
const unreadable = (page) => page.evaluate(() => {
  const found = document.body.innerText.match(/\bNaN\b|\bundefined\b|\[object Object\]|Invalid Date|Could not (?:load|read)[^\n]*/g) ?? [];
  const wide = document.documentElement.scrollWidth - innerWidth;
  return wide > 0 ? [...found, `${wide}px too wide`] : found;
});

for (const sample of ["basic", "full", "new", "outage"]) {
  test(`every page and its records open with the sample "${sample}"`, async (t) => {
    const waiting = [...PAGES];
    const problems = [];
    const visit = async () => {
      const { page, errors } = await open(t);
      await page.goto(`${url}/overview?sample=${sample}`);
      await loaded(page);
      for (let slug = waiting.shift(); slug; slug = waiting.shift()) {
        await go(page, `/${slug}`);
        problems.push(...(await unreadable(page)).map((p) => `/${slug}: ${p}`));
        const links = await page.locator("main.workspace tbody a.row-link").evaluateAll((rows) => rows.map((a) => a.getAttribute("href")));
        for (const href of new Set([links[0], links.at(-1)].filter(Boolean))) {
          await go(page, href);
          await page.locator("aside.inspector").waitFor();
          const tabs = page.locator("aside.inspector [role=tab]");
          for (let i = 0; i < (await tabs.count()); i++) {
            await tabs.nth(i).click();
            await loaded(page);
            problems.push(...(await unreadable(page)).map((p) => `${href} tab ${i + 1}: ${p}`));
          }
        }
      }
      problems.push(...errors);
    };
    await Promise.all(Array.from({ length: TABS }, visit));
    assert.deepEqual(problems, []);
  });
}

test("the account menu chooses the sample data, which a reload keeps and a reset starts again", async (t) => {
  const { page, errors } = await open(t);
  await page.goto(url + "/feeds?sample=new");
  await loaded(page);
  assert.equal(new URL(page.url()).search, "", "the choice doesn't stay in the address");
  const rows = () => page.locator("main.workspace tbody tr").count();
  const before = await rows();
  await chooseSample(page, "Full");
  await page.waitForFunction((n) => document.querySelectorAll("main.workspace tbody tr").length > n + 20, before);
  await page.reload();
  await loaded(page);
  assert.ok((await rows()) > before + 20, "a reload keeps the sample");

  await go(page, "/profiles/kids/settings");
  await page.locator("aside.inspector input").first().fill("Children");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.locator("main.workspace tbody").getByText("Children", { exact: true }).waitFor();
  await page.locator(".avatar").click();
  await page.getByRole("menuitem", { name: "Reset demo data" }).click();
  await page.locator("main.workspace tbody").getByText("Kids", { exact: true }).waitFor();
  assert.deepEqual(errors, []);
});

test("the account menu makes reads fail, saves conflict and Core unreachable, and ends it again", async (t) => {
  const { page } = await open(t);
  await page.goto(url + "/profiles/kids/settings?sample=basic");
  await loaded(page);
  const toggle = async (name) => {
    await page.locator(".avatar").click();
    await page.getByRole("menuitemcheckbox", { name, exact: true }).click();
    await page.keyboard.press("Escape");
  };
  await toggle("Saves conflict");
  await page.locator("aside.inspector input").nth(1).fill("children");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.locator("aside.inspector").getByRole("alert").filter({ hasText: /changed/i }).first().waitFor();
  // The menu knows it when it opens again.
  await page.locator(".avatar").click();
  assert.equal(await page.getByRole("menuitemcheckbox", { name: "Saves conflict", exact: true }).getAttribute("aria-checked"), "true");
  await page.keyboard.press("Escape");
  await toggle("Saves conflict");

  await page.goto(url + "/feeds");
  await loaded(page);
  await toggle("Reads fail");
  await page.reload();
  await page.getByText("Could not load feeds").waitFor();
  await toggle("Reads fail");
  await page.getByRole("button", { name: "Retry" }).first().click();
  await page.locator("main.workspace tbody tr").first().waitFor();

  await toggle("Core unreachable");
  await go(page, "/networks").catch(() => {});
  await page.getByText("Picket Core can't be reached").first().waitFor();
  // A reload starts the page again, which needs Core.
  await page.reload();
  await loaded(page);
});

test("a list keeps its columns over a reload, and the arrow keys open the next record at the same place", async (t) => {
  const { page, errors } = await open(t);
  await page.goto(url + "/feeds?sample=full");
  await loaded(page);
  const heading = (name) => page.locator("main.workspace th", { hasText: name });
  await page.getByRole("button", { name: "Columns" }).click();
  await page.getByRole("switch", { name: "Category" }).press("Space");
  await heading("Category").waitFor({ state: "hidden" });
  await page.reload();
  await loaded(page);
  assert.equal(await heading("Category").isVisible(), false);
  assert.ok(await heading("Source").isVisible());
  // At phone width the list chooses its columns, as there is no menu to bring one back.
  await page.getByRole("button", { name: "Columns" }).click();
  await page.getByRole("switch", { name: "Status" }).press("Space");
  await heading("Status").waitFor({ state: "hidden" });
  await page.keyboard.press("Escape");
  await page.setViewportSize({ width: 390, height: 800 });
  await heading("Status").waitFor();
  assert.equal(await page.getByRole("button", { name: "Columns" }).isVisible(), false);
  await page.setViewportSize({ width: 1280, height: 800 });
  await heading("Status").waitFor({ state: "hidden" });
  await page.getByRole("button", { name: "Columns" }).click();
  await page.getByRole("dialog", { name: "Columns" }).getByRole("button", { name: "Reset" }).click();
  await heading("Category").waitFor();
  await page.keyboard.press("Escape");

  const body = page.locator("aside.inspector .tab-body:not([inert]):not([hidden])");
  await page.locator("main.workspace tbody tr").first().locator("td").nth(1).click();
  await page.locator("aside.inspector").getByRole("tab", { name: "Settings" }).click();
  await loaded(page);
  await body.evaluate((el) => { el.scrollTop = 200; });
  await page.locator("main.workspace tbody tr").nth(1).locator("td").nth(1).click();
  for (let i = 0; i < 20; i++) await page.keyboard.press("ArrowDown");
  await loaded(page);
  const row = page.locator("main.workspace tr[aria-selected=true]");
  assert.equal(await row.evaluate((el) => el.sectionRowIndex), 21);
  const [seen, pane] = [await row.boundingBox(), await page.locator("main.workspace .grid-scroll").boundingBox()];
  assert.ok(seen.y >= pane.y && seen.y + seen.height <= pane.y + pane.height + 1, "the selected row is in sight");
  await page.waitForFunction(() => document.querySelector("aside.inspector .tab-body:not([inert]):not([hidden])").scrollTop === 200);
  assert.deepEqual(errors, []);
});

test("short lists can be filtered, the search opens the exact name, and the disk warning says when it was raised", async (t) => {
  const { page, errors } = await open(t);
  await page.goto(url + "/proxies?sample=full");
  await loaded(page);
  const rows = page.locator("main.workspace tbody tr");
  const all = await rows.count();
  const filter = page.getByRole("button", { name: "Filter", exact: true });
  await filter.click();
  await page.getByRole("group", { name: "Filter by protocol" }).getByRole("button", { name: "SOCKS5" }).click();
  await page.waitForFunction((n) => document.querySelectorAll("main.workspace tbody tr").length < n, all);
  await page.reload();
  await loaded(page);
  const filtered = await rows.allInnerTexts();
  assert.ok(filtered.length > 0 && filtered.every((text) => text.includes("SOCKS5")), filtered.join("\n"));
  await page.getByRole("button", { name: "Clear protocol filter SOCKS5" }).click();
  await page.waitForFunction((n) => document.querySelectorAll("main.workspace tbody tr").length === n, all);

  await page.keyboard.press("Control+k");
  await page.getByLabel("Search everywhere").fill("default");
  await page.locator(".finder .matches a", { hasText: "Profile" }).first().waitFor();
  await page.keyboard.press("Enter");
  await page.waitForURL("**/profiles/default");
  await page.waitForFunction(() => document.activeElement?.getAttribute("aria-label") === "Close details");

  // A draft that would be lost is asked about, and has the focus again when it is kept.
  await page.locator("aside.inspector").getByRole("tab", { name: "Settings" }).click();
  const name = page.locator("aside.inspector").getByLabel("Profile name");
  await name.fill("Unfinished");
  await page.keyboard.press("Control+k");
  await page.getByLabel("Search everywhere").fill("feeds");
  await page.keyboard.press("Enter");
  await page.getByRole("button", { name: "Keep editing" }).click();
  await page.waitForFunction(() => document.activeElement?.getAttribute("aria-label") === "Profile name");
  await page.locator("aside.inspector").getByRole("button", { name: "Cancel" }).click();

  await go(page, "/status");
  await page.locator("summary", { hasText: "Storage" }).click();
  await page.getByText(/This was last raised .+ ago\. The numbers below are the latest reading\./).waitFor();
  assert.deepEqual(errors, []);
});

test("the files of Core's downloads port are saved here, and no click leaves the page", async (t) => {
  const { page, errors } = await open(t);
  const left = [];
  page.on("request", (request) => new URL(request.url()).origin !== url && /^http/.test(request.url()) && left.push(request.url()));
  await page.goto(url + "/browser-integration");
  await loaded(page);
  const saved = page.waitForEvent("download");
  await page.locator("main.workspace a[download]").first().click();
  assert.match((await saved).url(), /^blob:/);
  assert.equal(new URL(page.url()).pathname, "/browser-integration");
  assert.deepEqual([left, errors], [[], []]);
});

test("signing out asks for a password, and any but a wrong one signs in", async (t) => {
  const { page } = await open(t);
  await page.goto(url + "/feeds?sample=basic");
  await loaded(page);
  await page.locator(".avatar").click();
  await page.getByRole("menuitem", { name: "Log out" }).click();
  await page.getByLabel("Password").fill("wrong");
  await page.keyboard.press("Enter");
  await page.getByText("Sign-in failed").waitFor();
  await page.getByLabel("Password").fill("demo");
  await page.keyboard.press("Enter");
  await loaded(page);
  assert.equal(await page.getByLabel("Password").count(), 0);
});

test("the offline file works from disk: pages, history, a new tab, a reload, the account menu and a download, without a request", async (t) => {
  const folder = `${outDir}-offline`;
  t.after(() => rm(folder, { recursive: true, force: true }));
  await build({ configFile: "simulator/offline.config.ts", logLevel: "silent", build: { outDir: folder } });
  const file = pathToFileURL(path.join(folder, "Picket.html")).href;
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  t.after(() => context.close());
  const problems = [];
  const inside = (address) => /^(?:data|blob):/.test(address) || address.split("#", 1)[0] === file;
  context.on("request", (request) => !inside(request.url()) && problems.push(`asked for ${request.url()}`));
  context.on("console", (message) => message.type() === "error" && problems.push(message.text()));
  context.on("weberror", (error) => problems.push(error.error().message));
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);
  const address = (tab = page) => tab.url().slice(file.length);
  const heading = (tab = page) => tab.locator("main.workspace h1").innerText();

  await page.goto(file);
  await loaded(page);
  assert.equal(await heading(), "Overview");
  const titles = new Set();
  for (const slug of PAGES) {
    await go(page, `#/${slug}`);
    titles.add(await heading());
    problems.push(...(await unreadable(page)).map((p) => `/${slug}: ${p}`));
  }
  assert.equal(titles.size, PAGES.length, "each address opens its own page");

  await go(page, "#/feeds");
  const feed = page.locator("main.workspace tbody a.row-link").first();
  const href = await feed.getAttribute("href");
  assert.match(href, /^#\/feeds\/./);
  const [tab] = await Promise.all([context.waitForEvent("page"), feed.click({ modifiers: ["ControlOrMeta"] })]);
  await tab.locator("aside.inspector").waitFor();
  assert.equal(address(tab), href);
  await tab.close();

  await feed.click();
  const panel = page.locator("aside.inspector");
  await panel.waitFor();
  assert.equal(address(), href);
  await page.goBack();
  await panel.waitFor({ state: "detached" });
  assert.equal(address(), "#/feeds");
  await page.goForward();
  await panel.waitFor();
  await page.reload();
  await panel.waitFor();
  assert.equal(address(), href);

  const before = await page.locator("main.workspace tbody tr").count();
  await chooseSample(page, "Full");
  await page.waitForFunction((n) => document.querySelectorAll("main.workspace tbody tr").length > n + 20, before);
  await go(page, "#/browser-integration");
  const [saved] = await Promise.all([page.waitForEvent("download"), page.locator("main.workspace a[download]").first().click()]);
  assert.match(saved.url(), /^blob:/);
  assert.deepEqual(problems, []);
});
