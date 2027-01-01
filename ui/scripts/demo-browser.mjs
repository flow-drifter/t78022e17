// The demo for its browser tests: the live console in front of the simulated Core (simulator/), built and served with
// Core's Content-Security-Policy.
import assert from "node:assert/strict";
import { readFile, rm } from "node:fs/promises";
import path from "node:path";
import { after, before } from "node:test";
import { chromium } from "playwright-core";
import { build, preview } from "vite";

const mode = "demo";
/** A folder of its own, so that two runs at once don't share one. */
const outDir = path.resolve(`../target/demo-${process.pid}`);

/** Where the demo is served, once the tests start. */
export const demo = { url: "" };
let server;
let browser;

before(async () => {
  const source = await readFile("../apps/picket-core/src/web/protect.rs", "utf8");
  const policy = source.match(/pub const CSP: &str = "([^"]+)"/)?.[1];
  assert.ok(policy, "Core CSP unavailable");
  await build({ mode, logLevel: "silent", build: { outDir } });
  server = await preview({ mode, build: { outDir }, preview: { host: "127.0.0.1", port: 0, headers: { "Content-Security-Policy": policy } } });
  demo.url = server.resolvedUrls.local[0].replace(/\/$/, "");
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  await server?.close();
  await rm(outDir, { recursive: true, force: true });
});

/** Of every tab: the query log is made from the clock, so each run shows the same queries. Timers run on. */
const NOW = new Date("2026-12-29T10:30:00Z");

/** A tab that notes what goes wrong in it, and everything it asks a server for but the page itself. */
export async function open(t, { from = browser, ...options } = {}) {
  const context = await from.newContext({ viewport: { width: 1280, height: 800 }, timezoneId: "UTC", ...options });
  t.after(() => context.close());
  await context.clock.setFixedTime(NOW);
  const page = await context.newPage();
  const errors = [];
  const note = (text) => errors.push(`${page.url().slice(demo.url.length)}: ${text}`);
  page.on("pageerror", (error) => note(error.message));
  page.on("console", (message) => message.type() === "error" && note(message.text()));
  page.on("request", (request) => ["fetch", "xhr"].includes(request.resourceType()) && note(`asked for ${request.url()}`));
  page.on("websocket", (socket) => note(`opened ${socket.url()}`));
  page.setDefaultTimeout(15_000);
  return { page, errors };
}

/** Goes to an address as a click on a link does, and waits until the page has what it shows. */
export async function go(page, address) {
  await page.evaluate((to) => {
    history.pushState(null, "", to);
    dispatchEvent(new PopStateEvent("popstate", { state: null }));
  }, address);
  await loaded(page);
}

export async function loaded(page) {
  // Where there is no room for both, the panel takes the place of the page.
  await page.locator("main.workspace h1, aside.inspector .panel-head").filter({ visible: true }).first().waitFor();
  const loading = "[aria-busy=true], .skeleton, .placeholder";
  await page.waitForFunction((busy) => ![...document.querySelectorAll(busy)].some((el) => el.checkVisibility()), loading).catch((error) => {
    throw new Error(`${page.url()} still loads`, { cause: error });
  });
}
