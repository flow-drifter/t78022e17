import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { chromium } from "playwright-core";
import { preview } from "vite";

test("the embedded console shows its demo status and works under Core's CSP", async (t) => {
  const source = await readFile("../apps/picket-core/src/web/protect.rs", "utf8");
  const policy = source.match(/pub const CSP: &str = "([^"]+)"/)?.[1];
  assert.ok(policy, "Core CSP unavailable");
  const server = await preview({
    preview: { host: "127.0.0.1", port: 0, headers: { "Content-Security-Policy": policy } },
  });
  t.after(() => server.close());
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  page.on("request", (request) => {
    if (["fetch", "xhr"].includes(request.resourceType())) errors.push(request.url());
  });
  page.on("websocket", (socket) => errors.push(socket.url()));
  page.setDefaultTimeout(10000);
  for (const width of [1280, 390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    await page.goto(server.resolvedUrls.local[0] + "#profiles/default/settings");
    await page.locator(".inspector").getByText("Profile settings", { exact: true }).first().waitFor();
    await page.getByText(/Demo only · Changes do not affect Core/).waitFor();
    await page.evaluate(() => document.fonts.ready);
    const size = await page.evaluate(() => {
      const { scrollWidth, scrollHeight } = document.documentElement;
      return [scrollWidth, scrollHeight];
    });
    assert.deepEqual(size, [width, 800]);
  }
  assert.deepEqual(errors, []);
});
