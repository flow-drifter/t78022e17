import assert from "node:assert/strict";
import { readdir, readFile, rm, stat } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { chromium } from "playwright-core";
import { build, preview } from "vite";

const FORBIDDEN_DEMO_MARKERS = [
  "demo-notice",
  "Demo only · Changes do not affect Core",
  "Reset demo data",
  "Log back in as Admin",
  "Family tablet",
  "garage-gateway",
  "EXAMPLEPARTNERKEY01",
  "Picket · Demo",
];

test("the live ui/dist bundle excludes demo data, keeps external assets and licenses, and works under Core's CSP", async (t) => {
  const distDir = path.resolve("dist");
  const indexHtml = await readFile(path.join(distDir, "index.html"), "utf8");
  assert.ok(await stat(path.join(distDir, "Inter-LICENSE.txt")), "Inter-LICENSE.txt missing from ui/dist");
  assert.ok(await stat(path.join(distDir, "favicon.svg")), "favicon.svg missing from ui/dist");
  assert.doesNotMatch(indexHtml, /data:(font|application|text)\//i, "Assets must not be inlined as data URIs");

  const assetFiles = await readdir(path.join(distDir, "assets"));
  assert.ok(assetFiles.some((f) => f.endsWith(".js")), "External hashed JS asset missing");
  assert.ok(assetFiles.some((f) => f.endsWith(".css")), "External hashed CSS asset missing");
  assert.ok(assetFiles.some((f) => f.endsWith(".woff2")), "External hashed woff2 font asset missing");

  // Inspect built HTML, JS, and CSS for any leaked demo strings or notice markup.
  const filesToScan = [
    path.join(distDir, "index.html"),
    ...assetFiles.filter((f) => /\.(js|css)$/.test(f)).map((f) => path.join(distDir, "assets", f)),
  ];
  for (const file of filesToScan) {
    const content = await readFile(file, "utf8");
    for (const marker of FORBIDDEN_DEMO_MARKERS) {
      assert.equal(content.includes(marker), false, `Demo marker ${JSON.stringify(marker)} leaked into ${file}`);
    }
    if (file.endsWith(".css")) {
      assert.doesNotMatch(content, /url\(["']?data:font/i, "Font must stay external (assetsInlineLimit: 0)");
    }
  }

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
  page.setDefaultTimeout(10000);

  let signedIn = false;
  let savedTheme = null;
  await page.routeWebSocket("**/api/ui/v1/events", (ws) => {
    ws.send(JSON.stringify({ type: "hello", dataset: "d-layout-1", version: "0.2.0" }));
  });
  await page.route("**/api/ui/v1/**", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const apiPath = url.pathname.slice("/api/ui/v1".length);
    const json = (status, body) =>
      route.fulfill({
        status,
        headers: { "content-type": "application/json" },
        body: status === 204 ? "" : JSON.stringify(body),
      });

    if (apiPath === "/session" && req.method() === "POST") {
      signedIn = true;
      return json(200, {
        user: "admin",
        provider: "local",
        created_at: "2026-11-24T01:00:00Z",
        expires_at: "2026-11-24T13:00:00Z",
        idle_timeout_s: 3600,
        id: "layout-session-1",
      });
    }
    if (apiPath === "/session" && req.method() === "DELETE") {
      signedIn = false;
      return json(204, undefined);
    }
    if (!signedIn) {
      return json(401, { error: { code: "unauthenticated", message: "sign in first" } });
    }
    if (apiPath === "/session" && req.method() === "GET") {
      return json(200, {
        user: "admin",
        provider: "local",
        created_at: "2026-11-24T01:00:00Z",
        expires_at: "2026-11-24T13:00:00Z",
        idle_timeout_s: 3600,
        id: "layout-session-1",
      });
    }
    if (apiPath === "/account" && req.method() === "GET") {
      return json(200, {
        user: "admin",
        provider: "local",
        initial_password: false,
        password_changed_at: "2026-11-24T01:00:00Z",
        theme: savedTheme,
      });
    }
    if (apiPath === "/account/preferences" && req.method() === "PUT") {
      const body = req.postDataJSON();
      savedTheme = body.theme ?? null;
      return json(200, {
        user: "admin",
        provider: "local",
        initial_password: false,
        password_changed_at: "2026-11-24T01:00:00Z",
        theme: savedTheme,
      });
    }
    if (apiPath === "/identity") {
      return json(200, {
        instance_id: "layout-inst-1",
        fingerprint: "SHA256:layouttest",
        dataset: "d-layout-1",
        version: "0.2.0",
        plain_http: false,
        lanca_zones: ["home.arpa"],
        services: { downloads: "", root: "", downloads_http: null, metrics: null },
      });
    }
    if (apiPath === "/settings") {
      return json(200, {
        version: "v1",
        stored: [],
        release_keys: ["RWLayoutKey1"],
        settings: {
          web: { port: 8443, session_idle: "1h", session_lifetime: "12h", names: ["picket.home.arpa"] },
          downloads: { port: 8444 },
          edge_api: { port: 8445 },
          edge_dns: { name: "dns.home.arpa" },
        },
        lanca: { zones: ["home.arpa"], fingerprint: "SHA256:layout", clock_synced: true, listeners: [] },
      });
    }
    if (apiPath === "/alerts" || apiPath === "/edges" || apiPath === "/bundles" || apiPath === "/lookup-providers") {
      return json(200, { items: [], next_cursor: null });
    }
    if (apiPath === "/bundle-status") {
      return json(200, []);
    }
    if (apiPath === "/diagnostics/core") {
      return json(200, { items: [], next_cursor: null, gap: null });
    }
    return json(404, { error: { code: "not_found", message: "not found" } });
  });

  const baseUrl = server.resolvedUrls.local[0].replace(/\/$/, "");

  // Verify signed-out layout across desktop, tablet/phone, and 320px narrow viewports.
  for (const width of [1280, 390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    await page.goto(baseUrl + "/");
    await page.getByRole("heading", { name: "Sign in to Picket" }).waitFor();
    assert.equal(await page.locator("#demo-notice").count(), 0);
    await page.evaluate(() => document.fonts.ready);
    const size = await page.evaluate(() => [
      document.documentElement.scrollWidth,
      document.documentElement.scrollHeight,
    ]);
    assert.deepEqual(size, [width, 800], `Signed-out overflow at width ${width}`);
  }

  // Sign in and verify live screens across widths and routes under Core's CSP.
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.getByLabel("Password").fill("test-pass");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Overview" }).waitFor();

  for (const [routePath, heading] of [
    ["/overview", "Overview"],
    ["/alerts", "Alerts"],
    ["/admin", "Administration"],
    ["/diagnostics/core", "Diagnostics"],
    ["/unifi", "UniFi Devices"],
    ["/profiles", "Profiles"],
    ["/unknown-route", "Page not found"],
  ]) {
    for (const width of routePath === "/admin" || routePath === "/overview" ? [1280, 390, 320] : [1280]) {
      await page.setViewportSize({ width, height: 800 });
      await page.goto(baseUrl + routePath);
      await page.getByRole("heading", { name: heading, level: 1 }).waitFor();
      assert.equal(await page.locator("#demo-notice").count(), 0);
      assert.equal(await page.locator(".demo").count(), 0);
      await page.evaluate(() => document.fonts.ready);
      const size = await page.evaluate(() => [
        document.documentElement.scrollWidth,
        document.documentElement.scrollHeight,
      ]);
      assert.deepEqual(size, [width, 800], `Overflow on ${routePath} at width ${width}`);
    }
  }

  // The three signed-out page loads each make one expected GET /session check that returns 401.
  const expectedSignedOut401s = errors.filter((e) => /status of 401 \(Unauthorized\)/.test(e));
  assert.equal(expectedSignedOut401s.length, 3, `Unexpected 401 count: ${JSON.stringify(errors)}`);
  const realErrors = errors.filter((e) => !/status of 401 \(Unauthorized\)/.test(e));
  assert.deepEqual(realErrors, []);
});

test("the demo preview build selects the demo entry, makes no API or WebSocket requests, and fits Core's CSP", async (t) => {
  const source = await readFile("../apps/picket-core/src/web/protect.rs", "utf8");
  const policy = source.match(/pub const CSP: &str = "([^"]+)"/)?.[1];
  assert.ok(policy, "Core CSP unavailable");

  const distDemo = path.resolve("dist-demo");
  t.after(() => rm(distDemo, { recursive: true, force: true }));
  await build({ mode: "demo", logLevel: "silent" });

  const server = await preview({
    mode: "demo",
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
    assert.equal(await page.locator(".demo").textContent(), "Demo");
    await page.evaluate(() => document.fonts.ready);
    const size = await page.evaluate(() => [
      document.documentElement.scrollWidth,
      document.documentElement.scrollHeight,
    ]);
    assert.deepEqual(size, [width, 800], `Demo preview overflow at width ${width}`);
  }
  assert.deepEqual(errors, []);
});
