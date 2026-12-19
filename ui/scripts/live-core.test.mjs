// End-to-end browser verification of the embedded live console against a real picket-core binary.
// Run after `npm run build` and rebuilding `picket-core` so Core embeds the fresh ui/dist:
//   node --test scripts/live-core.test.mjs
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { access, mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { chromium } from "playwright-core";

const CORE_BIN = process.env.PICKET_CORE_BIN || path.resolve("../target/debug/picket-core");

async function startCore(dataDir) {
  execFileSync(CORE_BIN, ["init", "--data-dir", dataDir, "--web-addresses", "127.0.0.1"], {
    stdio: "pipe",
  });
  const initPasswordPath = path.join(dataDir, "initial-password");
  const initialPassword = (await readFile(initPasswordPath, "utf8")).trim();
  assert.ok(initialPassword.length > 0, "initial-password should be non-empty");

  const child = spawn(CORE_BIN, ["run", "--any-port", "--data-dir", dataDir], {
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, RUST_LOG: "info" },
  });

  const adminUrl = await new Promise((resolve, reject) => {
    let logs = "";
    const timer = setTimeout(() => {
      reject(new Error(`picket-core did not start in time. Logs:\n${logs}`));
    }, 30_000);
    const onData = (chunk) => {
      logs += chunk.toString("utf8");
      const m = /admin:\s*(?:\[::\]|0\.0\.0\.0|127\.0\.0\.1|\[::1\]):(\d+)/.exec(logs);
      if (m && /picket-core started/.test(logs)) {
        clearTimeout(timer);
        resolve(`https://127.0.0.1:${m[1]}`);
      }
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`picket-core exited early with code ${code}. Logs:\n${logs}`));
    });
  });

  return {
    adminUrl,
    initialPassword,
    initPasswordPath,
    stop: async () => {
      if (child.exitCode === null) {
        child.kill("SIGTERM");
        await new Promise((r) => child.once("exit", r));
      }
    },
  };
}

test("embedded live UI completes first login, short password setup, theme save, settings save, feed edits, diagnostics, WS events, and logout against real picket-core", async (t) => {
  await access(CORE_BIN);
  const tmpBase = path.resolve("../target/tmp");
  await mkdir(tmpBase, { recursive: true });
  const dataDir = await mkdtemp(path.join(tmpBase, "live-core-e2e-"));
  t.after(() => rm(dataDir, { recursive: true, force: true }));

  const core = await startCore(dataDir);
  t.after(() => core.stop());

  const browser = await chromium.launch();
  t.after(() => browser.close());

  const context = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: "light" });
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);

  const errors = [];
  const wsUrls = [];
  const status401 = [];
  const status422 = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  page.on("response", (res) => {
    const url = new URL(res.url());
    if (res.status() === 401) {
      status401.push(`${res.request().method()} ${url.pathname}`);
    } else if (res.status() === 422) {
      const historicalTag = url.searchParams.get("from")?.startsWith("2020-01-01") ? " (outside retention)" : "";
      status422.push(`${res.request().method()} ${url.pathname}${historicalTag}`);
    }
  });
  page.on("websocket", (ws) => wsUrls.push(ws.url()));

  // 1. Embedded index serves with Core's real CSP, external assets, no demo notice, and 404 on missing asset.
  const indexRes = await page.goto(core.adminUrl + "/");
  assert.ok(indexRes);
  assert.equal(indexRes.status(), 200);
  const csp = indexRes.headers()["content-security-policy"] ?? "";
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /connect-src 'self'/);

  const missingAssetRes = await page.request.get(core.adminUrl + "/assets/definitely-missing-file.js");
  assert.equal(missingAssetRes.status(), 404);

  await page.getByRole("heading", { name: "Sign in to Picket" }).waitFor();
  assert.equal(await page.locator("#demo-notice").count(), 0);
  assert.equal(await page.locator('html[data-theme="light"]').count(), 1);

  // 2. First login with generated initial-password -> FirstRunSetup -> set short password (no 12-char floor).
  await page.getByLabel("Password").fill(core.initialPassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Set administrator password" }).waitFor();

  const shortPassword = "short!";
  await page.getByLabel("Current password", { exact: true }).fill(core.initialPassword);
  await page.getByLabel("New password", { exact: true }).fill(shortPassword);
  await page.getByLabel("Confirm new password", { exact: true }).fill(shortPassword);
  await page.getByRole("button", { name: "Change password" }).click();

  await page.getByRole("heading", { name: "Overview" }).waitFor();
  // Core deletes initial-password once changed.
  await assert.rejects(() => access(core.initPasswordPath));

  // Verify live WebSocket connected to Core's /api/ui/v1/events.
  await page.waitForFunction(() => !document.querySelector(".live-status"));
  assert.ok(wsUrls.some((u) => u.endsWith("/api/ui/v1/events")), `Expected WS /events, got ${wsUrls.join(", ")}`);

  // 3. Save Dark theme on account, await the PUT, reload page, verify persistence from Core.
  const themeSaved = page.waitForResponse(
    (res) =>
      res.request().method() === "PUT" &&
      new URL(res.url()).pathname === "/api/ui/v1/account/preferences" &&
      res.status() === 200,
  );
  await page.getByRole("button", { name: "Switch theme" }).click();
  await page.getByRole("menuitemradio", { name: "Dark" }).click();
  await themeSaved;
  await page.locator('html[data-theme="dark"]').waitFor();
  await page.reload();
  await page.getByRole("heading", { name: "Overview" }).waitFor();
  await page.locator('html[data-theme="dark"]').waitFor();

  // 4. Save real session limit in Administration, reload to verify persistence, test inline validation failure,
  //    and verify an independent Core settings update pushes to the mounted screen over WebSocket without reload.
  await page.goto(core.adminUrl + "/admin");
  await page.getByRole("heading", { name: "Administration" }).waitFor();
  const idleInput = page.getByRole("spinbutton", { name: "Idle timeout (minutes)" });
  await idleInput.waitFor();
  await idleInput.fill("900");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.locator(".field-error", { hasText: /must be at least web\.session_idle/i }).waitFor();

  await idleInput.fill("90");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.getByText("Changes saved").waitFor();

  await page.reload();
  await page.getByRole("heading", { name: "Administration" }).waitFor();
  assert.equal(await page.getByRole("spinbutton", { name: "Idle timeout (minutes)" }).inputValue(), "90");

  // 4b. Verify real WebSocket event invalidation updates a mounted live screen without reload:
  //     create a manual feed + bundle, open /bundles/e2e-block, then independently save a rule
  //     to the feed so Core rebuilds the bundle and pushes a bundle_version WS frame.
  const createFeed = await page.request.post(core.adminUrl + "/api/ui/v1/feeds", {
    headers: { "X-Picket-UI": "1", "Content-Type": "application/json" },
    data: { id: "e2e-manual", name: "E2E manual", format: "plain" },
  });
  assert.equal(createFeed.status(), 201, await createFeed.text());
  const createBundle = await page.request.post(core.adminUrl + "/api/ui/v1/bundles", {
    headers: { "X-Picket-UI": "1", "Content-Type": "application/json" },
    data: { id: "e2e-block", name: "E2E block", purpose: "block", feeds: [{ feed: "e2e-manual" }] },
  });
  assert.equal(createBundle.status(), 201, await createBundle.text());

  await page.goto(core.adminUrl + "/bundles/e2e-block?q=e2e");
  await page.getByRole("heading", { name: "Bundles" }).waitFor();
  await page.waitForFunction(() => !document.querySelector(".live-status"));
  await page.locator(".inspector").getByText("Bundle details").waitFor();
  assert.equal(await page.locator(".inspector .identity h2").innerText(), "Block bundle");

  const readBundleVersion = () =>
    page.evaluate(() => {
      for (const row of document.querySelectorAll(".inspector .facts > div")) {
        const dt = row.querySelector("dt")?.textContent?.trim();
        if (dt === "Version") return row.querySelector("dd")?.textContent?.trim() ?? "";
      }
      return "";
    });
  const versionBefore = await readBundleVersion();

  const saveRule = await page.request.put(core.adminUrl + "/api/ui/v1/feeds/e2e-manual/file", {
    headers: { "X-Picket-UI": "1", "Content-Type": "text/plain" },
    data: "blocked.example\n",
  });
  assert.equal(saveRule.status(), 200);

  // Wait for Core's real WS event to invalidate bundle-status and render the new build version without reload.
  await page.waitForFunction((prev) => {
    for (const row of document.querySelectorAll(".inspector .facts > div")) {
      const dt = row.querySelector("dt")?.textContent?.trim();
      if (dt === "Version") {
        const cur = row.querySelector("dd")?.textContent?.trim() ?? "";
        return cur.length > 0 && cur !== "—" && cur !== prev;
      }
    }
    return false;
  }, versionBefore);
  // WS refresh preserved URL search and selection.
  assert.equal(new URL(page.url()).pathname + new URL(page.url()).search, "/bundles/e2e-block?q=e2e");

  // 4c. Repeat key verify-links.mjs checks against live Core routes: middle-click new tab, search/filter reload,
  //     Back navigation, live Finder middle-click, and exact timestamps without per-cell tab stops.
  await page.getByLabel("Close details").click();
  assert.equal(new URL(page.url()).pathname + new URL(page.url()).search, "/bundles?q=e2e");
  const bundleRowLink = page.locator(".grid tbody a.row-link", { hasText: "E2E block" });
  assert.equal(await bundleRowLink.getAttribute("href"), "/bundles/e2e-block?q=e2e");
  const [bundleTab] = await Promise.all([
    context.waitForEvent("page"),
    bundleRowLink.click({ button: "middle" }),
  ]);
  await bundleTab.locator(".inspector .identity h2").waitFor();
  assert.equal(new URL(bundleTab.url()).pathname + new URL(bundleTab.url()).search, "/bundles/e2e-block?q=e2e");
  assert.equal(await bundleTab.locator(".inspector .identity h2").innerText(), "Block bundle");
  await bundleTab.getByLabel("Close details").click();
  assert.equal(new URL(bundleTab.url()).pathname + new URL(bundleTab.url()).search, "/bundles?q=e2e");
  assert.equal(await bundleTab.getByLabel("Search bundles", { exact: true }).inputValue(), "e2e");
  await bundleTab.close();
  assert.equal(await page.locator(".inspector").count(), 0);

  // 5. Real Core Overview telemetry, System status, Clients, Profiles, Diagnostics, and Alerts load cleanly.
  await page.goto(core.adminUrl + "/");
  await page.getByRole("heading", { name: "Overview" }).waitFor();
  await page.getByRole("heading", { name: /DNS activity/ }).waitFor();
  await page.getByRole("heading", { name: "Record changes" }).waitFor();
  await page.getByRole("heading", { name: "Devices & profiles" }).waitFor();

  // Switch time range preset and confirm URL + real metrics query succeed with zero 4xx/5xx.
  const presetMetrics = page.waitForResponse(
    (res) =>
      res.request().method() === "GET" &&
      new URL(res.url()).pathname === "/api/ui/v1/metrics" &&
      new URL(res.url()).searchParams.has("from") &&
      new URL(res.url()).searchParams.has("to") &&
      res.status() === 200,
  );
  await page.getByRole("button", { name: "Time range" }).click();
  await page.getByRole("button", { name: "Last 6 hours" }).click();
  await presetMetrics;
  assert.match(page.url(), /window=6h/);

  // Navigate to System status and verify Core resources, queues, delivery, and catalogue thresholds load against Core.
  const queuesRes = page.waitForResponse(
    (res) =>
      res.request().method() === "GET" &&
      new URL(res.url()).pathname === "/api/ui/v1/queues" &&
      new URL(res.url()).searchParams.has("from") &&
      new URL(res.url()).searchParams.has("to") &&
      res.status() === 200,
  );
  await page.goto(core.adminUrl + "/health?window=6h");
  await page.getByRole("heading", { name: "System status" }).waitFor();
  await queuesRes;
  await page.getByText("Resource usage", { exact: true }).waitFor();
  await page.getByText("Background jobs", { exact: true }).waitFor();
  await page.getByText("Storage", { exact: true }).waitFor();
  await page.getByText("Alert thresholds & delays", { exact: true }).waitFor();

  // Navigating to a non-time-scoped page does not leak ?window=6h into its URL.
  await page.getByRole("link", { name: /^Alerts/ }).first().click();
  await page.getByRole("heading", { name: "Alerts" }).waitFor();
  assert.equal(new URL(page.url()).searchParams.has("window"), false);

  // Explicit custom historical range older than retention triggers real Core 422 range_not_retained and recovers on Reset.
  await page.goto(
    core.adminUrl + "/health?from=2020-01-01T00:00:00.000Z&to=2020-01-01T02:00:00.000Z",
  );
  await page.getByRole("heading", { name: "System status" }).waitFor();
  await page.getByText("Outside retained history").first().waitFor();
  await page.getByRole("button", { name: "Reset to last 24 hours" }).first().click();
  await page.getByText("Outside retained history").first().waitFor({ state: "detached" });

  await page.goto(core.adminUrl + "/clients");
  await page.getByRole("heading", { name: "Client Devices" }).waitFor();
  assert.equal(await page.locator("tbody .time-trigger").count(), 0);

  await page.goto(core.adminUrl + "/profiles");
  await page.getByRole("heading", { name: "Profiles" }).waitFor();

  await page.goto(core.adminUrl + "/diagnostics/core");
  await page.getByRole("heading", { name: "Diagnostics" }).waitFor();
  await page.locator(".log-lines tbody tr").first().waitFor();
  assert.equal(await page.locator('.log-lines tbody .time-trigger[tabindex="0"]').count(), 1);
  const activeTime = page.locator('.log-lines tbody .time-trigger[tabindex="0"]');
  await activeTime.focus();
  if ((await page.locator(".log-lines tbody tr").count()) > 1) {
    await activeTime.press("ArrowDown");
    assert.equal(await page.locator('.log-lines tbody tr:nth-child(2) .time-trigger[tabindex="0"]').count(), 1);
  }
  // Keyboard focus can already open the hint. The previous row's popup may still be closing.
  if (!(await activeTime.getAttribute("aria-describedby"))) await activeTime.press("Enter");
  await page.waitForFunction(() => {
    const id = document.querySelector('.log-lines tbody .time-trigger[tabindex="0"]')?.getAttribute("aria-describedby");
    return id && document.getElementById(id)?.textContent?.includes("UTC");
  });
  await page.keyboard.press("Escape");

  await page.getByLabel("Search logs", { exact: true }).fill("picket");
  await page.waitForURL(/[?&]q=picket/);
  await page.reload();
  await page.getByRole("heading", { name: "Diagnostics" }).waitFor();
  assert.equal(await page.getByLabel("Search logs", { exact: true }).inputValue(), "picket");

  await page.goto(core.adminUrl + "/alerts");
  await page.getByRole("heading", { name: "Alerts" }).waitFor();
  assert.equal(await page.locator("tbody .time-trigger").count(), 0);
  await page.goBack();
  await page.getByRole("heading", { name: "Diagnostics" }).waitFor();
  assert.equal(new URL(page.url()).pathname + new URL(page.url()).search, "/diagnostics/core?q=picket");
  assert.equal(await page.getByLabel("Search logs", { exact: true }).inputValue(), "picket");
  await page.goForward();
  await page.getByRole("heading", { name: "Alerts" }).waitFor();

  await page.keyboard.press("Control+k");
  await page.getByLabel("Search everywhere").fill("E2E block");
  const finderBundle = page.locator(".matches a", { hasText: "E2E block" }).first();
  const [finderTab] = await Promise.all([
    context.waitForEvent("page"),
    finderBundle.click({ button: "middle" }),
  ]);
  await finderTab.locator(".inspector").getByText("Bundle details").waitFor();
  assert.equal(new URL(finderTab.url()).pathname, "/bundles/e2e-block");
  await finderTab.close();
  assert.equal(new URL(page.url()).pathname, "/alerts");
  await page.keyboard.press("Escape");

  await page.goto(core.adminUrl + "/overview");
  await page.getByRole("heading", { name: "Overview" }).waitFor();
  assert.equal(await page.locator("a .time-trigger").count(), 0);

  await page.goto(core.adminUrl + "/networks");
  await page.getByRole("heading", { name: "Networks" }).waitFor();

  await page.goto(core.adminUrl + "/feeds");
  // Read the manual feed created through the API, edit it in the console and reload from Core.
  await page.getByRole("table", { name: "Feeds" }).getByRole("link", { name: "E2E manual" }).click();
  await page.getByRole("tab", { name: "Records" }).click();
  const records = page.getByRole("table", { name: "Feed records" });
  await records.getByText("blocked.example", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Edit file" }).click();
  const rules = page.getByRole("textbox", { name: "Manual feed rules", disabled: false });
  assert.equal(await rules.inputValue(), "blocked.example\n");
  await rules.fill("blocked.example\nsecond.example\n");
  await page.getByRole("button", { name: "Save file" }).click();
  await page.getByText("Feed file saved", { exact: true }).waitFor();
  await page.reload();
  await records.getByText("second.example", { exact: true }).waitFor();

  await page.goto(core.adminUrl + "/does-not-exist");
  await page.getByRole("heading", { name: "Page not found", level: 1 }).waitFor();

  // 6. Real logout clears session, returns theme to browser light, old password fails, short password signs back in.
  await page.getByRole("button", { name: "Account menu" }).click();
  await page.getByRole("menuitem", { name: "Log out" }).click();
  await page.getByRole("heading", { name: "Sign in to Picket" }).waitFor();
  await page.locator('html[data-theme="light"]').waitFor();

  await page.getByLabel("Password").fill(core.initialPassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByText("The password is wrong.").waitFor();

  await page.getByLabel("Password").fill(shortPassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Overview" }).waitFor();
  await page.locator('html[data-theme="dark"]').waitFor();

  // Only the expected 401s (initial unauthenticated GET /session + intentional wrong-password POST /session)
  // and the expected 422s (intentional invalid PUT /settings + intentional out-of-retention 2020 /metrics & /queues)
  // should appear.
  assert.deepEqual(status401, ["GET /api/ui/v1/session", "POST /api/ui/v1/session"]);
  const unique422 = new Set(status422);
  assert.deepEqual(
    unique422,
    new Set([
      "PUT /api/ui/v1/settings",
      "GET /api/ui/v1/metrics (outside retention)",
      "GET /api/ui/v1/queues (outside retention)",
    ]),
  );
  const unexpectedErrors = errors.filter((e) => !/status of (401|422) \(/.test(e));
  assert.deepEqual(unexpectedErrors, []);
});

async function pickChoice(page, label, optionName) {
  await page.getByRole("combobox", { name: label }).click();
  await page.getByRole("option", { name: optionName }).click();
}

async function apiJson(page, method, url, data) {
  const res = await page.request.fetch(url, {
    method,
    headers: { "X-Picket-UI": "1", ...(data !== undefined ? { "Content-Type": "application/json" } : {}) },
    ...(data !== undefined ? { data } : {}),
  });
  assert.ok(res.ok(), `${method} ${url} failed (${res.status()}): ${await res.text()}`);
  return res.status() === 204 ? null : res.json();
}

test("edits a non-default profile policy, assigns a real forward zone, checks saved-profile routing and invalid input, and duplicates against real picket-core", async (t) => {
  await access(CORE_BIN);
  const tmpBase = path.resolve("../target/tmp");
  await mkdir(tmpBase, { recursive: true });
  const dataDir = await mkdtemp(path.join(tmpBase, "live-core-profile-e2e-"));
  t.after(() => rm(dataDir, { recursive: true, force: true }));

  const core = await startCore(dataDir);
  t.after(() => core.stop());

  const browser = await chromium.launch();
  t.after(() => browser.close());

  const context = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: "light" });
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);

  const errors = [];
  const status401 = [];
  const badStatuses = [];
  const explainRequests = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  page.on("response", (res) => {
    const u = new URL(res.url());
    if (u.pathname.endsWith("/explain")) {
      explainRequests.push(`${u.pathname}?${u.searchParams.toString()}`);
    }
    if (res.status() === 401) {
      status401.push(`${res.request().method()} ${u.pathname}`);
    } else if (res.status() >= 400) {
      badStatuses.push(`${res.status()} ${res.request().method()} ${u.pathname}`);
    }
  });

  // 1. Sign in and finish first-run password setup.
  await page.goto(core.adminUrl + "/");
  await page.getByLabel("Password").fill(core.initialPassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Set administrator password" }).waitFor();
  await page.getByLabel("Current password", { exact: true }).fill(core.initialPassword);
  await page.getByLabel("New password", { exact: true }).fill("short!");
  await page.getByLabel("Confirm new password", { exact: true }).fill("short!");
  await page.getByRole("button", { name: "Change password" }).click();
  await page.getByRole("heading", { name: "Overview" }).waitFor();

  // 2. Seed real test upstream group, lookup providers, block/allow bundles, and an existing non-default profile.
  const groupsPage = await apiJson(page, "GET", core.adminUrl + "/api/ui/v1/upstream-groups");
  let defaultGroupId = groupsPage.items[0]?.id;
  if (!defaultGroupId) {
    await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/upstream-groups", {
      id: "default-cf",
      name: "Cloudflare Default",
      preset: { id: "cloudflare", params: { transport: "dot" } },
    });
    defaultGroupId = "default-cf";
  }

  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/upstreams", {
    id: "lab-up",
    name: "Lab DNS",
    protocol: "udp",
    ip: "127.0.0.1",
    port: 5353,
    operator: "lan",
  });
  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/upstream-groups", {
    id: "lab-group",
    name: "Lab Resolver",
    strategy: "fastest",
    upstreams: ["lab-up"],
  });
  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/upstream-groups", {
    id: "q9-group",
    name: "Quad9 Group",
    preset: { id: "quad9", params: { transport: "dot" } },
  });
  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/lookup-providers", {
    id: "lp-alpha",
    name: "Alpha Lookup",
    module: "dns",
    preset: { id: "quad9" },
    config: { servers: { group: "q9-group" } },
    before_answer_timeout_ms: 100,
  });
  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/lookup-providers", {
    id: "lp-beta",
    name: "Beta Lookup",
    module: "dns",
    preset: { id: "quad9" },
    config: { servers: { group: "q9-group" } },
    before_answer_timeout_ms: 100,
  });

  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/feeds", {
    id: "prof-block-feed",
    name: "Profile block feed",
    format: "plain",
  });
  const blockRuleRes = await page.request.put(core.adminUrl + "/api/ui/v1/feeds/prof-block-feed/file", {
    headers: { "X-Picket-UI": "1", "Content-Type": "text/plain" },
    data: "blocked.example\n",
  });
  assert.equal(blockRuleRes.status(), 200);
  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/bundles", {
    id: "prof-block",
    name: "Prof block",
    purpose: "block",
    feeds: [{ feed: "prof-block-feed" }],
  });

  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/feeds", {
    id: "prof-allow-feed",
    name: "Profile allow feed",
    format: "plain",
  });
  const allowRuleRes = await page.request.put(core.adminUrl + "/api/ui/v1/feeds/prof-allow-feed/file", {
    headers: { "X-Picket-UI": "1", "Content-Type": "text/plain" },
    data: "allowed.example\n",
  });
  assert.equal(allowRuleRes.status(), 200);
  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/bundles", {
    id: "prof-allow",
    name: "Prof allow",
    purpose: "allow",
    feeds: [{ feed: "prof-allow-feed" }],
  });

  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/profiles", {
    id: "work",
    name: "Work",
    dns_name: "work",
    colour: "indigo",
    upstream_group: defaultGroupId,
    block: [],
    allow: [],
    forward_zones: [],
    lookup_providers: [],
    trial_bundles: [],
    ttl: { min: 15, max: 120 },
  });

  // 3. Create a real test forward zone through the live UI (/new/zones).
  await page.goto(core.adminUrl + "/new/zones");
  await page.getByRole("textbox", { name: "DNS zone", exact: true }).fill("lab.example");
  await pickChoice(page, "Upstream group", "Lab Resolver");
  await page.getByRole("button", { name: "Create forward zone" }).click();
  await page.getByText("Forward zone created").waitFor();
  await page.waitForURL(/\/zones\/lab-example$/);

  // 4. Edit the existing non-default profile (/profiles/work/settings), check invalid input, and save.
  await page.goto(core.adminUrl + "/profiles/work/settings");
  await page.getByLabel("Profile name", { exact: true }).waitFor();
  assert.equal(await page.getByLabel("Minimum answer TTL (seconds)", { exact: true }).inputValue(), "15");
  assert.equal(await page.getByLabel("Maximum answer TTL (seconds)", { exact: true }).inputValue(), "120");

  // Assign real forward zone via reused #1057 selector.
  await page.getByLabel(/lab\.example.*Lab Resolver/i).check();

  // Attach, reorder, and set phases for lookup providers + budget.
  await pickChoice(page, "Add lookup provider", "Alpha Lookup");
  await pickChoice(page, "Add lookup provider", "Beta Lookup");
  await page.getByRole("button", { name: "Move Beta Lookup up" }).click();
  await pickChoice(page, "Phase for Alpha Lookup", "After answering");
  await page.getByLabel("Lookup time budget (ms)", { exact: true }).fill("250");

  // Attach block and allow bundles.
  await page.getByRole("checkbox", { name: "Prof block" }).check();
  await page.getByRole("checkbox", { name: "Prof allow" }).check();

  // Configure query logging, custom IP block response (checking invalid input first), TTL, response checks, private reverse, and traffic alerts.
  await pickChoice(page, "Query log", "Blocked and problem queries");
  await pickChoice(page, "Block response", "Custom address");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.locator(".field-error", { hasText: /needs an IPv4 address, an IPv6 address, or both/i }).waitFor();

  await page.getByLabel("Custom block IPv4 address").fill("999.0.0.1");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.locator(".field-error", { hasText: /Not an IPv4 address/i }).waitFor();

  await page.getByLabel("Custom block IPv4 address").fill("192.0.2.60");
  await page.getByLabel("Custom block IPv6 address").fill("2001:db8::60");
  await page.getByLabel("Blocked reply lifetime (seconds)").fill("45");

  await page.getByLabel("Minimum answer TTL (seconds)").fill("600");
  await page.getByLabel("Maximum answer TTL (seconds)").fill("300");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.locator(".field-error", { hasText: /cannot be shorter than the shortest/i }).waitFor();

  await page.getByLabel("Minimum answer TTL (seconds)").fill("60");
  await page.getByLabel("Maximum answer TTL (seconds)").fill("900");

  await pickChoice(page, "Answer checks", "Check every answer");
  await pickChoice(page, "Private reverse lookups", "Send to the upstream group");

  await page.getByRole("checkbox", { name: "Alert on Privacy feeds" }).check();
  await pickChoice(page, "Lookup alert scope", "Selected lookup providers");
  await page.getByRole("checkbox", { name: "Alert for lookup provider Alpha Lookup" }).uncheck();

  const saveRes = page.waitForResponse(
    (res) =>
      res.request().method() === "PUT" &&
      new URL(res.url()).pathname === "/api/ui/v1/profiles/work" &&
      res.status() === 200,
  );
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await saveRes;
  await page.getByText("Profile saved").waitFor();

  // 5. Reload /profiles/work and verify persisted policy, forward-zone assignment, and bidirectional navigation.
  await page.goto(core.adminUrl + "/profiles/work");
  await page.reload();
  const inspector = page.locator(".inspector");
  const overviewPanel = inspector.locator('[role="tabpanel"]:not([hidden])');
  await overviewPanel.getByText("Blocked and problem queries").waitFor();
  await overviewPanel.getByText(/Custom address \(192\.0\.2\.60, 2001:db8::60\) · 45s/).waitFor();
  await overviewPanel.getByText("60–900 s").waitFor();
  await overviewPanel.getByText("Check every answer").waitFor();
  await overviewPanel.getByText("Send to the upstream group").waitFor();
  await overviewPanel.getByRole("link", { name: /Beta Lookup.*1 · Before answering/i }).waitFor();
  await overviewPanel.getByRole("link", { name: /Alpha Lookup.*2 · After answering/i }).waitFor();

  const zoneLink = overviewPanel.getByRole("link", { name: /lab\.example.*Lab Resolver/i });
  await zoneLink.waitFor();
  await zoneLink.click();
  await page.waitForURL(/\/zones\/lab-example$/);
  const backToProfile = page.locator(".inspector").getByRole("link", { name: /Work/i });
  await backToProfile.waitFor();
  await backToProfile.click();
  await page.waitForURL(/\/profiles\/work$/);

  // Confirm Core's stored intent kept overrides and left untouched temporary_allows inherited.
  const resolvedWork = await apiJson(page, "GET", core.adminUrl + "/api/ui/v1/profiles/work/resolved");
  assert.deepEqual(resolvedWork.stored.forward_zones, ["lab-example"]);
  assert.deepEqual(resolvedWork.stored.lookup_providers, [
    { provider: "lp-beta", timing: "before_answer", include_bundles: [], exclude_bundles: [] },
    { provider: "lp-alpha", timing: "after_answer", include_bundles: [], exclude_bundles: [] },
  ]);
  assert.equal(resolvedWork.stored.before_answer_budget_ms, 250);
  assert.equal(resolvedWork.stored.query_log, "blocked_and_problems");
  assert.deepEqual(resolvedWork.stored.block_response, {
    type: "custom_ip",
    ipv4: "192.0.2.60",
    ipv6: "2001:db8::60",
    ttl: 45,
  });
  assert.deepEqual(resolvedWork.stored.ttl, { min: 60, max: 900 });
  assert.equal(resolvedWork.stored.response_checks, "all");
  assert.equal(resolvedWork.stored.private_reverse, "upstream");
  assert.deepEqual(resolvedWork.stored.traffic_alerts, {
    feed_categories: ["security", "privacy"],
    lookup_providers: ["lp-beta"],
  });
  assert.equal(resolvedWork.stored.temporary_allows, undefined);

  // 6. Saved-profile Check a name: malformed input, forward-zone routing to expected group, and Core bundle explains.
  const domainInput = overviewPanel.getByLabel("Domain name");
  const checkBtn = overviewPanel.getByRole("button", { name: "Check" });

  explainRequests.length = 0;
  await domainInput.fill("www..example.net");
  await checkBtn.click();
  await overviewPanel.getByText(/Enter a valid domain name/i).waitFor();
  await domainInput.fill("192.0.2.1");
  await checkBtn.click();
  await overviewPanel.getByText(/Enter a valid domain name/i).waitFor();
  assert.equal(explainRequests.length, 0);

  await domainInput.fill("app.lab.example");
  await checkBtn.click();
  await overviewPanel.locator(".check-result .state", { hasText: "Forwarded" }).waitFor();
  await overviewPanel
    .locator(".check-result", { hasText: /Matches forward zone lab\.example and routes to Lab Resolver\./ })
    .waitFor();
  assert.equal(explainRequests.length, 0);

  await domainInput.fill("blocked.example");
  await checkBtn.click();
  await overviewPanel.locator(".check-result .state", { hasText: "Blocked" }).waitFor();
  await overviewPanel.locator(".check-result", { hasText: /Prof block/ }).waitFor();

  await domainInput.fill("allowed.example");
  await checkBtn.click();
  await overviewPanel.locator(".check-result .state", { hasText: "Allowed" }).waitFor();
  await overviewPanel.locator(".check-result", { hasText: /Prof allow/ }).waitFor();
  assert.ok(explainRequests.length >= 2, "Expected real Core /explain requests");

  // 7. Malformed input check in live bundle Check a name against Core.
  await page.goto(core.adminUrl + "/bundles/prof-block");
  await page.locator(".inspector").getByText("Check a name").click();
  const bundleExplainBefore = explainRequests.length;
  await page.locator(".inspector").getByLabel("Domain name").fill("www..example.net");
  await page.locator(".inspector").getByRole("button", { name: "Check" }).click();
  await page.locator(".inspector").getByText(/Enter a valid domain name/i).waitFor();
  await page.locator(".inspector").getByLabel("Domain name").fill("foo/bar");
  await page.locator(".inspector").getByRole("button", { name: "Check" }).click();
  await page.locator(".inspector").getByText(/Enter a valid domain name/i).waitFor();
  assert.equal(explainRequests.length, bundleExplainBefore);

  await page.locator(".inspector").getByLabel("Domain name").fill("blocked.example");
  await page.locator(".inspector").getByRole("button", { name: "Check" }).click();
  await page.locator(".inspector .check-result .state", { hasText: "Blocked" }).waitFor();

  // 8. Duplicate profile with fresh ID and verify persistence across reload.
  await page.goto(core.adminUrl + "/profiles/work/settings");
  await page.getByRole("button", { name: /Duplicate profile/i }).click();
  assert.equal(await page.getByLabel("Profile ID").inputValue(), "work-copy");
  await page.getByRole("button", { name: "Create profile" }).click();
  await page.getByText("Profile duplicated").waitFor();
  await page.waitForURL(/\/profiles\/work-copy$/);
  await page.reload();
  const dupResolved = await apiJson(page, "GET", core.adminUrl + "/api/ui/v1/profiles/work-copy/resolved");
  assert.equal(dupResolved.stored.id, "work-copy");
  assert.deepEqual(dupResolved.stored.forward_zones, ["lab-example"]);
  assert.deepEqual(dupResolved.stored.lookup_providers, resolvedWork.stored.lookup_providers);
  assert.deepEqual(dupResolved.stored.block_response, resolvedWork.stored.block_response);
  assert.deepEqual(dupResolved.stored.ttl, resolvedWork.stored.ttl);
  assert.equal(dupResolved.stored.query_log, "blocked_and_problems");
  assert.equal(dupResolved.stored.temporary_allows, undefined);

  assert.deepEqual(status401, ["GET /api/ui/v1/session"]);
  assert.deepEqual(badStatuses, []);
  const unexpectedErrors = errors.filter((e) => !/status of 401 \(/.test(e));
  assert.deepEqual(unexpectedErrors, []);
});
