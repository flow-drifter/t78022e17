// End-to-end browser verification of the embedded live console against a real picket-core binary.
// Run after `npm run build` and rebuilding `picket-core` so Core embeds the fresh ui/dist:
//   node --test scripts/live-core.test.mjs
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { access, mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { chromium } from "playwright-core";

const CORE_BIN = process.env.PICKET_CORE_BIN || path.resolve(import.meta.dirname, "../../target/debug/picket-core");
const DIST_INDEX = path.resolve(import.meta.dirname, "../dist/index.html");
const TMP_BASE = process.env.TMPDIR || process.env.RUNNER_TEMP || path.resolve(import.meta.dirname, "../../target/tmp");
const MAX_STARTUP_BUFFER = 16 * 1024;

function pathnameOf(url) {
  try {
    return new URL(url).pathname;
  } catch {
    return "<invalid-url>";
  }
}

async function initCore(dataDir) {
  try {
    // Discard init output so the generated initial admin password and runtime paths stay out of buffers and logs.
    execFileSync(CORE_BIN, ["init", "--data-dir", dataDir, "--web-addresses", "127.0.0.1"], {
      stdio: "ignore",
    });
  } catch (err) {
    const status = err && typeof err === "object" && "status" in err ? err.status : "unknown";
    throw new Error(`picket-core init failed (status ${status})`);
  }
  const initPasswordPath = path.join(dataDir, "initial-password");
  const initialPassword = (await readFile(initPasswordPath, "utf8")).trim();
  assert.ok(initialPassword.length > 0, "initial-password should be non-empty");
  return { initialPassword, initPasswordPath };
}

async function launchCore(dataDir) {
  const child = spawn(CORE_BIN, ["run", "--any-port", "--data-dir", dataDir], {
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, RUST_LOG: "info" },
  });

  const adminUrl = await new Promise((resolve, reject) => {
    let startupBuf = "";
    const cleanupListeners = () => {
      clearTimeout(timer);
      child.stdout.off("data", onData);
      child.stderr.off("data", onData);
      child.off("exit", onEarlyExit);
      child.off("error", onSpawnError);
      startupBuf = "";
    };
    const timer = setTimeout(() => {
      cleanupListeners();
      if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
      reject(new Error("picket-core did not start in time"));
    }, 30_000);
    const onData = (chunk) => {
      startupBuf += chunk.toString("utf8");
      if (startupBuf.length > MAX_STARTUP_BUFFER) {
        startupBuf = startupBuf.slice(-MAX_STARTUP_BUFFER);
      }
      const m = /admin:\s*(?:\[::\]|0\.0\.0\.0|127\.0\.0\.1|\[::1\]):(\d+)/.exec(startupBuf);
      if (m && /picket-core started/.test(startupBuf)) {
        cleanupListeners();
        // Drain remaining output without retaining or printing runtime logs.
        child.stdout.resume();
        child.stderr.resume();
        resolve(`https://127.0.0.1:${m[1]}`);
      }
    };
    const onEarlyExit = (code, signal) => {
      cleanupListeners();
      reject(new Error(`picket-core exited early before ready (code ${code ?? "none"}, signal ${signal ?? "none"})`));
    };
    const onSpawnError = (err) => {
      cleanupListeners();
      const code = err && typeof err === "object" && "code" in err ? err.code : "unknown";
      reject(new Error(`picket-core failed to spawn (${code})`));
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.once("exit", onEarlyExit);
    child.once("error", onSpawnError);
  });

  return {
    adminUrl,
    stop: async () => {
      if (child.exitCode === null && child.signalCode === null) {
        await new Promise((resolve) => {
          const forceKill = setTimeout(() => {
            if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
          }, 10_000);
          child.once("exit", () => {
            clearTimeout(forceKill);
            resolve();
          });
          child.kill("SIGTERM");
        });
      }
    },
  };
}

async function startCore(dataDir) {
  const { initialPassword, initPasswordPath } = await initCore(dataDir);
  let instance = await launchCore(dataDir);
  return {
    dataDir,
    initialPassword,
    initPasswordPath,
    get adminUrl() {
      return instance.adminUrl;
    },
    stop: async () => {
      await instance.stop();
    },
    restart: async () => {
      await instance.stop();
      instance = await launchCore(dataDir);
      return instance.adminUrl;
    },
  };
}

// Single cleanup hook so teardown always runs in reverse order: browser -> picket-core -> dataDir.
async function startTestEnvironment(t, prefix) {
  await access(CORE_BIN);
  await mkdir(TMP_BASE, { recursive: true });
  const dataDir = await mkdtemp(path.join(TMP_BASE, prefix));
  let core = null;
  let browser = null;
  t.after(async () => {
    try {
      if (browser) await browser.close();
    } finally {
      try {
        if (core) await core.stop();
      } finally {
        await rm(dataDir, { recursive: true, force: true });
      }
    }
  });
  core = await startCore(dataDir);
  browser = await chromium.launch();
  return { core, browser };
}

function trackUiEvents(page) {
  const wsPaths = [];
  const received = [];
  const waiters = new Set();

  page.on("websocket", (ws) => {
    const pathname = pathnameOf(ws.url());
    wsPaths.push(pathname);
    if (pathname !== "/api/ui/v1/events") return;
    ws.on("framereceived", ({ payload }) => {
      if (typeof payload !== "string") return;
      let frame;
      try {
        frame = JSON.parse(payload);
      } catch {
        return;
      }
      if (!frame || typeof frame !== "object" || typeof frame.type !== "string") return;
      received.push(frame);
      for (const waiter of [...waiters]) {
        if (waiter.predicate(frame)) {
          waiters.delete(waiter);
          clearTimeout(waiter.timer);
          waiter.resolve(frame);
        }
      }
    });
  });

  return {
    wsPaths,
    cursor: () => received.length,
    sliceSince: (after = 0) => received.slice(after),
    waitForEvent(predicate, { after = 0, timeout = 15_000, description = "UI WebSocket event" } = {}) {
      for (let i = after; i < received.length; i++) {
        if (predicate(received[i])) return Promise.resolve(received[i]);
      }
      return new Promise((resolve, reject) => {
        const waiter = {
          predicate,
          resolve,
          timer: setTimeout(() => {
            waiters.delete(waiter);
            reject(new Error(`Timed out waiting for ${description}`));
          }, timeout),
        };
        waiters.add(waiter);
      });
    },
  };
}

async function completeFirstRunLogin(page, core, newPassword) {
  await page.getByLabel("Password").fill(core.initialPassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Set administrator password" }).waitFor();

  await page.getByLabel("Current password", { exact: true }).fill(core.initialPassword);
  await page.getByLabel("New password", { exact: true }).fill(newPassword);
  await page.getByLabel("Confirm new password", { exact: true }).fill(newPassword);
  await page.getByRole("button", { name: "Change password" }).click();

  await page.getByRole("heading", { name: "Overview" }).waitFor();
  // Core deletes initial-password once changed.
  await assert.rejects(() => access(core.initPasswordPath));
}

async function waitForAcceptedFeedVersion(page, adminUrl, feedId, version, { timeout = 15_000 } = {}) {
  const deadline = Date.now() + timeout;
  const runsUrl = `${adminUrl}/api/ui/v1/feeds/${encodeURIComponent(feedId)}/runs?limit=10`;
  while (Date.now() < deadline) {
    const pageData = await apiJson(page, "GET", runsUrl);
    if (Array.isArray(pageData.items) && pageData.items.some((r) => r.version === version && r.status === "accepted")) {
      return;
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for accepted feed run of ${feedId}`);
}

async function waitForSettledBundleHead(page, adminUrl, bundleId, { expectedDnsKeys, notHead, timeout = 15_000 } = {}) {
  const deadline = Date.now() + timeout;
  const statusUrl = `${adminUrl}/api/ui/v1/bundles/${encodeURIComponent(bundleId)}/status`;
  while (Date.now() < deadline) {
    const status = await apiJson(page, "GET", statusUrl);
    const ready =
      status.status === "ok" &&
      status.building === false &&
      Array.isArray(status.behind_feeds) &&
      status.behind_feeds.length === 0 &&
      typeof status.head === "string" &&
      status.head.length >= 16 &&
      (notHead === undefined || status.head !== notHead) &&
      (expectedDnsKeys === undefined || status.compiled_totals?.dns_keys === expectedDnsKeys);
    if (ready) return status.head;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for settled published head of bundle ${bundleId}`);
}

async function waitForBundleVersionText(page, expectedShortHead, timeout = 15_000) {
  await page.waitForFunction(
    (expected) => {
      for (const row of document.querySelectorAll(".inspector .facts > div")) {
        const dt = row.querySelector("dt")?.textContent?.trim();
        if (dt === "Version") {
          return (row.querySelector("dd")?.textContent?.trim() ?? "") === expected;
        }
      }
      return false;
    },
    expectedShortHead,
    { timeout },
  );
}

async function verifyLiveBundleVersionUpdate(
  page,
  events,
  {
    adminUrl,
    bundleId,
    bundleName,
    feedId,
    searchQuery,
    expectedInitialHead,
    baseVersion,
    nextRuleContent,
    timeout = 15_000,
    eventTimeout = 25_000,
    renderTimeout = timeout,
    afterInitialRendered,
    afterSave,
  },
) {
  assert.ok(
    typeof expectedInitialHead === "string" && expectedInitialHead.length >= 16,
    "expectedInitialHead must be a full published head",
  );
  const initialShort = expectedInitialHead.slice(0, 16);
  const expectedPath = `/bundles/${bundleId}?q=${encodeURIComponent(searchQuery)}`;

  await page.goto(`${adminUrl}${expectedPath}`);
  await page.getByRole("heading", { name: "Bundles" }).waitFor({ timeout });
  await page.waitForFunction(() => !document.querySelector(".live-status"), undefined, { timeout });
  await page.locator(".inspector").getByText("Bundle details").waitFor({ timeout });
  assert.equal(await page.locator(".inspector .identity h2").innerText(), "Block bundle");

  // Wait for the known initial published head to render (never accept placeholder "—").
  await waitForBundleVersionText(page, initialShort, timeout);
  assert.equal(
    await page.locator('.grid tbody tr[aria-selected="true"]', { hasText: bundleName }).count(),
    1,
    "Expected bundle row to be selected before edit",
  );

  if (afterInitialRendered) await afterInitialRendered();

  // Prove the version updates in place without reloading the page.
  const sentinel = `no-reload-${bundleId}`;
  await page.evaluate((token) => {
    window.__liveCoreNoReload = token;
  }, sentinel);
  let reloaded = false;
  const onLoad = () => {
    reloaded = true;
  };
  page.on("load", onLoad);

  try {
    const eventCursor = events.cursor();
    const saveUrl =
      `${adminUrl}/api/ui/v1/feeds/${encodeURIComponent(feedId)}/file` +
      `?base_version=${encodeURIComponent(baseVersion)}`;
    const saveRule = await page.request.put(saveUrl, {
      headers: { "X-Picket-UI": "1", "Content-Type": "text/plain" },
      data: nextRuleContent,
    });
    assert.equal(
      saveRule.status(),
      200,
      `PUT /api/ui/v1/feeds/${feedId}/file failed with status ${saveRule.status()}`,
    );
    const saveResult = await saveRule.json();
    assert.equal(saveResult.changed, true, "Distinct feed edit must change the manual file");

    if (afterSave) await afterSave({ fileVersion: saveResult.version });

    // Observe the matching bundle_version WebSocket frame for the newly published head.
    const bundleEvent = await events.waitForEvent(
      (ev) =>
        ev.type === "bundle_version" &&
        ev.data &&
        typeof ev.data === "object" &&
        ev.data.bundle === bundleId &&
        ev.data.published === true &&
        typeof ev.data.head === "string" &&
        ev.data.head.length >= 16 &&
        ev.data.head !== expectedInitialHead,
      {
        after: eventCursor,
        timeout: eventTimeout,
        description: `bundle_version event publishing a new head for ${bundleId}`,
      },
    );
    const publishedHead = bundleEvent.data.head;
    const expectedPublishedShort = publishedHead.slice(0, 16);
    assert.notEqual(expectedPublishedShort, initialShort, "Published short head must differ from initial head");

    // Assert that exact published head appears in the mounted inspector without reload.
    await waitForBundleVersionText(page, expectedPublishedShort, renderTimeout);
    assert.equal(reloaded, false, "Bundle version update must not reload the page");
    assert.equal(await page.evaluate(() => window.__liveCoreNoReload), sentinel);

    // Confirm URL search, filter input, inspector, and table row selection all survived the live refresh.
    const currentUrl = new URL(page.url());
    assert.equal(currentUrl.pathname + currentUrl.search, expectedPath);
    assert.equal(await page.getByLabel("Search bundles", { exact: true }).inputValue(), searchQuery);
    assert.equal(await page.locator(".inspector .identity h2").innerText(), "Block bundle");
    assert.equal(
      await page.locator('.grid tbody tr[aria-selected="true"]', { hasText: bundleName }).count(),
      1,
      "Expected bundle selection to survive live refresh",
    );

    return { publishedHead, fileVersion: saveResult.version };
  } finally {
    page.off("load", onLoad);
  }
}

async function verifyLiveManualFeedEdit(
  page,
  {
    adminUrl,
    feedName,
    expectedInitialRule,
    expectedInitialContent,
    nextContent,
    expectedNewRecord,
    timeout = 15_000,
    verifyTimeout = timeout,
    onSaved,
  },
) {
  await page.goto(`${adminUrl}/feeds`);
  await page.getByRole("table", { name: "Feeds" }).getByRole("link", { name: feedName }).click({ timeout });
  await page.getByRole("tab", { name: "Records" }).click({ timeout });
  const records = page.getByRole("table", { name: "Feed records" });
  await records.getByText(expectedInitialRule, { exact: true }).waitFor({ timeout });
  await page.getByRole("button", { name: "Edit file" }).click({ timeout });
  const rules = page.getByRole("textbox", { name: "Manual feed rules", disabled: false });
  assert.equal(await rules.inputValue(), expectedInitialContent);
  await rules.fill(nextContent, { timeout });
  await page.getByRole("button", { name: "Save file" }).click({ timeout });
  await page.getByText("Feed file saved", { exact: true }).waitFor({ timeout: verifyTimeout });
  if (onSaved) onSaved();
  await page.reload();
  await records.getByText(expectedNewRecord, { exact: true }).waitFor({ timeout: verifyTimeout });
}

test("embedded live UI completes first login, short password setup, theme save, settings save, feed edits, diagnostics, WS events, and logout against real picket-core", async (t) => {
  const expectedIndex = await readFile(DIST_INDEX, "utf8");
  const { core, browser } = await startTestEnvironment(t, "live-core-e2e-");

  const context = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: "light" });
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);

  const errors = [];
  const status401 = [];
  const status422 = [];
  const events = trackUiEvents(page);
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

  // 1. Embedded index serves the freshly built ui/dist with Core's real CSP, external assets, no demo notice, and 404 on missing asset.
  const indexRes = await page.goto(core.adminUrl + "/");
  assert.ok(indexRes);
  assert.equal(indexRes.status(), 200);
  assert.equal(await indexRes.text(), expectedIndex, "picket-core must serve the freshly built ui/dist/index.html");
  const csp = indexRes.headers()["content-security-policy"] ?? "";
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /connect-src 'self'/);

  const missingAssetRes = await page.request.get(core.adminUrl + "/assets/definitely-missing-file.js");
  assert.equal(missingAssetRes.status(), 404);

  await page.getByRole("heading", { name: "Sign in to Picket" }).waitFor();
  assert.equal(await page.locator("#demo-notice").count(), 0);
  assert.equal(await page.locator('html[data-theme="light"]').count(), 1);

  // 2. First login with generated initial-password -> FirstRunSetup -> set short password (no 12-char floor).
  const shortPassword = "short!";
  await completeFirstRunLogin(page, core, shortPassword);

  const identity = await apiJson(page, "GET", core.adminUrl + "/api/ui/v1/identity");
  assert.equal(identity.ui_embedded, true, "picket-core should report ui_embedded=true");

  // Verify live WebSocket connected to Core's /api/ui/v1/events.
  await page.waitForFunction(() => !document.querySelector(".live-status"));
  assert.ok(
    events.wsPaths.includes("/api/ui/v1/events"),
    `Expected WS /api/ui/v1/events, got ${events.wsPaths.join(", ")}`,
  );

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

  // 4b. Verify real bundle_version WebSocket invalidation updates a mounted live screen without reload:
  //     seed a known initial published head for e2e-block, open /bundles/e2e-block?q=e2e, apply a
  //     distinct manual feed edit, observe the matching bundle_version event, and assert that exact
  //     published head renders in place while selection and URL search survive.
  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/feeds", {
    id: "e2e-manual",
    name: "E2E manual",
    format: "plain",
  });
  const seedRuleRes = await page.request.put(core.adminUrl + "/api/ui/v1/feeds/e2e-manual/file", {
    headers: { "X-Picket-UI": "1", "Content-Type": "text/plain" },
    data: "initial.example\n",
  });
  assert.equal(seedRuleRes.status(), 200, `Initial PUT /api/ui/v1/feeds/e2e-manual/file failed with status ${seedRuleRes.status()}`);
  const initialSave = await seedRuleRes.json();
  await waitForAcceptedFeedVersion(page, core.adminUrl, "e2e-manual", initialSave.version);
  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/bundles", {
    id: "e2e-block",
    name: "E2E block",
    purpose: "block",
    feeds: [{ feed: "e2e-manual" }],
  });

  const initialHead = await waitForSettledBundleHead(page, core.adminUrl, "e2e-block", { expectedDnsKeys: 1 });
  const { publishedHead } = await verifyLiveBundleVersionUpdate(page, events, {
    adminUrl: core.adminUrl,
    bundleId: "e2e-block",
    bundleName: "E2E block",
    feedId: "e2e-manual",
    searchQuery: "e2e",
    expectedInitialHead: initialHead,
    baseVersion: initialSave.version,
    nextRuleContent: "blocked.example\n",
  });
  const afterStatus = await apiJson(page, "GET", core.adminUrl + "/api/ui/v1/bundles/e2e-block/status");
  assert.equal(afterStatus.head, publishedHead, "Core bundle status should report the published head from bundle_version");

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
  const finderBundle = page.locator('.matches a[href="/bundles/e2e-block"]', { hasText: "E2E block" }).first();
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

  // Read the manual feed created through the API, edit it in the console and reload from Core.
  await verifyLiveManualFeedEdit(page, {
    adminUrl: core.adminUrl,
    feedName: "E2E manual",
    expectedInitialRule: "blocked.example",
    expectedInitialContent: "blocked.example\n",
    nextContent: "blocked.example\nsecond.example\n",
    expectedNewRecord: "second.example",
  });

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
  assert.ok(res.ok(), `${method} ${pathnameOf(url)} failed with status ${res.status()}`);
  return res.status() === 204 ? null : res.json();
}

test("edits a non-default profile policy, assigns a real forward zone, checks saved-profile routing and invalid input, and duplicates against real picket-core", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-profile-e2e-");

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
  await completeFirstRunLogin(page, core, "short!");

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

  // 9. Provider swap preserves the main route, pauses independent checks with one alert, and resumes on separation.
  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/upstreams", {
    id: "swap-up",
    name: "Swap DoT",
    protocol: "dot",
    ip: "198.51.100.53",
    port: 853,
    tls_host: "dns.swap.example",
    operator: "swap-op",
  });
  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/upstream-groups", {
    id: "swap-group",
    name: "Swap Group",
    strategy: "fastest",
    upstreams: ["swap-up"],
  });
  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/upstreams", {
    id: "swap-alt-up",
    name: "Swap Alt DoT",
    protocol: "dot",
    ip: "203.0.113.53",
    port: 853,
    tls_host: "dns.alt.example",
    operator: "alt-op",
  });
  await apiJson(page, "POST", core.adminUrl + "/api/ui/v1/upstream-groups", {
    id: "swap-alt-group",
    name: "Swap Alt Group",
    strategy: "fastest",
    upstreams: ["swap-alt-up"],
  });
  await apiJson(page, "PUT", core.adminUrl + "/api/ui/v1/settings", {
    crosscheck: { enabled: true, group: "swap-group" },
  });

  await page.goto(core.adminUrl + "/profiles/work/settings");
  await page.getByLabel("Profile name", { exact: true }).waitFor();
  await pickChoice(page, "Upstream group", "Swap Group");
  const swapSaveRes = page.waitForResponse(
    (res) =>
      res.request().method() === "PUT" &&
      new URL(res.url()).pathname === "/api/ui/v1/profiles/work" &&
      res.status() === 200,
  );
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await swapSaveRes;
  await page.getByText("Profile saved").waitFor();

  const pausedSettings = await apiJson(page, "GET", core.adminUrl + "/api/ui/v1/settings");
  assert.equal(pausedSettings.crosscheck_paused, true);
  assert.equal(pausedSettings.settings.crosscheck.group, "swap-group");
  const pausedAlerts = await apiJson(
    page,
    "GET",
    core.adminUrl + "/api/ui/v1/alerts?kind=crosscheck_paused&state=open",
  );
  assert.equal(pausedAlerts.items.length, 1);

  await page.goto(core.adminUrl + "/settings");
  await page.getByText("Independent checks paused").waitFor();
  await page.getByRole("link", { name: /Open alert/i }).waitFor();
  await pickChoice(page, "Independent upstream group", "Swap Alt Group");
  const resumeSaveRes = page.waitForResponse(
    (res) =>
      res.request().method() === "PUT" &&
      new URL(res.url()).pathname === "/api/ui/v1/settings" &&
      res.status() === 200,
  );
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await resumeSaveRes;
  await page.getByText("Changes saved").waitFor();
  await page.getByText("Independent checks paused").waitFor({ state: "detached" });

  const resumedSettings = await apiJson(page, "GET", core.adminUrl + "/api/ui/v1/settings");
  assert.equal(resumedSettings.crosscheck_paused, false);
  assert.equal(resumedSettings.settings.crosscheck.group, "swap-alt-group");
  const openAfterResume = await apiJson(
    page,
    "GET",
    core.adminUrl + "/api/ui/v1/alerts?kind=crosscheck_paused&state=open",
  );
  assert.equal(openAfterResume.items.length, 0);
  const workAfterSwap = await apiJson(page, "GET", core.adminUrl + "/api/ui/v1/profiles/work/resolved");
  assert.equal(workAfterSwap.stored.upstream_group, "swap-group");

  // 10. Exercise lookup self-test during provider reload (409), then retry.
  let lookupReloadAttempts = 0;
  await page.route("**/api/ui/v1/lookup-providers/lp-alpha/test", async (route) => {
    if (route.request().method() === "POST") {
      lookupReloadAttempts += 1;
      if (lookupReloadAttempts === 1) {
        await route.fulfill({
          status: 409,
          contentType: "application/json",
          body: JSON.stringify({ error: { code: "conflict", message: "provider is being reloaded" } }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          at: new Date().toISOString(),
          result: "pass",
          verdict: "block",
          reason: "EDE 15",
          why: null,
        }),
      });
      return;
    }
    await route.continue();
  });
  await page.goto(core.adminUrl + "/lookups/lp-alpha");
  await page.getByRole("button", { name: /Test now/i }).click();
  await page.getByText("Provider is reloading").waitFor();
  await page.getByRole("button", { name: "Retry test" }).click();
  await page.getByText("Self-test finished: pass").waitFor();
  await page.getByText("Provider is reloading").waitFor({ state: "detached" });
  assert.equal(lookupReloadAttempts, 2);

  assert.deepEqual(status401, ["GET /api/ui/v1/session"]);
  assert.deepEqual(badStatuses, ["409 POST /api/ui/v1/lookup-providers/lp-alpha/test"]);
  const unexpectedErrors = errors.filter((e) => !/status of (401|409) \(/.test(e));
  assert.deepEqual(unexpectedErrors, []);
});

test("embedded live checks fail on a broken live write or missing bundle version update", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-negative-e2e-");

  const context = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: "light" });
  const setupPage = await context.newPage();
  setupPage.setDefaultTimeout(15_000);
  await setupPage.goto(core.adminUrl + "/");
  await completeFirstRunLogin(setupPage, core, "short!");

  await apiJson(setupPage, "POST", core.adminUrl + "/api/ui/v1/feeds", {
    id: "neg-manual",
    name: "Neg manual",
    format: "plain",
  });
  const seedRes = await setupPage.request.put(core.adminUrl + "/api/ui/v1/feeds/neg-manual/file", {
    headers: { "X-Picket-UI": "1", "Content-Type": "text/plain" },
    data: "initial.example\n",
  });
  assert.equal(seedRes.status(), 200);
  const initialSave = await seedRes.json();
  await waitForAcceptedFeedVersion(setupPage, core.adminUrl, "neg-manual", initialSave.version);
  await apiJson(setupPage, "POST", core.adminUrl + "/api/ui/v1/bundles", {
    id: "neg-block",
    name: "Neg block",
    purpose: "block",
    feeds: [{ feed: "neg-manual" }],
  });
  const initialHead = await waitForSettledBundleHead(setupPage, core.adminUrl, "neg-block", { expectedDnsKeys: 1 });

  // 1a. Broken live write (HTTP 500) must fail verifyLiveManualFeedEdit after submitting the PUT.
  const brokenWritePage = await context.newPage();
  brokenWritePage.setDefaultTimeout(15_000);
  let brokenPutCount = 0;
  await brokenWritePage.route("**/api/ui/v1/feeds/neg-manual/file*", async (route) => {
    if (route.request().method() === "PUT") {
      brokenPutCount += 1;
      await route.fulfill({
        status: 500,
        contentType: "application/json",
        body: JSON.stringify({ code: "internal", message: "simulated write error" }),
      });
      return;
    }
    await route.continue();
  });
  await assert.rejects(
    () =>
      verifyLiveManualFeedEdit(brokenWritePage, {
        adminUrl: core.adminUrl,
        feedName: "Neg manual",
        expectedInitialRule: "initial.example",
        expectedInitialContent: "initial.example\n",
        nextContent: "initial.example\nfailed-write.example\n",
        expectedNewRecord: "failed-write.example",
        verifyTimeout: 2_500,
      }),
    /Timeout/,
    "HTTP 500 on manual feed save must fail verifyLiveManualFeedEdit",
  );
  assert.equal(brokenPutCount, 1, "Broken-write negative case must reach and intercept the feed file PUT");
  await brokenWritePage.close();

  // 1b. Non-persisting live write (synthetic 200 without reaching Core) must still fail after reload.
  const phantomWritePage = await context.newPage();
  phantomWritePage.setDefaultTimeout(15_000);
  let phantomPutCount = 0;
  let phantomSawSaved = false;
  await phantomWritePage.route("**/api/ui/v1/feeds/neg-manual/file*", async (route) => {
    if (route.request().method() === "PUT") {
      phantomPutCount += 1;
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          version: "simulated-unpersisted",
          saved_at: new Date().toISOString(),
          changed: true,
        }),
      });
      return;
    }
    await route.continue();
  });
  await assert.rejects(
    () =>
      verifyLiveManualFeedEdit(phantomWritePage, {
        adminUrl: core.adminUrl,
        feedName: "Neg manual",
        expectedInitialRule: "initial.example",
        expectedInitialContent: "initial.example\n",
        nextContent: "initial.example\nphantom.example\n",
        expectedNewRecord: "phantom.example",
        verifyTimeout: 2_500,
        onSaved: () => {
          phantomSawSaved = true;
        },
      }),
    /Timeout/,
    "Unpersisted manual feed save must fail reload check in verifyLiveManualFeedEdit",
  );
  assert.equal(phantomPutCount, 1, "Phantom-write negative case must intercept the feed file PUT");
  assert.equal(phantomSawSaved, true, "Phantom-write negative case must fail specifically after reload");
  await phantomWritePage.close();

  // 2a. Missing bundle_version WebSocket event must fail even when a job event invalidates status and updates the DOM.
  const droppedEventPage = await context.newPage();
  droppedEventPage.setDefaultTimeout(15_000);
  const droppedEvents = trackUiEvents(droppedEventPage);
  let mockedEventsWs = null;
  await droppedEventPage.routeWebSocket(/\/api\/ui\/v1\/events$/, (ws) => {
    mockedEventsWs = ws;
  });
  let rebuiltWithoutEventHead = null;
  await assert.rejects(
    () =>
      verifyLiveBundleVersionUpdate(droppedEventPage, droppedEvents, {
        adminUrl: core.adminUrl,
        bundleId: "neg-block",
        bundleName: "Neg block",
        feedId: "neg-manual",
        searchQuery: "neg",
        expectedInitialHead: initialHead,
        baseVersion: initialSave.version,
        nextRuleContent: "dropped-event.example\n",
        eventTimeout: 2_500,
        afterSave: async () => {
          rebuiltWithoutEventHead = await waitForSettledBundleHead(setupPage, core.adminUrl, "neg-block", {
            expectedDnsKeys: 1,
            notHead: initialHead,
            timeout: 25_000,
          });
          assert.ok(mockedEventsWs, "Expected page to open mocked /api/ui/v1/events WebSocket");
          // Deliver only a job event (no bundle_version) and verify the UI actually refreshed Version from it.
          mockedEventsWs.send(
            JSON.stringify({
              type: "job",
              data: {
                kind: "bundle_build",
                target: "neg-block",
                job: "bundle_build:neg-block",
                phase: "end",
                coalesced: 0,
                dropped: 0,
                snapshot_epoch: 1,
                snapshot_seq: 999,
                light_depth: 0,
                light_dropped: 0,
                heavy_depth: 0,
                heavy_dropped: 0,
                heavy_completed: 1,
                heavy_failed: 0,
                heavy_running: null,
              },
            }),
          );
          await waitForBundleVersionText(droppedEventPage, rebuiltWithoutEventHead.slice(0, 16), 5_000);
        },
      }),
    /Timed out waiting for bundle_version event/,
    "Missing bundle_version event must fail verifyLiveBundleVersionUpdate even after job-driven status refresh",
  );
  assert.ok(rebuiltWithoutEventHead && rebuiltWithoutEventHead !== initialHead);
  await droppedEventPage.close();

  // 2b. Missing UI render of the specific published head must fail even after observing the real bundle_version event.
  const afterDroppedHead = rebuiltWithoutEventHead;
  const currentFile = await apiJson(setupPage, "GET", core.adminUrl + "/api/ui/v1/feeds/neg-manual/file");

  const staleUiPage = await context.newPage();
  staleUiPage.setDefaultTimeout(15_000);
  const staleEvents = trackUiEvents(staleUiPage);
  let freezeBundleStatus = false;
  await staleUiPage.route("**/api/ui/v1/bundles/neg-block/status*", async (route) => {
    const res = await route.fetch();
    if (!freezeBundleStatus) {
      await route.fulfill({ response: res });
      return;
    }
    const json = await res.json();
    json.head = afterDroppedHead;
    await route.fulfill({ response: res, contentType: "application/json", body: JSON.stringify(json) });
  });
  await staleUiPage.route("**/api/ui/v1/bundle-status*", async (route) => {
    const res = await route.fetch();
    if (!freezeBundleStatus) {
      await route.fulfill({ response: res });
      return;
    }
    const json = await res.json();
    if (Array.isArray(json)) {
      for (const item of json) {
        if (item?.bundle === "neg-block") item.head = afterDroppedHead;
      }
    }
    await route.fulfill({ response: res, contentType: "application/json", body: JSON.stringify(json) });
  });

  const staleCursorBefore = staleEvents.cursor();
  await assert.rejects(
    () =>
      verifyLiveBundleVersionUpdate(staleUiPage, staleEvents, {
        adminUrl: core.adminUrl,
        bundleId: "neg-block",
        bundleName: "Neg block",
        feedId: "neg-manual",
        searchQuery: "neg",
        expectedInitialHead: afterDroppedHead,
        baseVersion: currentFile.version,
        nextRuleContent: "stale-ui.example\n",
        eventTimeout: 25_000,
        renderTimeout: 2_000,
        afterInitialRendered: () => {
          freezeBundleStatus = true;
        },
      }),
    /Timeout/,
    "Stale bundle status head in UI must fail verifyLiveBundleVersionUpdate",
  );
  assert.ok(
    staleEvents
      .sliceSince(staleCursorBefore)
      .some(
        (ev) =>
          ev.type === "bundle_version" &&
          ev.data?.bundle === "neg-block" &&
          ev.data?.published === true &&
          typeof ev.data?.head === "string" &&
          ev.data.head !== afterDroppedHead,
      ),
    "Real bundle_version event should have been observed before the stale-UI head check timed out",
  );
  await staleUiPage.close();
  await setupPage.close();
});

// Signs in on a separate browser context and rotates the admin password so Core genuinely revokes
// every other browser's session and closes its WebSockets with 4401. Never logs credentials or cookies.
async function rotatePasswordFromOtherBrowser(otherContext, adminUrl, currentPassword, nextPassword) {
  const loginRes = await otherContext.request.post(`${adminUrl}/api/ui/v1/session`, {
    headers: { "X-Picket-UI": "1", "Content-Type": "application/json" },
    data: { user: "admin", password: currentPassword },
  });
  assert.equal(loginRes.status(), 200, `Other-browser POST /api/ui/v1/session failed with status ${loginRes.status()}`);

  const changeRes = await otherContext.request.post(`${adminUrl}/api/ui/v1/account/password`, {
    headers: { "X-Picket-UI": "1", "Content-Type": "application/json" },
    data: { current: currentPassword, new: nextPassword },
  });
  assert.equal(
    changeRes.status(),
    204,
    `Other-browser POST /api/ui/v1/account/password failed with status ${changeRes.status()}`,
  );
}

async function assertSessionExpiredAccessible(page, forbiddenCheck) {
  const heading = page.getByRole("heading", { name: "Session expired" });
  await heading.waitFor();
  await page.getByLabel("Password", { exact: true }).waitFor();
  await page.waitForFunction(() => document.activeElement?.matches('input[name="password"]') === true);
  // Wait for closing Base UI dialogs/alertdialogs to finish detaching before scanning overlays.
  await page.waitForFunction(() => !document.querySelector('[role="dialog"], [role="alertdialog"]'));

  assert.equal(await page.getByRole("dialog").count(), 0, "Authenticated dialogs must close on session expiry");
  assert.equal(await page.getByRole("alertdialog").count(), 0, "Confirmation alertdialogs must close on session expiry");

  const state = await page.evaluate(({ text, selector }) => {
    const expiredHeading = [...document.querySelectorAll("h1, h2")].find((el) =>
      el.textContent?.includes("Session expired"),
    );
    const pw = document.querySelector('input[name="password"]');
    const isVisible = (el) => {
      if (el.closest("[hidden], [inert]")) return false;
      const style = getComputedStyle(el);
      const rect = el.getBoundingClientRect();
      return style.display !== "none" && style.visibility !== "hidden" && rect.width > 0 && rect.height > 0;
    };
    const visibleOverlays = [
      ...document.querySelectorAll('[role="dialog"], [role="alertdialog"], .scrim, .popup, .finder'),
    ].some(isVisible);
    const hiddenShell = document.querySelector("[hidden][inert]");
    const visibleForbiddenText = text
      ? [...document.querySelectorAll("*")].some(
          (el) =>
            !el.closest("[hidden], [inert]") &&
            el.children.length === 0 &&
            (el.textContent ?? "").includes(text) &&
            getComputedStyle(el).display !== "none" &&
            getComputedStyle(el).visibility !== "hidden",
        )
      : false;
    const visibleForbiddenSelector = selector
      ? [...document.querySelectorAll(selector)].some(isVisible)
      : false;
    return {
      headingFound: Boolean(expiredHeading),
      headingHidden: Boolean(expiredHeading?.closest('[aria-hidden="true"], [inert], [hidden]')),
      pwFound: Boolean(pw),
      pwHidden: Boolean(pw?.closest('[aria-hidden="true"], [inert], [hidden]')),
      pwFocused: document.activeElement === pw,
      visibleOverlays,
      hasInertHiddenShell: Boolean(hiddenShell),
      visibleForbidden: visibleForbiddenText || visibleForbiddenSelector,
    };
  }, forbiddenCheck);

  assert.deepEqual(state, {
    headingFound: true,
    headingHidden: false,
    pwFound: true,
    pwHidden: false,
    pwFocused: true,
    visibleOverlays: false,
    hasInertHiddenShell: true,
    visibleForbidden: false,
  });
}

async function holdStartupScripts(page) {
  let heldCount = 0;
  let released = false;
  let resolveFirstHeld;
  const firstHeld = new Promise((resolve) => {
    resolveFirstHeld = resolve;
  });
  let releaseGate;
  const gate = new Promise((resolve) => {
    releaseGate = resolve;
  });
  const pending = [];
  const handler = (route) => {
    if (released) {
      const done = route.continue();
      pending.push(done);
      return done;
    }
    heldCount += 1;
    resolveFirstHeld();
    const done = gate.then(() => route.continue());
    pending.push(done);
    return done;
  };
  await page.route("**/assets/*.js", handler);
  return {
    firstHeld,
    count: () => heldCount,
    release: async () => {
      released = true;
      releaseGate();
      await Promise.all(pending);
      await page.unroute("**/assets/*.js", handler);
    },
  };
}

async function submitUiWrongPassword(page, candidate) {
  const [res] = await Promise.all([
    page.waitForResponse(
      (r) => r.request().method() === "POST" && new URL(r.url()).pathname === "/api/ui/v1/session",
    ),
    (async () => {
      await page.getByLabel("Password", { exact: true }).fill(candidate);
      await page.getByRole("button", { name: "Sign in" }).click();
    })(),
  ]);
  return res;
}

async function waitForAlertKind(page, adminUrl, kind, { timeout = 15_000 } = {}) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const data = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/alerts?state=open&limit=50`);
    const found = Array.isArray(data.items) ? data.items.find((a) => a.kind === kind) : undefined;
    if (found) return found;
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Timed out waiting for open alert of kind ${kind}`);
}

test("session expiry dismisses open dialogs and preserves drafts, multi-tab replacement refreshes protected reads, and logout retry resets root URL", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-session-e2e-");
  const contextA = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: "light" });
  const contextB = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: "light" });
  t.after(async () => {
    await contextB.close();
    await contextA.close();
  });

  const pw1 = "session-pass-1!";
  const pw2 = "session-pass-2!";
  const pw3 = "session-pass-3!";
  const pw4 = "session-pass-4!";

  const tab1 = await contextA.newPage();
  tab1.setDefaultTimeout(15_000);
  await tab1.goto(`${core.adminUrl}/`);
  await completeFirstRunLogin(tab1, core, pw1);
  await tab1.waitForFunction(() => !document.querySelector(".live-status"));

  // (a.1) Session expiry with a destructive confirmation alertdialog open ("Discard unsaved changes?").
  await tab1.goto(`${core.adminUrl}/admin`);
  await tab1.getByRole("heading", { name: "Administration" }).waitFor();
  const idleInput = tab1.getByRole("spinbutton", { name: "Idle timeout (minutes)" });
  await idleInput.waitFor();
  await idleInput.fill("95");
  await tab1.getByRole("link", { name: /^Overview/ }).first().click();
  await tab1.getByRole("alertdialog").waitFor();
  await tab1.getByText("Discard unsaved changes?").waitFor();

  await rotatePasswordFromOtherBrowser(contextB, core.adminUrl, pw1, pw2);
  await assertSessionExpiredAccessible(tab1, { text: "Discard unsaved changes?" });

  // Keyboard typing (relying on automatic focus) and real pointer hit-testing on Sign in must work.
  await tab1.keyboard.type(pw2);
  await tab1.getByRole("button", { name: "Sign in" }).click();
  await tab1.getByRole("heading", { name: "Session expired" }).waitFor({ state: "detached" });

  // Draft survives reauthentication and the pending destructive discard/navigation does NOT auto-resume.
  assert.equal(new URL(tab1.url()).pathname, "/admin");
  assert.equal(await idleInput.inputValue(), "95");
  assert.equal(await tab1.getByRole("alertdialog").count(), 0);
  assert.equal(await tab1.getByText("Discard unsaved changes?").count(), 0);

  // (a.2) Session expiry with Finder dialog (Control+k) open.
  await tab1.waitForFunction(() => !document.querySelector(".live-status"));
  await tab1.keyboard.press("Control+k");
  await tab1.getByRole("dialog").waitFor();
  await tab1.getByLabel("Search everywhere").waitFor();

  await rotatePasswordFromOtherBrowser(contextB, core.adminUrl, pw2, pw3);
  await assertSessionExpiredAccessible(tab1, { selector: '[aria-label="Search everywhere"], .finder' });

  await tab1.keyboard.type(pw3);
  await tab1.getByRole("button", { name: "Sign in" }).click();
  await tab1.getByRole("heading", { name: "Session expired" }).waitFor({ state: "detached" });

  assert.equal(new URL(tab1.url()).pathname, "/admin");
  assert.equal(await tab1.getByRole("dialog").count(), 0);
  assert.equal(await idleInput.inputValue(), "95");
  await tab1.getByRole("button", { name: "Cancel" }).click();

  // (b.1) Multi-tab session replacement: tab1 replaces the browser's session via a password change while
  // profilesTab (same cookie jar) receives Core's real 4401 close, confirms the replacement cookie,
  // stays signed in, refreshes /profiles, and completes subsequent protected reads.
  const profilesTab = await contextA.newPage();
  profilesTab.setDefaultTimeout(15_000);
  let wsCount = 0;
  let forwardServerClose = null;
  let releaseSecondSocket = null;
  let resolveServerClosed;
  const serverClosed4401 = new Promise((resolve) => {
    resolveServerClosed = resolve;
  });
  await profilesTab.routeWebSocket(/\/api\/ui\/v1\/events$/, (ws) => {
    wsCount += 1;
    if (wsCount === 1) {
      const server = ws.connectToServer();
      server.onClose((code, reason) => {
        forwardServerClose = () => ws.close({ code, reason });
        resolveServerClosed(code);
      });
      return;
    }
    // Hold the reconnect socket until after GET /profiles completes so we prove the session
    // replacement effect itself refreshes protected data rather than relying on socket resync.
    releaseSecondSocket = () => {
      ws.connectToServer();
    };
  });
  await profilesTab.goto(`${core.adminUrl}/profiles`);
  await profilesTab.getByRole("heading", { name: "Profiles" }).waitFor();
  await profilesTab.waitForFunction(() => !document.querySelector(".live-status"));

  await tab1.getByLabel("Current password", { exact: true }).fill(pw3);
  await tab1.getByLabel("New password", { exact: true }).fill(pw4);
  await tab1.getByLabel("Confirm new password", { exact: true }).fill(pw4);
  await tab1.getByRole("button", { name: "Change password" }).click();
  await tab1.getByText("Password changed").waitFor();

  // Core closed profilesTab's old-session socket with 4401 while tab1's Set-Cookie committed the replacement session.
  assert.equal(await serverClosed4401, 4401);
  const confirmOk = profilesTab.waitForResponse(
    (res) =>
      res.request().method() === "GET" &&
      new URL(res.url()).pathname === "/api/ui/v1/session" &&
      new URL(res.url()).searchParams.get("activity") === "false" &&
      res.status() === 200,
  );
  const profilesRefetched = profilesTab.waitForResponse(
    (res) =>
      res.request().method() === "GET" &&
      new URL(res.url()).pathname === "/api/ui/v1/profiles" &&
      res.status() === 200,
  );
  assert.ok(forwardServerClose, "Expected Core 4401 close callback for profilesTab");
  await forwardServerClose();
  await confirmOk;
  await profilesRefetched;
  releaseSecondSocket?.();
  assert.equal(await profilesTab.getByRole("heading", { name: "Session expired" }).count(), 0);
  await profilesTab.waitForFunction(() => !document.querySelector(".live-status"));

  // Subsequent protected read on profilesTab succeeds under the replacement session.
  const devicesRead = profilesTab.waitForResponse(
    (res) =>
      res.request().method() === "GET" &&
      new URL(res.url()).pathname === "/api/ui/v1/devices" &&
      res.status() === 200,
  );
  await profilesTab.getByRole("link", { name: /^Client Devices/ }).first().click();
  await devicesRead;
  await profilesTab.getByRole("heading", { name: "Client Devices" }).waitFor();
  await profilesTab.close();

  // (b.2) Logout failure -> safe named retry (?session=<id>) -> real Core 204 -> full root URL reset.
  await tab1.goto(`${core.adminUrl}/?window=6h#section`);
  await tab1.getByRole("heading", { name: "Overview" }).waitFor();
  assert.equal(new URL(tab1.url()).search, "?window=6h");
  assert.equal(new URL(tab1.url()).hash, "#section");

  const deleteCalls = [];
  const sessionRouteHandler = async (route) => {
    const req = route.request();
    if (req.method() !== "DELETE") {
      await route.continue();
      return;
    }
    const url = new URL(req.url());
    const hadSessionParam = url.searchParams.has("session");
    const sessionParamNonEmpty = Boolean(url.searchParams.get("session"));
    deleteCalls.push({ hadSessionParam, sessionParamNonEmpty });
    if (deleteCalls.length === 1) {
      await route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({ error: { code: "unavailable", message: "store temporarily busy" } }),
      });
      return;
    }
    await route.continue();
  };
  await tab1.route("**/api/ui/v1/session*", sessionRouteHandler);

  await tab1.getByRole("button", { name: "Account menu" }).click();
  await tab1.getByRole("menuitem", { name: "Log out" }).click();
  await tab1.getByText("Sign-out not confirmed").waitFor();
  assert.deepEqual(deleteCalls, [{ hadSessionParam: false, sessionParamNonEmpty: false }]);
  assert.equal(await tab1.getByRole("heading", { name: "Overview" }).isVisible(), true);

  const retry204 = tab1.waitForResponse(
    (res) =>
      res.request().method() === "DELETE" &&
      new URL(res.url()).pathname === "/api/ui/v1/session" &&
      res.status() === 204,
  );
  await tab1.getByRole("button", { name: "Try again" }).click();
  await retry204;
  await tab1.getByRole("heading", { name: "Sign in to Picket" }).waitFor();
  assert.deepEqual(deleteCalls, [
    { hadSessionParam: false, sessionParamNonEmpty: false },
    { hadSessionParam: true, sessionParamNonEmpty: true },
  ]);

  const signedOutUrl = new URL(tab1.url());
  assert.equal(signedOutUrl.pathname, "/");
  assert.equal(signedOutUrl.search, "");
  assert.equal(signedOutUrl.hash, "");
  await tab1.unroute("**/api/ui/v1/session*", sessionRouteHandler);
});

test("light first paint avoids dark flash when startup JS is delayed, saved dark theme takes precedence, and offline picket-core passwd resets credentials cleanly", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-offline-theme-e2e-");
  const context = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: "light" });
  t.after(async () => {
    await context.close();
  });

  const page = await context.newPage();
  page.setDefaultTimeout(15_000);

  // (e) Signed-out first paint in a light-mode browser while startup JS is delayed: must render light immediately.
  // Use waitUntil: "commit" because <script type="module"> defers DOMContentLoaded until the JS bundle arrives.
  const firstLoadHold = await holdStartupScripts(page);
  await page.goto(`${core.adminUrl}/`, { waitUntil: "commit" });
  await firstLoadHold.firstHeld;
  await page.waitForFunction(() => getComputedStyle(document.documentElement).getPropertyValue("--canvas").trim() !== "");

  const preJsLightPaint = await page.evaluate(() => ({
    dataTheme: document.documentElement.getAttribute("data-theme"),
    colorScheme: getComputedStyle(document.documentElement).colorScheme,
    bodyBg: getComputedStyle(document.body).backgroundColor,
  }));
  assert.ok(firstLoadHold.count() >= 1, "Expected startup JS bundle to be delayed during first paint");
  assert.deepEqual(preJsLightPaint, {
    dataTheme: null,
    colorScheme: "light",
    bodyBg: "rgb(255, 255, 255)",
  });

  await firstLoadHold.release();
  await page.getByRole("heading", { name: "Sign in to Picket" }).waitFor();
  await page.locator('html[data-theme="light"]').waitFor();
  assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor), "rgb(255, 255, 255)");

  // Sign in with initial password and skip first-run setup so initial-password stays on disk for offline passwd.
  await page.getByLabel("Password", { exact: true }).fill(core.initialPassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Set administrator password" }).waitFor();
  await page.getByRole("button", { name: "Continue for now" }).click();
  await page.getByRole("heading", { name: "Overview" }).waitFor();
  await access(core.initPasswordPath);

  // Save Dark theme preference on the account, then reload with delayed JS: saved dark must take precedence.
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

  const reloadHold = await holdStartupScripts(page);
  await page.reload({ waitUntil: "commit" });
  await reloadHold.firstHeld;
  await page.waitForFunction(() => getComputedStyle(document.documentElement).getPropertyValue("--canvas").trim() !== "");
  assert.equal(await page.evaluate(() => document.documentElement.getAttribute("data-theme")), null);
  assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor), "rgb(255, 255, 255)");

  await reloadHold.release();
  // First-run setup was only skipped in memory for this session, so reload returns to setup while still applying Dark.
  await page.getByRole("heading", { name: "Set administrator password" }).waitFor();
  await page.locator('html[data-theme="dark"]').waitFor();
  assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor), "rgb(16, 18, 22)");

  // (d) Stop Core, run offline `picket-core passwd`, verify initial-password removed, restart Core on same dataDir.
  await core.stop();
  const offlinePassword = "offline-reset-pass!";
  try {
    execFileSync(CORE_BIN, ["passwd", "--data-dir", core.dataDir], {
      input: `${offlinePassword}\n`,
      stdio: ["pipe", "ignore", "ignore"],
    });
  } catch (err) {
    const status = err && typeof err === "object" && "status" in err ? err.status : "unknown";
    throw new Error(`picket-core passwd failed (status ${status})`);
  }
  await assert.rejects(() => access(core.initPasswordPath), "picket-core passwd must remove initial-password");

  await core.restart();

  // Same browser context still holds the pre-restart cookie; Core returns 401 session_expired.
  await page.goto(`${core.adminUrl}/`);
  await page.getByRole("heading", { name: "Session expired" }).waitFor();
  await page.locator('html[data-theme="light"]').waitFor();

  // Old initial password is refused.
  await page.getByLabel("Password", { exact: true }).fill(core.initialPassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByText("The password is wrong.").waitFor();

  // Offline replacement password signs straight into Overview (no first-run setup) with saved Dark theme intact.
  await page.getByLabel("Password", { exact: true }).fill(offlinePassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Overview" }).waitFor();
  assert.equal(await page.getByRole("heading", { name: "Set administrator password" }).count(), 0);
  await page.locator('html[data-theme="dark"]').waitFor();
  assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor), "rgb(16, 18, 22)");
});

test("failed sign-in throttling returns 429 with Retry-After and raises ui_auth_failures alert in isolated picket-core", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-throttle-e2e-");
  const observerContext = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: "light" });
  const attackerContext = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: "light" });
  t.after(async () => {
    await attackerContext.close();
    await observerContext.close();
  });

  const observerPassword = "observer-pass-1!";

  // Sign in Context A first so its existing session keeps observing Alerts while Context B triggers the IP block.
  const observerPage = await observerContext.newPage();
  observerPage.setDefaultTimeout(15_000);
  await observerPage.goto(`${core.adminUrl}/`);
  await completeFirstRunLogin(observerPage, core, observerPassword);
  await observerPage.waitForFunction(() => !document.querySelector(".live-status"));
  await observerPage.goto(`${core.adminUrl}/alerts`);
  await observerPage.getByRole("heading", { name: "Alerts" }).waitFor();

  const initialAlerts = await apiJson(observerPage, "GET", `${core.adminUrl}/api/ui/v1/alerts?state=open&limit=50`);
  assert.equal(
    initialAlerts.items.some((a) => a.kind === "ui_auth_failures"),
    false,
    "Fresh Core should not start with a ui_auth_failures alert",
  );

  // Context B sends 4 failed UI sign-ins (401), then a 5th that triggers 429 + Retry-After.
  const attackerPage = await attackerContext.newPage();
  attackerPage.setDefaultTimeout(15_000);
  await attackerPage.goto(`${core.adminUrl}/`);
  await attackerPage.getByRole("heading", { name: "Sign in to Picket" }).waitFor();

  for (let attempt = 1; attempt <= 4; attempt++) {
    const res = await submitUiWrongPassword(attackerPage, `wrong-attempt-${attempt}`);
    assert.equal(res.status(), 401, `Attempt ${attempt} should return 401`);
    await attackerPage.getByText("The password is wrong.").waitFor();
  }

  const fifthRes = await submitUiWrongPassword(attackerPage, "wrong-attempt-5");
  assert.equal(fifthRes.status(), 429, "5th failed sign-in in 1 minute must return 429");
  const retryAfterSec = Number.parseInt(fifthRes.headers()["retry-after"] ?? "", 10);
  assert.ok(Number.isFinite(retryAfterSec) && retryAfterSec > 0, "429 response must include positive Retry-After");
  await attackerPage.getByRole("alert").filter({ hasText: /Try again in /i }).waitFor();

  // While blocked, even the correct password is refused with 429 and no Set-Cookie, while Context A still works.
  const blockedRightRes = await attackerContext.request.post(`${core.adminUrl}/api/ui/v1/session`, {
    headers: { "X-Picket-UI": "1", "Content-Type": "application/json" },
    data: { user: "admin", password: observerPassword },
  });
  assert.equal(blockedRightRes.status(), 429);
  assert.equal(blockedRightRes.headers()["set-cookie"], undefined);
  await apiJson(observerPage, "GET", `${core.adminUrl}/api/ui/v1/alerts?state=open&limit=50`);

  // Wait for Core's 1-minute IP block window to expire, then record 5 more failures (10 within 10 min -> alert).
  await new Promise((r) => setTimeout(r, retryAfterSec * 1000 + 1_500));

  let boundaryRetries = 0;
  let postBlockFailures = 0;
  while (postBlockFailures < 4) {
    const attemptNum = 6 + postBlockFailures;
    const res = await attackerContext.request.post(`${core.adminUrl}/api/ui/v1/session`, {
      headers: { "X-Picket-UI": "1", "Content-Type": "application/json" },
      data: { user: "admin", password: `wrong-attempt-${attemptNum}` },
    });
    if (res.status() === 429 && postBlockFailures === 0 && boundaryRetries < 3) {
      const extraSec = Number.parseInt(res.headers()["retry-after"] ?? "1", 10);
      boundaryRetries += 1;
      await new Promise((r) => setTimeout(r, Math.max(1, extraSec) * 1000 + 500));
      continue;
    }
    assert.equal(res.status(), 401, `Post-block attempt ${attemptNum} should return 401`);
    postBlockFailures += 1;
  }

  const tenthRes = await submitUiWrongPassword(attackerPage, "wrong-attempt-10");
  assert.equal(tenthRes.status(), 429, "10th failed sign-in must block again with 429");
  await attackerPage.getByRole("alert").filter({ hasText: /Try again in /i }).waitFor();

  // Context A observes the ui_auth_failures alert via both API and the mounted /alerts page.
  const authAlert = await waitForAlertKind(observerPage, core.adminUrl, "ui_auth_failures", { timeout: 15_000 });
  assert.equal(authAlert.kind, "ui_auth_failures");
  assert.equal(authAlert.severity, "warning");
  assert.match(authAlert.title, /Repeated failed UI sign-ins from 127\.0\.0\.1/);
  await observerPage.getByText(authAlert.title).first().waitFor({ timeout: 15_000 });
});
