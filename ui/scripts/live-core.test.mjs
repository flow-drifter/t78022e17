// End-to-end browser verification of the embedded live console against a real picket-core binary.
// Run after `npm run build` and rebuilding `picket-core` so Core embeds the fresh ui/dist:
//   node --test scripts/live-core.test.mjs
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import { once } from "node:events";
import { access, mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import https from "node:https";
import net from "node:net";
import path from "node:path";
import { describe, test as nodeTest } from "node:test";
import tls from "node:tls";
import zlib, { gzipSync } from "node:zlib";
import { chromium } from "playwright-core";

const CORE_BIN = process.env.PICKET_CORE_BIN || path.resolve(import.meta.dirname, "../../target/debug/picket-core");
const PLUGIN_BIN = process.env.PICKET_PLUGIN_BIN || path.resolve(import.meta.dirname, "../../target/debug/picket-plugin-tests");
const DIST_INDEX = path.resolve(import.meta.dirname, "../dist/index.html");
const TMP_BASE = process.env.TMPDIR || process.env.RUNNER_TEMP || path.resolve(import.meta.dirname, "../../target/tmp");
const MAX_STARTUP_BUFFER = 16 * 1024;

// Each test has a core, a data directory and a browser of its own, and mostly waits: three run at a time.
const tests = [];
function test(name, run) {
  tests.push([name, run]);
}

function pathnameOf(url) {
  try {
    return new URL(url).pathname;
  } catch {
    return "<invalid-url>";
  }
}

// Ports below the range that the system gives to port 0 and to outgoing connections, so no other core or
// browser takes one between this check and the start of core.
async function reserveFreePorts(count) {
  const ports = new Set();
  for (let tries = 0; ports.size < count; tries++) {
    assert.ok(tries < 200, "no free ports");
    const port = crypto.randomInt(20_000, 32_000);
    const free = await new Promise((resolve) => {
      const srv = net.createServer();
      srv.once("error", () => resolve(false));
      srv.listen(port, "127.0.0.1", () => srv.close(() => resolve(true)));
    });
    if (free) ports.add(port);
  }
  return [...ports];
}

// A synchronous Core command blocks Playwright in the other tests while their pages keep running.
// A message can disappear or a wait can time out before the next check. Report only the status.
// The output can contain a password, and the original error can name local paths.
async function runOfflineCore(command, args, input) {
  let status;
  try {
    const child = spawn(CORE_BIN, [command, ...args], {
      stdio: [input === undefined ? "ignore" : "pipe", "ignore", "ignore"],
    });
    child.stdin?.on("error", (err) => {
      status = err.code ?? "stdin error";
    });
    child.stdin?.end(input);
    const [code, signal] = await once(child, "close");
    if (code === 0 && !status) return;
    status = signal ?? (code || status);
  } catch (err) {
    status = err.code ?? "unknown";
  }
  throw new Error(`picket-core ${command} failed (status ${status})`);
}

async function initCore(dataDir, extraArgs = []) {
  await runOfflineCore("init", ["--data-dir", dataDir, "--web-addresses", "127.0.0.1", ...extraArgs]);
  const initPasswordPath = path.join(dataDir, "initial-password");
  const initialPassword = (await readFile(initPasswordPath, "utf8")).trim();
  assert.ok(initialPassword.length > 0, "initial-password should be non-empty");
  return { initialPassword, initPasswordPath };
}

const ANSI_ESCAPE_RE = new RegExp(`${String.fromCodePoint(27)}\\[[0-9;]*m`, "g");

async function launchCore(dataDir, { anyPort = true, env = {} } = {}) {
  const args = ["run", ...(anyPort ? ["--any-port"] : []), "--data-dir", dataDir];
  const child = spawn(CORE_BIN, args, {
    stdio: ["ignore", "pipe", "pipe"],
    // Core refuses time-dated work (inventory uploads, LAN CA rotation) until it trusts the
    // host's clock, and a CI runner can report its clock unsynchronised for over a minute, longer
    // than any bounded wait here. These tests don't exercise clock sync, so state that the host
    // keeps time, as the container image does. Core's Rust tests cover the unsynchronised refusals.
    env: { ...process.env, RUST_LOG: "info", NO_COLOR: "1", PICKET_CLOCK_SYNCED: "1", ...env },
  });

  const { adminUrl, edgeHost, edgePort } = await new Promise((resolve, reject) => {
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
      const plain = startupBuf.replaceAll(ANSI_ESCAPE_RE, "");
      const m = /admin:\s*(?:\[::\]|0\.0\.0\.0|127\.0\.0\.1|\[::1\]):(\d+)/.exec(plain);
      if (m && /picket-core started/.test(plain)) {
        const edgeMatch = /\bedge=(\[[^\]]+\]|[^\s:]+):(\d+)/.exec(plain);
        cleanupListeners();
        // Drain remaining output without retaining or printing runtime logs.
        child.stdout.resume();
        child.stderr.resume();
        const rawHost = edgeMatch?.[1] ?? "127.0.0.1";
        const resolvedEdgeHost =
          rawHost === "[::]" || rawHost === "0.0.0.0" ? "127.0.0.1" : rawHost.replaceAll(/^\[|\]$/g, "");
        resolve({
          adminUrl: `https://127.0.0.1:${m[1]}`,
          edgeHost: resolvedEdgeHost,
          edgePort: edgeMatch ? Number.parseInt(edgeMatch[2], 10) : null,
        });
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
    edgeHost,
    edgePort,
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

async function startCore(dataDir, { fixedPorts = false, env = {} } = {}) {
  const initArgs = [];
  if (fixedPorts) {
    const [webPort, downloadsPort, edgePort] = await reserveFreePorts(3);
    initArgs.push("--web-port", String(webPort), "--downloads-port", String(downloadsPort), "--edge-port", String(edgePort));
  }
  const { initialPassword, initPasswordPath } = await initCore(dataDir, initArgs);
  let instance = await launchCore(dataDir, { anyPort: !fixedPorts, env });
  return {
    dataDir,
    initialPassword,
    initPasswordPath,
    get adminUrl() {
      return instance.adminUrl;
    },
    get edgeHost() {
      return instance.edgeHost;
    },
    get edgePort() {
      return instance.edgePort;
    },
    stop: async () => {
      await instance.stop();
    },
    restart: async (beforeStart) => {
      await instance.stop();
      if (beforeStart) await beforeStart();
      instance = await launchCore(dataDir, { anyPort: !fixedPorts, env });
      return instance.adminUrl;
    },
  };
}

// Single cleanup hook so teardown always runs in reverse order: browser -> picket-core -> dataDir.
async function startTestEnvironment(t, prefix, opts = {}) {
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
  core = await startCore(dataDir, opts);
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
  const expectedPath = `/bundles/${bundleId}?purpose=block`;

  await page.goto(`${adminUrl}${expectedPath}`);
  await page.getByRole("heading", { name: "Bundles" }).waitFor({ timeout });
  await page.waitForFunction(() => !document.querySelector(".live-status"), undefined, { timeout });
  await page.locator(".inspector").getByText("Bundle details").waitFor({ timeout });
  await page.locator(".inspector .identity", { hasText: "Block bundle" }).waitFor({ timeout });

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

    // Confirm the address, the filter, the inspector and table row selection all survived the live refresh.
    const currentUrl = new URL(page.url());
    assert.equal(currentUrl.pathname + currentUrl.search, expectedPath);
    await page.getByRole("button", { name: "Clear purpose filter Block", exact: true }).waitFor();
    assert.match(await page.locator(".inspector .identity").innerText(), /Block bundle/);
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
  await page.getByRole("button", { name: "Edit as text" }).click({ timeout });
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

  // 3b. Turn on Compact rows, await its PUT, reload: Core restores it and keeps the saved Dark theme.
  const compactSaved = page.waitForResponse(
    (res) =>
      res.request().method() === "PUT" &&
      new URL(res.url()).pathname === "/api/ui/v1/account/preferences" &&
      res.status() === 200,
  );
  await page.getByRole("button", { name: "Account menu" }).click();
  await page.getByRole("menuitemcheckbox", { name: "Compact rows" }).click();
  await compactSaved;
  await page.keyboard.press("Escape");
  await page.locator(".console.compact").waitFor();
  await page.reload();
  await page.getByRole("heading", { name: "Overview" }).waitFor();
  await page.locator(".console.compact").waitFor();
  await page.locator('html[data-theme="dark"]').waitFor();
  await page.getByRole("button", { name: "Account menu" }).click();
  assert.equal(
    await page.getByRole("menuitemcheckbox", { name: "Compact rows" }).getAttribute("aria-checked"),
    "true",
  );
  await page.keyboard.press("Escape");

  // 4. Save real session limit in Administration, reload to verify persistence, test inline validation failure,
  //    and verify an independent Core settings update pushes to the mounted screen over WebSocket without reload.
  await page.goto(core.adminUrl + "/administration");
  await page.getByRole("heading", { name: "Administration" }).waitFor();
  const idleInput = page.getByRole("textbox", { name: "Idle timeout" });
  await idleInput.waitFor();
  await idleInput.fill("15h");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.locator(".field-error", { hasText: /must be at least web\.session_idle/i }).waitFor();

  await idleInput.fill("90m");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.getByText("Changes saved").waitFor();

  await page.reload();
  await page.getByRole("heading", { name: "Administration" }).waitFor();
  assert.equal(await page.getByRole("textbox", { name: "Idle timeout" }).inputValue(), "1h30m");

  // 4b. Verify real bundle_version WebSocket invalidation updates a mounted live screen without reload:
  //     seed a known initial published head for e2e-block, open /bundles/e2e-block?purpose=block, apply a
  //     distinct manual feed edit, observe the matching bundle_version event, and assert that exact
  //     published head renders in place while the selection and the filter in the address survive.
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
    expectedInitialHead: initialHead,
    baseVersion: initialSave.version,
    nextRuleContent: "blocked.example\n",
  });
  const afterStatus = await apiJson(page, "GET", core.adminUrl + "/api/ui/v1/bundles/e2e-block/status");
  assert.equal(afterStatus.head, publishedHead, "Core bundle status should report the published head from bundle_version");

  // 4c. Repeat key verify-links.mjs checks against live Core routes: middle-click new tab, search/filter reload,
  //     Back navigation, live Finder middle-click, and exact timestamps without per-cell tab stops.
  await page.getByLabel("Close details").click();
  assert.equal(new URL(page.url()).pathname + new URL(page.url()).search, "/bundles?purpose=block");
  const bundleRowLink = page.locator(".grid tbody a.row-link", { hasText: "E2E block" });
  assert.equal(await bundleRowLink.getAttribute("href"), "/bundles/e2e-block?purpose=block");
  const [bundleTab] = await Promise.all([
    context.waitForEvent("page"),
    bundleRowLink.click({ button: "middle" }),
  ]);
  // The placeholder shown while the bundle loads has a heading too: wait for the bundle's own text.
  await bundleTab.locator(".inspector .identity", { hasText: "Block bundle" }).waitFor();
  assert.equal(new URL(bundleTab.url()).pathname + new URL(bundleTab.url()).search, "/bundles/e2e-block?purpose=block");
  await bundleTab.getByLabel("Close details").click();
  assert.equal(new URL(bundleTab.url()).pathname + new URL(bundleTab.url()).search, "/bundles?purpose=block");
  await bundleTab.getByRole("button", { name: "Clear purpose filter Block", exact: true }).waitFor();
  await bundleTab.close();
  assert.equal(await page.locator(".inspector").count(), 0);

  // 5. Real Core Overview telemetry, System status, Clients, Profiles, Diagnostics, and Alerts load cleanly.
  await page.goto(core.adminUrl + "/");
  await page.getByRole("heading", { name: "Overview" }).waitFor();
  await page.getByRole("heading", { name: /DNS activity/ }).waitFor();
  await page.getByRole("heading", { name: "Record changes" }).waitFor();
  await page.getByRole("heading", { name: "Devices", exact: true }).waitFor();
  await page.getByRole("heading", { name: "Profiles", exact: true }).waitFor();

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
  await page.goto(core.adminUrl + "/status?window=6h");
  await page.getByRole("heading", { name: "System status" }).waitFor();
  await queuesRes;
  await page.getByText("Resource usage", { exact: true }).waitFor();
  await page.getByText("Background jobs", { exact: true }).waitFor();
  await page.getByText("Storage", { exact: true }).waitFor();

  // Navigating to a non-time-scoped page does not leak ?window=6h into its URL.
  await page.getByRole("link", { name: /^Alerts/ }).first().click();
  await page.getByRole("heading", { name: "Alerts" }).waitFor();
  assert.equal(new URL(page.url()).searchParams.has("window"), false);

  // Explicit custom historical range older than retention triggers real Core 422 range_not_retained and recovers on Reset.
  await page.goto(
    core.adminUrl + "/status?from=2020-01-01T00:00:00.000Z&to=2020-01-01T02:00:00.000Z",
  );
  await page.getByRole("heading", { name: "System status" }).waitFor();
  await page.getByText("Outside retained history").first().waitFor();
  await page.getByRole("button", { name: "Reset to last 24 hours" }).first().click();
  await page.getByText("Outside retained history").first().waitFor({ state: "detached" });

  await page.goto(core.adminUrl + "/client-devices");
  await page.getByRole("heading", { name: "Client Devices" }).waitFor();
  assert.equal(await page.locator("tbody .time-trigger").count(), 0);

  await page.goto(core.adminUrl + "/profiles");
  await page.getByRole("heading", { name: "Profiles" }).waitFor();

  await page.goto(core.adminUrl + "/diagnostics");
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
  assert.equal(new URL(page.url()).pathname + new URL(page.url()).search, "/diagnostics?q=picket");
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
  // and the expected 422s (intentional out-of-retention 2020 /metrics & /queues; invalid session limits are
  // caught client-side before PUT /settings) should appear.
  assert.deepEqual(status401, ["GET /api/ui/v1/session", "POST /api/ui/v1/session"]);
  const unique422 = new Set(status422);
  assert.deepEqual(
    unique422,
    new Set([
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
  const checkRequests = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  page.on("response", (res) => {
    const u = new URL(res.url());
    if (u.pathname.endsWith("/explain")) {
      explainRequests.push(`${u.pathname}?${u.searchParams.toString()}`);
    }
    if (u.pathname.endsWith("/check-name")) checkRequests.push(res.status());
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
  // Uploads queue ingestion. Let each bundle's first build see the accepted rules.
  await saveManualFeed(page, core.adminUrl, "prof-block-feed", "blocked.example\n");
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
  await saveManualFeed(page, core.adminUrl, "prof-allow-feed", "allowed.example\n");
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

  // The profile check reads published data. Creating a bundle only queues its first build.
  for (const id of ["prof-block", "prof-allow"]) {
    await waitForSettledBundleHead(page, core.adminUrl, id, { expectedDnsKeys: 1 });
  }

  // 3. Create a real test forward zone through the live UI (/forward-zones/new).
  await page.goto(core.adminUrl + "/forward-zones/new");
  await page.getByRole("textbox", { name: "DNS zone", exact: true }).fill("lab.example");
  await pickChoice(page, "Upstream group", "Lab Resolver");
  await page.getByRole("button", { name: "Create forward zone" }).click();
  await page.getByText("Forward zone created").waitFor();
  // Its ID is generated.
  await page.waitForURL(/\/forward-zones\/[0-9a-f-]{36}$/);
  const zoneId = new URL(page.url()).pathname.split("/").at(-1);

  // 4. Edit the existing non-default profile (/profiles/work/settings), check invalid input, and save.
  await page.goto(core.adminUrl + "/profiles/work/settings");
  await page.getByLabel("Profile name", { exact: true }).waitFor();
  assert.equal(await page.getByLabel("Minimum answer TTL (seconds)", { exact: true }).inputValue(), "15");
  assert.equal(await page.getByLabel("Maximum answer TTL (seconds)", { exact: true }).inputValue(), "120");

  // Assign real forward zone via reused #1057 selector.
  await pickChoice(page, "Forward zones", /lab\.example.*Lab Resolver/i);
  await page.keyboard.press("Escape");

  // Attach lookup providers, and set their phases and the budget.
  await pickChoice(page, "Lookup providers", "Beta Lookup");
  await page.getByRole("option", { name: "Alpha Lookup" }).click();
  await page.keyboard.press("Escape");
  await pickChoice(page, "Phase for Alpha Lookup", "After answering");
  await page.getByLabel("Lookup time budget (ms)", { exact: true }).fill("250");

  // Attach block and allow bundles.
  await pickChoice(page, "Block bundles", "Prof block");
  await page.keyboard.press("Escape");
  await pickChoice(page, "Allow bundles", "Prof allow");
  await page.keyboard.press("Escape");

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
  await page.getByRole("spinbutton", { name: "Blocked reply lifetime (seconds)", exact: true }).fill("45");

  await page.getByLabel("Minimum answer TTL (seconds)").fill("600");
  await page.getByLabel("Maximum answer TTL (seconds)").fill("300");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.locator(".field-error", { hasText: /cannot be shorter than the shortest/i }).waitFor();

  await page.getByLabel("Minimum answer TTL (seconds)").fill("60");
  await page.getByLabel("Maximum answer TTL (seconds)").fill("900");

  await pickChoice(page, "Answer checks", "Check every answer");
  await pickChoice(page, "Private reverse lookups", "Send to the upstream group");

  await pickChoice(page, "Feed categories that alert", "Privacy");
  await page.keyboard.press("Escape");
  await pickChoice(page, "Lookup alert scope", "Selected lookup providers");
  await page.getByRole("combobox", { name: "Alert for lookup providers" }).click();
  await page.getByRole("option", { name: /Alpha Lookup/, selected: true }).click();
  await page.getByRole("button", { name: "Done", exact: true }).click();

  const saveRes = page.waitForResponse(
    (res) =>
      res.request().method() === "PUT" &&
      new URL(res.url()).pathname === "/api/ui/v1/profiles/work" &&
      res.status() === 200,
  );
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await saveRes;
  await page.getByText("Profile saved", { exact: true }).waitFor();

  // 5. Reload /profiles/work and verify persisted policy, forward-zone assignment, and bidirectional navigation.
  await page.goto(core.adminUrl + "/profiles/work");
  await page.reload();
  const inspector = page.locator(".inspector");
  const openPanel = inspector.locator('[role="tabpanel"]:not([hidden])');
  await openPanel.getByRole("link", { name: /Beta Lookup.*Lookup provider/ }).waitFor();
  await openPanel.getByRole("link", { name: /Alpha Lookup.*Lookup provider/ }).waitFor();

  const zoneLink = openPanel.getByRole("link", { name: /lab\.example.*Forward zone/ });
  await zoneLink.waitFor();

  // The saved values themselves are in Settings.
  await inspector.getByRole("tab", { name: "Settings" }).click();
  for (const value of ["Blocked and problem queries", "Custom address", "Check every answer", "Send to the upstream group"]) {
    await openPanel.getByText(value, { exact: true }).first().waitFor();
  }
  for (const [label, value] of [
    ["Custom block IPv4 address (optional)", "192.0.2.60"],
    ["Custom block IPv6 address (optional)", "2001:db8::60"],
    ["Blocked reply lifetime (seconds)", "45"],
    ["Minimum answer TTL (seconds)", "60"],
    ["Maximum answer TTL (seconds)", "900"],
  ]) {
    assert.equal(await openPanel.getByRole(/IPv/.test(label) ? "textbox" : "spinbutton", { name: label, exact: true }).inputValue(), value, label);
  }
  await inspector.getByRole("tab", { name: "Overview" }).click();
  await zoneLink.click();
  await page.waitForURL(`**/forward-zones/${zoneId}`);
  const backToProfile = page.locator(".inspector").getByRole("link", { name: /Work/i });
  await backToProfile.waitFor();
  await backToProfile.click();
  await page.waitForURL(/\/profiles\/work$/);

  // Confirm Core's stored intent kept overrides and left untouched temporary_allows inherited.
  const resolvedWork = await apiJson(page, "GET", core.adminUrl + "/api/ui/v1/profiles/work/resolved");
  assert.deepEqual(resolvedWork.stored.forward_zones, [zoneId]);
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

  // 6. Saved-profile Check a name: malformed input, forward-zone routing to expected group, and one Core check a name.
  const domainInput = openPanel.getByLabel("Domain name");
  const checkBtn = openPanel.getByRole("button", { name: "Check" });

  await domainInput.fill("www..example.net");
  await checkBtn.click();
  await openPanel.getByText(/Enter a valid domain name/i).waitFor();
  await domainInput.fill("192.0.2.1");
  await checkBtn.click();
  await openPanel.getByText(/Enter a valid domain name/i).waitFor();
  assert.deepEqual(checkRequests, []);

  await domainInput.fill("app.lab.example");
  await checkBtn.click();
  await openPanel.locator(".check-result .state", { hasText: "Forwarded" }).waitFor();
  await openPanel
    .locator(".check-result", { hasText: /Matches forward zone lab\.example and routes to Lab Resolver\./ })
    .waitFor();

  await domainInput.fill("blocked.example");
  await checkBtn.click();
  await openPanel.locator(".check-result .state", { hasText: "Blocked" }).waitFor();
  await openPanel.locator(".check-result", { hasText: /Prof block/ }).waitFor();

  await domainInput.fill("allowed.example");
  await checkBtn.click();
  await openPanel.locator(".check-result .state", { hasText: "Allowed" }).waitFor();
  await openPanel.locator(".check-result", { hasText: /Prof allow/ }).waitFor();
  assert.deepEqual(checkRequests, [200, 200, 200]);
  assert.deepEqual(explainRequests, []);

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
  assert.equal(await page.getByLabel("Profile ID", { exact: true }).inputValue(), "work-copy");
  await page.getByRole("button", { name: "Create profile" }).click();
  await page.getByText("Profile duplicated", { exact: true }).waitFor();
  await page.waitForURL(/\/profiles\/work-copy$/);
  await page.reload();
  const dupResolved = await apiJson(page, "GET", core.adminUrl + "/api/ui/v1/profiles/work-copy/resolved");
  assert.equal(dupResolved.stored.id, "work-copy");
  assert.deepEqual(dupResolved.stored.forward_zones, [zoneId]);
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
  await page.getByText("Profile saved", { exact: true }).waitFor();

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
  await page.goto(core.adminUrl + "/lookup-providers/lp-alpha");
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
          warnings: [],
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

test("New provider restores only the parent after same-account session expiry with Create secret open", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-provider-draft-");
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  const other = await browser.newContext({ ignoreHTTPSErrors: true });
  page.setDefaultTimeout(15_000);
  await page.goto(core.adminUrl);
  await completeFirstRunLogin(page, core, "provider-pass-1!");
  await page.goto(core.adminUrl + "/feed-providers");
  const writes = [];
  page.on("request", (request) => {
    const path = pathnameOf(request.url());
    if (request.method() !== "GET" && /^\/api\/ui\/v1\/(feed-providers|secrets)(\/|$)/.test(path)) {
      writes.push(request.method() + " " + path);
    }
  });

  const opener = page.getByRole("link", { name: "New provider" });
  const parent = page.getByRole("dialog", { name: "New feed provider" });
  const child = page.getByRole("dialog", { name: "New secret" });
  const name = parent.getByLabel("Name", { exact: true });
  const url = parent.getByLabel("Download URL");
  const download = "https://lists.example.invalid/provider.txt";
  await opener.click();
  await name.fill("Recovered source");
  await url.fill(download);
  await pickChoice(page, "Authorization scheme", "Bearer");
  await pickChoice(page, "Credential secret (optional)", "+ Create secret");
  await child.getByLabel("Secret key", { exact: true }).fill("interrupted");
  await child.getByLabel("Secret value", { exact: true }).fill("unsaved-provider-secret");
  await page.waitForFunction(() => !document.querySelector(".live-status"));
  await rotatePasswordFromOtherBrowser(other, core.adminUrl, "provider-pass-1!", "provider-pass-2!");
  await assertSessionExpiredAccessible(page, { selector: ".action-panel, .nested-create-dialog" });

  await page.keyboard.type("provider-pass-2!");
  await page.getByRole("button", { name: "Sign in" }).click();
  await parent.getByText(/re-enter.*secret/i).waitFor();
  await page.waitForFunction(() => Boolean(document.activeElement?.closest(".action-panel")));
  assert.equal(await child.count(), 0);
  assert.equal(await name.inputValue(), "Recovered source");
  assert.equal(await url.inputValue(), download);
  assert.match(await parent.getByRole("combobox", { name: "Authorization scheme" }).innerText(), /Bearer/);
  await pickChoice(page, "Credential secret (optional)", "+ Create secret");
  assert.equal(await child.getByLabel("Secret key", { exact: true }).inputValue(), "");
  assert.ok((await child.getByLabel("Secret value", { exact: true }).inputValue()) === "");
  assert.deepEqual(writes, []);

  await child.getByLabel("Secret key", { exact: true }).fill("provider-auth");
  await child.getByLabel("Secret value", { exact: true }).fill("new-provider-value");
  await child.getByRole("button", { name: "Create secret" }).click();
  await page.waitForFunction(() => document.activeElement?.getAttribute("aria-label") === "Credential secret (optional)");
  assert.deepEqual(writes, ["PUT /api/ui/v1/secrets/provider-auth"]);
  assert.equal(await name.inputValue(), "Recovered source");
  assert.equal(await url.inputValue(), download);
  await parent.getByRole("button", { name: "Create provider" }).click();
  await parent.waitFor({ state: "detached" });
  await page.waitForURL("**/feed-providers/*");
  const providerId = new URL(page.url()).pathname.split("/").at(-1);
  const stored = await apiJson(page, "GET", core.adminUrl + "/api/ui/v1/feed-providers/" + providerId);
  assert.equal(stored.name, "Recovered source");
  assert.equal(stored.config.url, download);
  assert.equal(stored.config.headers.Authorization, "Bearer ${secret:provider-auth}");
  assert.deepEqual(writes, ["PUT /api/ui/v1/secrets/provider-auth", "POST /api/ui/v1/feed-providers"]);

  // A second, independently saved secret must survive explicit parent cancellation.
  await page.getByRole("button", { name: "Close details" }).click();
  await opener.click();
  await name.fill("Cancelled source");
  await pickChoice(page, "Credential secret (optional)", "+ Create secret");
  await child.getByLabel("Secret key", { exact: true }).fill("independent");
  await child.getByLabel("Secret value", { exact: true }).fill("independent-value");
  await child.getByRole("button", { name: "Create secret" }).click();
  await parent.getByRole("button", { name: "Cancel" }).click();
  await parent.waitFor({ state: "detached" });
  const secrets = await apiJson(page, "GET", core.adminUrl + "/api/ui/v1/secrets");
  assert.ok(secrets.items.some((secret) => secret.name === "independent"));
  assert.deepEqual(writes, [
    "PUT /api/ui/v1/secrets/provider-auth", "POST /api/ui/v1/feed-providers", "PUT /api/ui/v1/secrets/independent",
  ]);
});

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
  await tab1.goto(`${core.adminUrl}/administration`);
  await tab1.getByRole("heading", { name: "Administration" }).waitFor();
  const idleInput = tab1.getByRole("textbox", { name: "Idle timeout" });
  await idleInput.waitFor();
  await idleInput.fill("95m");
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
  assert.equal(new URL(tab1.url()).pathname, "/administration");
  assert.equal(await idleInput.inputValue(), "95m");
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

  assert.equal(new URL(tab1.url()).pathname, "/administration");
  assert.equal(await tab1.getByRole("dialog").count(), 0);
  assert.equal(await idleInput.inputValue(), "95m");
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

  await tab1.getByRole("button", { name: "Change password" }).click();
  await tab1.getByLabel("Current password", { exact: true }).fill(pw3);
  await tab1.getByLabel("New password", { exact: true }).fill(pw4);
  await tab1.getByLabel("Confirm new password", { exact: true }).fill(pw4);
  await tab1.getByRole("dialog").getByRole("button", { name: "Change password" }).click();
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
  await runOfflineCore("passwd", ["--data-dir", core.dataDir], `${offlinePassword}\n`);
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

async function generateEdgeIdentity(dir, commonName) {
  const keyFile = path.join(dir, `${commonName}.key.pem`);
  const certFile = path.join(dir, `${commonName}.cert.pem`);
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ed25519",
      "-nodes",
      "-keyout",
      keyFile,
      "-out",
      certFile,
      "-days",
      "1",
      "-subj",
      `/CN=${commonName}`,
    ],
    { stdio: "ignore" },
  );
  const certPem = await readFile(certFile, "utf8");
  const keyPem = await readFile(keyFile, "utf8");
  const spki = new crypto.X509Certificate(certPem).publicKey.export({ type: "spki", format: "der" });
  const hash = crypto.createHash("sha256").update(spki).digest();
  return {
    certPem,
    keyPem,
    commonName,
    fingerprint: `SHA256:${hash.toString("base64").replaceAll("=", "")}`,
    keyPath: hash.toString("base64url"),
  };
}

function probeEdgePending(edgePort, identity) {
  return new Promise((resolve) => {
    const sock = tls.connect({
      host: "127.0.0.1",
      port: edgePort,
      cert: identity.certPem,
      key: identity.keyPem,
      rejectUnauthorized: false,
      minVersion: "TLSv1.3",
    });
    const finish = () => {
      clearTimeout(timer);
      sock.destroy();
      resolve();
    };
    const timer = setTimeout(finish, 5_000);
    sock.once("secureConnect", () => {
      sock.write("GET /v1/no-such-path HTTP/1.1\r\nHost: core\r\nConnection: close\r\n\r\n");
    });
    sock.once("close", finish);
    sock.once("error", finish);
  });
}

function encodeWsFrame(opcode, payloadBuf) {
  const mask = crypto.randomBytes(4);
  const len = payloadBuf.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(6);
    header[0] = 0x80 | opcode;
    header[1] = 0x80 | len;
    mask.copy(header, 2);
  } else if (len < 65_536) {
    header = Buffer.alloc(8);
    header[0] = 0x80 | opcode;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
    mask.copy(header, 4);
  } else {
    header = Buffer.alloc(14);
    header[0] = 0x80 | opcode;
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
    mask.copy(header, 10);
  }
  const masked = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i++) {
    masked[i] = payloadBuf[i] ^ mask[i & 3];
  }
  return Buffer.concat([header, masked]);
}

function decodeWsFrames(state, onFrame) {
  while (state.buf.length >= 2) {
    const b0 = state.buf[0];
    const b1 = state.buf[1];
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let payloadLen = b1 & 0x7f;
    let offset = 2;
    if (payloadLen === 126) {
      if (state.buf.length < 4) return;
      payloadLen = state.buf.readUInt16BE(2);
      offset = 4;
    } else if (payloadLen === 127) {
      if (state.buf.length < 10) return;
      payloadLen = Number(state.buf.readBigUInt64BE(2));
      offset = 10;
    }
    const maskLen = masked ? 4 : 0;
    if (state.buf.length < offset + maskLen + payloadLen) return;
    const payload = Buffer.from(state.buf.subarray(offset + maskLen, offset + maskLen + payloadLen));
    if (masked) {
      const maskKey = state.buf.subarray(offset, offset + 4);
      for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
    }
    state.buf = state.buf.subarray(offset + maskLen + payloadLen);
    onFrame(opcode, payload);
  }
}

async function connectEdgeSession(edgePort, identity, helloData) {
  const sock = await new Promise((resolve, reject) => {
    const s = tls.connect({
      host: "127.0.0.1",
      port: edgePort,
      cert: identity.certPem,
      key: identity.keyPem,
      rejectUnauthorized: false,
      minVersion: "TLSv1.3",
    });
    const timer = setTimeout(() => {
      s.destroy();
      reject(new Error("TLS connect to edge port timed out"));
    }, 10_000);
    s.once("secureConnect", () => {
      clearTimeout(timer);
      resolve(s);
    });
    s.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });

  const wsKey = crypto.randomBytes(16).toString("base64");
  const parser = { buf: Buffer.alloc(0) };
  const received = [];
  const waiters = new Set();

  const upgraded = await new Promise((resolve, reject) => {
    let head = Buffer.alloc(0);
    const timer = setTimeout(() => reject(new Error("WebSocket upgrade timed out")), 10_000);
    const onChunk = (chunk) => {
      head = Buffer.concat([head, chunk]);
      const idx = head.indexOf("\r\n\r\n");
      if (idx === -1) return;
      clearTimeout(timer);
      sock.off("data", onChunk);
      const statusLine = head.subarray(0, idx).toString("utf8").split("\r\n")[0] ?? "";
      if (!statusLine.includes("101")) {
        reject(new Error(`Edge WS upgrade refused: ${statusLine}`));
        return;
      }
      parser.buf = head.subarray(idx + 4);
      resolve(true);
    };
    sock.on("data", onChunk);
    sock.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    sock.write(
      `GET /v1/session HTTP/1.1\r\nHost: core\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${wsKey}\r\nSec-WebSocket-Version: 13\r\n\r\n`,
    );
  });
  assert.equal(upgraded, true);

  const handleFrame = (opcode, payload) => {
    if (opcode === 0x9) {
      sock.write(encodeWsFrame(0x0a, payload));
      return;
    }
    if (opcode !== 0x1) return;
    let msg;
    try {
      msg = JSON.parse(payload.toString("utf8"));
    } catch {
      return;
    }
    received.push(msg);
    for (const w of [...waiters]) {
      if (w.pred(msg)) {
        waiters.delete(w);
        clearTimeout(w.timer);
        w.resolve(msg);
      }
    }
  };

  sock.on("data", (chunk) => {
    parser.buf = Buffer.concat([parser.buf, chunk]);
    decodeWsFrames(parser, handleFrame);
  });
  decodeWsFrames(parser, handleFrame);

  const waitForMsg = (pred, timeout = 10_000) => {
    const existing = received.find(pred);
    if (existing) return Promise.resolve(existing);
    return new Promise((resolve, reject) => {
      const w = {
        pred,
        resolve,
        timer: setTimeout(() => {
          waiters.delete(w);
          reject(new Error("Timed out waiting for edge session message"));
        }, timeout),
      };
      waiters.add(w);
    });
  };

  const sendMsg = (type, data) => {
    const buf = Buffer.from(JSON.stringify({ type, data }), "utf8");
    sock.write(encodeWsFrame(0x1, buf));
  };

  sendMsg("hello", helloData);
  const welcome = await waitForMsg((m) => m.type === "welcome");

  return {
    welcome: welcome.data,
    sendHeartbeat(hbData) {
      sendMsg("heartbeat", hbData);
    },
    close() {
      try {
        sock.write(encodeWsFrame(0x8, Buffer.alloc(0)));
      } catch {
        // ignore close write errors
      }
      sock.destroy();
    },
  };
}

function postEdgeHttpJson(edgePort, identity, reqPath, payload) {
  return new Promise((resolve, reject) => {
    const body = Buffer.from(JSON.stringify(payload), "utf8");
    const sock = tls.connect({
      host: "127.0.0.1",
      port: edgePort,
      cert: identity.certPem,
      key: identity.keyPem,
      rejectUnauthorized: false,
      minVersion: "TLSv1.3",
    });
    let raw = Buffer.alloc(0);
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error(`Edge POST ${reqPath} timed out`));
    }, 10_000);
    sock.once("secureConnect", () => {
      sock.write(
        `POST ${reqPath} HTTP/1.1\r\nHost: core\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n`,
      );
      sock.write(body);
    });
    sock.on("data", (chunk) => {
      raw = Buffer.concat([raw, chunk]);
    });
    sock.once("end", () => {
      clearTimeout(timer);
      const text = raw.toString("utf8");
      const sep = text.indexOf("\r\n\r\n");
      const head = sep === -1 ? text : text.slice(0, sep);
      const statusMatch = /^HTTP\/\d\.\d\s+(\d+)/.exec(head);
      const status = statusMatch ? Number.parseInt(statusMatch[1], 10) : 0;
      const bodyText = sep === -1 ? "" : text.slice(sep + 4);
      resolve({ status, bodyText });
    });
    sock.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

async function pollUntil(fn, { timeout = 15_000, interval = 150, desc = "condition" } = {}) {
  const deadline = Date.now() + timeout;
  let lastErr;
  while (Date.now() < deadline) {
    try {
      const val = await fn();
      if (val) return val;
    } catch (e) {
      lastErr = e;
    }
    await new Promise((r) => setTimeout(r, interval));
  }
  throw lastErr ?? new Error(`Timed out waiting for ${desc}`);
}

async function exercisePendingGatewayKeys(page, adminUrl, edgePort, dismissId, approveId) {
  await probeEdgePending(edgePort, dismissId);
  await probeEdgePending(edgePort, approveId);
  await pollUntil(
    async () => {
      const p = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/edges/pending`);
      return Array.isArray(p.items) && p.items.length >= 2 ? p.items : null;
    },
    { desc: "two pending gateway keys recorded by Core" },
  );

  await page.goto(`${adminUrl}/unifi-devices`);
  await page.getByRole("heading", { name: "UniFi Devices" }).waitFor();
  await page.getByText(/2 pending gateway keys awaiting approval/i).waitFor();
  await page.getByRole("button", { name: "Review keys" }).click();
  await page.getByText(dismissId.fingerprint).waitFor();
  await page.getByText(approveId.fingerprint).waitFor();

  const dismissCard = page.locator(".live-card", { hasText: dismissId.fingerprint });
  await dismissCard.getByRole("button", { name: "Dismiss" }).click();
  await page.getByText("Pending key dismissed").waitFor();
  const pendingAfterDismiss = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/edges/pending`);
  assert.equal(pendingAfterDismiss.items.length, 1, "Dismissed pending key must be removed on Core");

  const approveCard = page.locator(".live-card", { hasText: approveId.fingerprint });
  await approveCard.getByLabel(`Name for ${approveId.fingerprint}`).fill("Live Approved Gateway");
  await approveCard.getByRole("button", { name: "Approve gateway" }).click();
  await page.getByText("Gateway approved").waitFor();
  await page.getByText("Connect to Core").waitFor();
  const approvedEdgeId = new URL(page.url()).pathname.split("/")[2];
  assert.ok(approvedEdgeId && approvedEdgeId !== "__new__", "Approve should navigate to created gateway ID");
  return approvedEdgeId;
}

async function exerciseManualGatewayRegistration(page, adminUrl, manualId, approvedEdgeId) {
  await page.getByLabel("Close details").click();
  await page.getByRole("link", { name: "New gateway" }).click();
  await page.getByRole("textbox", { name: "Gateway name", exact: true }).fill("Manual Gateway");
  await page.getByRole("textbox", { name: "Key fingerprint", exact: true }).fill(manualId.fingerprint);
  await page.getByRole("textbox", { name: "Firewall acknowledgement wait (ms)", exact: true }).fill("5000");
  await page.getByRole("button", { name: "Register gateway" }).click();
  await page.locator(".field-error", { hasText: /0 to 2000/i }).waitFor();
  await page.getByRole("button", { name: "Reset" }).click();
  await page.getByRole("button", { name: "Register gateway" }).click();
  await page.getByText("Gateway registered").waitFor();
  const manualEdgeId = new URL(page.url()).pathname.split("/")[2];
  assert.ok(manualEdgeId && manualEdgeId !== approvedEdgeId);
  const manualResolved = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/edges/${manualEdgeId}/resolved`);
  assert.equal(manualResolved.stored?.firewall, undefined, "Untouched defaults must not be written on manual create");
  await page.reload();
  await page.locator(".inspector .identity h2", { hasText: "Manual Gateway" }).waitFor();
}

async function exerciseLiveEdgeSessionAndFlush(page, adminUrl, edgePort, approvedEdgeId, approveId) {
  await page.goto(`${adminUrl}/unifi-devices/${approvedEdgeId}`);
  await page.getByText("Connect to Core").waitFor();

  const bootId = "e2e-boot-0001";
  const edgeSession = await connectEdgeSession(edgePort, approveId, {
    edge_version: "0.9.0",
    arch: "x86_64",
    os: "linux",
    kernel: "6.6.0",
    boot: bootId,
    updates_enabled: true,
    have: {},
  });
  assert.equal(edgeSession.welcome.edge_id, approvedEdgeId);

  await page.reload();
  await page.locator(".inspector .identity").getByText("Online", { exact: true }).waitFor();
  assert.equal(await page.getByText("Connect to Core").count(), 0, "Enrolment section must hide after first report");

  const servedStatus = await pollUntil(
    async () => {
      const s = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/edges/${approvedEdgeId}/status`);
      return s.config ? s : null;
    },
    { desc: "Core published initial config for approved gateway" },
  );
  const nowIso = new Date().toISOString();
  edgeSession.sendHeartbeat({
    ts: nowIso,
    boot: bootId,
    up_ms: 5_000,
    have: {
      activation: {
        target: servedStatus.config,
        state: "retrying",
        since: nowIso,
        failure: { component: "bundle", id: "ads", stage: "load", reason: "memory budget exceeded", attempts: 1 },
      },
    },
  });
  await pollUntil(
    async () => {
      const s = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/edges/${approvedEdgeId}/status`);
      return s.activation?.state === "retrying" ? s : null;
    },
    { desc: "retrying activation state recorded by Core" },
  );
  await page.reload();
  await page.getByText("memory budget exceeded").first().waitFor();

  const recoveredIso = new Date().toISOString();
  edgeSession.sendHeartbeat({
    ts: recoveredIso,
    boot: bootId,
    up_ms: 10_000,
    versions: { config: servedStatus.config },
    have: {
      config: [servedStatus.config],
      activation: { target: servedStatus.config, state: "applied", since: recoveredIso },
    },
  });
  await pollUntil(
    async () => {
      const s = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/edges/${approvedEdgeId}/status`);
      return s.activation?.state === "applied" ? s : null;
    },
    { desc: "recovered applied activation state" },
  );
  await page.reload();
  await page.locator("summary", { hasText: "Software" }).click();
  await page.getByText("Applied", { exact: true }).first().waitFor();
  assert.equal(await page.getByText("memory budget exceeded").count(), 0, "Recovered activation must clear failure note");

  await page.getByRole("button", { name: "Flush cache" }).click();
  const flushDialog = page.getByRole("dialog");
  await flushDialog.getByText(/Recorded queries and lookup provider caches are unchanged/i).waitFor();
  await flushDialog.getByRole("button", { name: "Cancel" }).click();
  await flushDialog.waitFor({ state: "detached" });
  const statusAfterCancel = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/edges/${approvedEdgeId}/status`);
  assert.equal(
    statusAfterCancel.requests.some((r) => r.kind === "flush_dns"),
    false,
    "Cancelled flush must not create a flush_dns request on Core",
  );

  await page.getByRole("button", { name: "Flush cache" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Flush cache" }).click();
  await page.getByText("DNS cache flush pending").waitFor();
  await page.reload();
  await page.getByText("DNS cache flush pending").waitFor();
  assert.equal(await page.getByRole("button", { name: /Flush cache pending/ }).isDisabled(), true);

  const pendingStatus = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/edges/${approvedEdgeId}/status`);
  const flushReq = pendingStatus.requests.find((r) => r.kind === "flush_dns" && r.pending);
  assert.ok(flushReq?.request_id, "Core must record pending flush_dns request_id");

  edgeSession.sendHeartbeat({
    ts: new Date().toISOString(),
    boot: bootId,
    up_ms: 15_000,
    versions: { config: servedStatus.config },
    have: {
      config: [servedStatus.config],
      activation: { target: servedStatus.config, state: "applied", since: recoveredIso },
    },
    applied: { flush_dns: flushReq.request_id },
  });
  await pollUntil(
    async () => {
      const s = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/edges/${approvedEdgeId}/status`);
      return s.requests.some((r) => r.request_id === flushReq.request_id && r.state === "applied");
    },
    { desc: "Core recorded flush_dns acknowledgement" },
  );
  await page.reload();
  await page.getByText("Acknowledged", { exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Flush cache" }).isEnabled(), true);
  return edgeSession;
}

/** Runs `steps` on `page`. A failure says what the page showed, and which requests it sent last, newest first. */
async function reportingPage(page, steps) {
  const requests = new Map();
  const start = performance.now();
  const at = () => `${Math.round(performance.now() - start)} ms`;
  // A message is gone after a few seconds: kept here for as long as the document lives.
  await page.addInitScript(() => {
    const shown = [];
    globalThis.messagesShown = shown;
    let last = "";
    new MutationObserver(() => {
      const text = document.querySelector("output.toast")?.textContent ?? "";
      if (text !== last) shown.push(`${Math.round(performance.now())} ms ${text || "(none)"}`);
      last = text;
    }).observe(document, { subtree: true, childList: true, characterData: true });
  });
  const note = (request, result) => {
    const entry = requests.get(request);
    if (entry) entry.result = `${result} at ${at()}`;
  };
  page.on("request", (r) => {
    const { pathname } = new URL(r.url());
    if (pathname.startsWith("/api/")) requests.set(r, { sent: `${at()} ${r.method()} ${pathname}`, result: "no answer" });
  });
  // The page has the answer only once its body has arrived.
  page.on("response", (r) => note(r.request(), `${r.status()} without its whole body`));
  page.on("requestfinished", (r) => {
    const entry = requests.get(r);
    if (entry) note(r, entry.result.split(" ", 1)[0]);
  });
  page.on("requestfailed", (r) => note(r, r.failure()?.errorText));
  try {
    await steps();
  } catch (cause) {
    const text = await page.locator("body").innerText({ timeout: 1000 }).catch(() => "unreadable");
    const messages = await Promise.race([
      page.evaluate(() => `${globalThis.messagesShown?.join(", ")}; now ${Math.round(performance.now())} ms`).catch(() => "unreadable"),
      // flaky-ok: ends the lookup when the page no longer answers; no step of the test waits for it
      new Promise((resolve) => setTimeout(resolve, 1000, "no answer from the page")),
    ]);
    const sent = [...requests.values()].slice(-60).reverse().map((r) => `${r.sent}: ${r.result}`);
    // The issue that CI opens keeps only the beginning.
    const report = [
      cause.message,
      `Failed at ${at()} on ${page.url()}`,
      `Messages since the page was loaded: ${messages}`,
      `Page: ${text.replace(/\s*\n\s*/g, " | ")}`,
      "Requests:",
      ...sent,
    ];
    throw new Error(report.join("\n"), { cause });
  }
}

async function exerciseGatewaySettingsAndKeyRotation(page, adminUrl, approvedEdgeId, approveId, rotatedId) {
  await page.goto(`${adminUrl}/unifi-devices/${approvedEdgeId}/settings`);
  const ackInput = page.getByRole("textbox", { name: "Firewall acknowledgement wait (ms)", exact: true });
  await ackInput.waitFor();
  await ackInput.fill("250");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.getByText("Gateway settings saved").waitFor();
  await page.reload();
  assert.equal(await page.getByRole("textbox", { name: "Firewall acknowledgement wait (ms)", exact: true }).inputValue(), "250");

  await page.getByRole("textbox", { name: "Gateway name", exact: true }).fill("Stale Browser Name");
  const curResolved = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/edges/${approvedEdgeId}/resolved`);
  const externalBody = { ...curResolved.stored, name: "External Updated Gateway" };
  await apiJson(
    page,
    "PUT",
    `${adminUrl}/api/ui/v1/edges/${approvedEdgeId}?base_revision=${encodeURIComponent(curResolved.revision)}`,
    externalBody,
  );
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.getByText("Gateway changed elsewhere").waitFor();
  await page.getByRole("button", { name: "Reload" }).click();
  await page.waitForFunction(
    () => document.querySelector('input[aria-label="Gateway name"]')?.value === "External Updated Gateway",
  );

  await page.getByRole("textbox", { name: "Key fingerprint", exact: true }).fill(rotatedId.fingerprint);
  await page.getByRole("button", { name: "Apply Changes" }).click();
  const keyDialog = page.getByRole("dialog");
  await keyDialog.getByText("Replace gateway key fingerprint?").waitFor();
  await keyDialog.getByRole("button", { name: "Cancel" }).click();
  await keyDialog.waitFor({ state: "detached" });
  const afterKeyCancel = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/edges/${approvedEdgeId}/resolved`);
  assert.equal(afterKeyCancel.effective.key, approveId.fingerprint, "Cancelling key replacement must not change key");

  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Replace key" }).click();
  await page.getByText("Gateway settings saved").waitFor();
  await page.reload();
  assert.equal(await page.getByRole("textbox", { name: "Key fingerprint", exact: true }).inputValue(), rotatedId.fingerprint);

  let failResolved = true;
  await page.route(`**/api/ui/v1/edges/${approvedEdgeId}/resolved`, async (route) => {
    if (failResolved && route.request().method() === "GET") {
      await route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({ error: { code: "unavailable", message: "Simulated read outage" } }),
      });
      return;
    }
    await route.continue();
  });
  await page.goto(`${adminUrl}/unifi-devices/${approvedEdgeId}/settings`);
  await page.getByText("Could not load gateway settings").waitFor();
  assert.equal(
    await page.getByRole("textbox", { name: "Gateway name", exact: true }).count(),
    0,
    "Failed read must not render editable settings form",
  );
  failResolved = false;
  await page.getByRole("button", { name: "Retry" }).first().click();
  await page.getByRole("textbox", { name: "Gateway name", exact: true }).waitFor();
  await page.unroute(`**/api/ui/v1/edges/${approvedEdgeId}/resolved`);
}

async function exerciseControllerAndSafeDelete(page, adminUrl, edgePort, approvedEdgeId, rotatedId) {
  await apiJson(page, "PUT", `${adminUrl}/api/ui/v1/secrets/e2e-unifi-key`, {
    value: "synthetic-unifi-api-key-value",
  });
  await page.reload();
  await page.getByRole("textbox", { name: "Console URL", exact: true }).waitFor();
  const pinA = "a".repeat(64);
  const pinB = "b".repeat(64);
  await page.getByRole("textbox", { name: "Console URL", exact: true }).fill("https://198.51.100.20");
  await page.getByRole("combobox", { name: "API key secret name" }).click();
  await page.getByRole("option", { name: /e2e-unifi-key/ }).click();
  await page.getByRole("textbox", { name: "Console certificate" }).fill(pinA);
  const ctlSection = page.locator("section", { has: page.getByRole("heading", { name: "UniFi controller" }) });
  await ctlSection.getByRole("button", { name: "Save controller" }).click();
  await page.getByText("UniFi controller saved").waitFor();
  await page.reload();
  assert.equal(await page.getByRole("textbox", { name: "Console URL", exact: true }).inputValue(), "https://198.51.100.20");

  await page.getByRole("textbox", { name: "Console URL", exact: true }).fill("https://198.51.100.21");
  await page.getByRole("textbox", { name: "Console certificate" }).fill(pinB);
  await ctlSection.getByRole("button", { name: "Save controller" }).click();
  const ctlDialog = page.getByRole("dialog");
  await ctlDialog.getByText(/Replace UniFi controller/i).waitFor();
  await ctlDialog.getByRole("button", { name: "Cancel" }).click();
  await ctlDialog.waitFor({ state: "detached" });
  const ctlsAfterCancel = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/unifi/controllers`);
  assert.equal(
    ctlsAfterCancel.find((c) => c.edge === approvedEdgeId)?.url,
    "https://198.51.100.20",
    "Cancelling controller replacement must not write",
  );
  await ctlSection.getByRole("button", { name: "Save controller" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Replace controller" }).click();
  await page.getByText("UniFi controller saved").waitFor();
  await page.reload();
  assert.equal(await page.getByRole("textbox", { name: "Console URL", exact: true }).inputValue(), "https://198.51.100.21");

  const ctlsAfterReplace = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/unifi/controllers`);
  const activeCtl = ctlsAfterReplace.find((c) => c.edge === approvedEdgeId);
  assert.ok(activeCtl?.generation, "Expected new controller generation");
  const invNow = new Date().toISOString();
  const invRes = await postEdgeHttpJson(edgePort, rotatedId, "/v1/unifi/inventory", {
    read_id: "read-e2e-0001",
    generation: activeCtl.generation,
    url: activeCtl.url,
    started_at: invNow,
    observed_at: invNow,
    clock_synced: true,
    complete: true,
    version: "9.0.100",
    capabilities: { groups: true, tags: true, adoption: true, port_history: false, nat: true },
    site: {
      id: "site-1",
      name: "default",
      desc: "Default",
      networks: [
        {
          id: "net-lan-1",
          name: "Home LAN",
          purpose: "corporate",
          vlan: null,
          subnets: ["192.0.2.1/24"],
          ipv6_pd: false,
          enabled: true,
        },
      ],
      clients: [],
      devices: [],
      groups: [],
      tags: [],
    },
  });
  assert.equal(invRes.status, 200, `Edge inventory upload failed: ${invRes.status} ${invRes.bodyText}`);

  await apiJson(page, "PUT", `${adminUrl}/api/ui/v1/unifi/network-policies`, {
    edge: approvedEdgeId,
    generation: activeCtl.generation,
    base: { network: "net-lan-1" },
    policy: { network: "net-lan-1", destination: "monitor", add_entries: true },
  });
  await page.reload();

  await page.getByRole("textbox", { name: "Gateway name", exact: true }).fill("Unsaved Before Delete");
  await page.getByRole("button", { name: "Delete gateway" }).click();
  const blockedDialog = page.getByRole("dialog");
  await blockedDialog.getByText("Unsaved changes").waitFor();
  assert.equal(
    await blockedDialog.getByRole("button", { name: "Delete gateway" }).count(),
    0,
    "Blocked delete dialog must not offer Delete submit while unsaved changes exist",
  );
  await blockedDialog.getByLabel("Close dialog").click();
  await page.getByRole("button", { name: "Cancel" }).first().click();

  const settingsPanel = page.getByRole("tabpanel", { name: "Settings" });
  await settingsPanel.getByRole("button", { name: "Delete gateway" }).click();
  const delDialog = page.getByRole("dialog");
  await delDialog.getByText(/Active DNS redirects & policies/i).waitFor();
  await delDialog.getByRole("button", { name: "Cancel" }).click();
  await delDialog.waitFor({ state: "detached" });
  const stillExists = await page.request.get(`${adminUrl}/api/ui/v1/edges/${approvedEdgeId}/status`, {
    headers: { "X-Picket-UI": "1" },
  });
  assert.equal(stillExists.status(), 200, "Cancelling delete must keep gateway on Core");

  await settingsPanel.getByRole("button", { name: "Delete gateway" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete gateway" }).click();
  await page.getByText("Gateway deleted").waitFor();
  const goneRes = await page.request.get(`${adminUrl}/api/ui/v1/edges/${approvedEdgeId}/status`, {
    headers: { "X-Picket-UI": "1" },
  });
  assert.equal(goneRes.status(), 404, "Confirmed delete must remove gateway from Core");
}

test("live gateway lifecycle: pending keys, manual registration, first report, activation recovery, flush ack, settings/conflicts/key replace, controller replace, failed-read recovery, and safe deletion (#1231)", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-gateway-e2e-");
  const idDir = await mkdtemp(path.join(TMP_BASE, "live-core-edge-ids-"));
  let edgeSession = null;
  t.after(async () => {
    if (edgeSession) edgeSession.close();
    await rm(idDir, { recursive: true, force: true });
  });

  const context = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: "light" });
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);

  await page.goto(`${core.adminUrl}/`);
  await completeFirstRunLogin(page, core, "gateway-e2e-pass!");
  await page.waitForFunction(() => !document.querySelector(".live-status"));

  const identityRes = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/identity`);
  const edgePort =
    core.edgePort ??
    (identityRes.services?.edge_api ? Number.parseInt(new URL(identityRes.services.edge_api).port, 10) : null);
  assert.ok(edgePort && edgePort > 0, "Expected live Core edge API port");

  const dismissId = await generateEdgeIdentity(idDir, "dismiss-gw");
  const approveId = await generateEdgeIdentity(idDir, "approve-gw");
  const manualId = await generateEdgeIdentity(idDir, "manual-gw");
  const rotatedId = await generateEdgeIdentity(idDir, "rotated-gw");

  await reportingPage(page, async () => {
    const approvedEdgeId = await exercisePendingGatewayKeys(page, core.adminUrl, edgePort, dismissId, approveId);
    await exerciseManualGatewayRegistration(page, core.adminUrl, manualId, approvedEdgeId);
    edgeSession = await exerciseLiveEdgeSessionAndFlush(page, core.adminUrl, edgePort, approvedEdgeId, approveId);
    await exerciseGatewaySettingsAndKeyRotation(page, core.adminUrl, approvedEdgeId, approveId, rotatedId);
    await exerciseControllerAndSafeDelete(page, core.adminUrl, edgePort, approvedEdgeId, rotatedId);
  });
});

async function changePasswordInAdmin(page, adminUrl, currentPassword, nextPassword) {
  await page.goto(adminUrl + "/administration");
  await page.getByRole("heading", { name: "Administration" }).waitFor();
  await page.getByRole("button", { name: "Change password" }).click();
  await page.getByLabel("Current password", { exact: true }).fill(currentPassword);
  await page.getByLabel("New password", { exact: true }).fill(nextPassword);
  await page.getByLabel("Confirm new password", { exact: true }).fill(nextPassword);
  const changed = page.waitForResponse(
    (res) =>
      res.request().method() === "POST" &&
      pathnameOf(res.url()) === "/api/ui/v1/account/password" &&
      res.status() === 204,
  );
  await page.getByRole("dialog").getByRole("button", { name: "Change password" }).click();
  await changed;
  await page.getByText("Password changed").waitFor();
}

async function verifyCleanSignOut(page, wrongPassword, validPassword) {
  const signedOut = page.waitForResponse(
    (res) =>
      res.request().method() === "DELETE" &&
      pathnameOf(res.url()) === "/api/ui/v1/session" &&
      res.status() === 204,
  );
  await page.getByRole("button", { name: "Account menu" }).click();
  await page.getByRole("menuitem", { name: "Log out" }).click();
  await signedOut;
  await page.getByRole("heading", { name: "Sign in to Picket" }).waitFor();
  assert.equal(await page.getByText("Sign-out failed").count(), 0);

  await page.getByLabel("Password", { exact: true }).fill(wrongPassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByText("The password is wrong.").waitFor();

  await page.getByLabel("Password", { exact: true }).fill(validPassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Overview" }).waitFor();
}

test("downloads a live backup archive, recovers offline with preserved admin password, blocks stale drafts before identity refresh, and checks clean sign-out (#1201)", async (t) => {
  await access(CORE_BIN);
  await mkdir(TMP_BASE, { recursive: true });
  const workDir = await mkdtemp(path.join(TMP_BASE, "live-core-backup-e2e-"));
  const dataDir = path.join(workDir, "data");
  const archiveDir = path.join(workDir, "archives");
  await mkdir(dataDir, { recursive: true });
  await mkdir(archiveDir, { recursive: true });

  let core = null;
  let browser = null;
  t.after(async () => {
    try {
      if (browser) await browser.close();
    } finally {
      try {
        if (core) await core.stop();
      } finally {
        await rm(workDir, { recursive: true, force: true });
      }
    }
  });

  core = await startCore(dataDir, { fixedPorts: true });
  const adminUrl = core.adminUrl;
  browser = await chromium.launch();

  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    colorScheme: "light",
    acceptDownloads: true,
  });
  const openTab = await context.newPage();
  openTab.setDefaultTimeout(20_000);

  const pageErrors = [];
  openTab.on("pageerror", (error) => pageErrors.push(error.message));

  // 1. First-run login with synthetic password and seed synthetic state captured by the backup.
  const pwBefore = "synthetic-before-1!";
  const pwCurrent = "synthetic-after-2!";
  await openTab.goto(adminUrl + "/");
  await completeFirstRunLogin(openTab, core, pwBefore);

  const identityBefore = await apiJson(openTab, "GET", adminUrl + "/api/ui/v1/identity");
  assert.ok(identityBefore.boot_id);
  assert.equal((await apiJson(openTab, "GET", adminUrl + "/api/ui/v1/identity")).boot_id, identityBefore.boot_id);
  const datasetBefore = identityBefore.dataset;
  assert.ok(typeof datasetBefore === "string" && datasetBefore.length > 0, "expected initial dataset id");

  await apiJson(openTab, "POST", adminUrl + "/api/ui/v1/feeds", {
    id: "backup-feed",
    name: "Backup synthetic feed",
    format: "plain",
  });
  const seedFeedRes = await openTab.request.put(adminUrl + "/api/ui/v1/feeds/backup-feed/file", {
    headers: { "X-Picket-UI": "1", "Content-Type": "text/plain" },
    data: "restored.example\n",
  });
  assert.equal(seedFeedRes.status(), 200);
  const seedFeed = await seedFeedRes.json();
  assert.ok(typeof seedFeed?.version === "string" && seedFeed.version.length > 0, "expected manual feed version");

  await openTab.goto(adminUrl + "/administration");
  await openTab.getByRole("heading", { name: "Administration" }).waitFor();
  const idleInput = openTab.getByRole("textbox", { name: "Idle timeout" });
  await idleInput.waitFor();
  await idleInput.fill("45m");
  await openTab.getByRole("button", { name: "Apply Changes" }).click();
  await openTab.getByText("Changes saved").waitFor();

  // 2. Download the backup archive through the live console /backup flow and save it to an isolated temp path.
  await openTab.goto(adminUrl + "/backup");
  await openTab.getByRole("heading", { name: "Backup and recovery" }).waitFor();
  await openTab.getByText("Archive is unencrypted").waitFor();

  const [download] = await Promise.all([
    openTab.waitForEvent("download"),
    openTab.getByRole("button", { name: "Download backup" }).click(),
  ]);
  assert.match(download.suggestedFilename(), /^picket-backup-.*\.tar\.zst$/);
  const archivePath = path.join(archiveDir, "downloaded-backup.tar.zst");
  await download.saveAs(archivePath);
  const archiveInfo = await stat(archivePath);
  assert.ok(archiveInfo.size > 0, "downloaded backup archive should be non-empty");
  await openTab.getByText("Backup archive received; check your browser downloads to confirm it saved.").waitFor();

  // 3. Mutate state after the backup and rotate the admin password so recovery must rewind data while keeping pwCurrent.
  await apiJson(openTab, "POST", adminUrl + "/api/ui/v1/feeds", {
    id: "after-backup-feed",
    name: "Post-backup synthetic feed",
    format: "plain",
  });
  const overwriteFeedRes = await openTab.request.put(
    `${adminUrl}/api/ui/v1/feeds/backup-feed/file?base_version=${encodeURIComponent(seedFeed.version)}`,
    {
      headers: { "X-Picket-UI": "1", "Content-Type": "text/plain" },
      data: "post-backup-overwrite.example\n",
    },
  );
  assert.equal(overwriteFeedRes.status(), 200);
  await changePasswordInAdmin(openTab, adminUrl, pwBefore, pwCurrent);

  // Open a separate context holding datasetBefore to check clean sign-out on a stale-dataset tab separately.
  const staleContext = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: "light" });
  const staleSignOutTab = await staleContext.newPage();
  staleSignOutTab.setDefaultTimeout(20_000);
  await staleSignOutTab.goto(adminUrl + "/");
  await staleSignOutTab.getByLabel("Password", { exact: true }).fill(pwCurrent);
  await staleSignOutTab.getByRole("button", { name: "Sign in" }).click();
  await staleSignOutTab.getByRole("heading", { name: "Overview" }).waitFor();

  // Leave an unsaved draft open on openTab (still carrying datasetBefore) before stopping Core for recovery.
  await openTab.goto(adminUrl + "/administration");
  await openTab.getByRole("heading", { name: "Administration" }).waitFor();
  assert.equal(await openTab.getByRole("textbox", { name: "Idle timeout" }).inputValue(), "45m");
  await openTab.getByRole("textbox", { name: "Idle timeout" }).fill("75m");

  // Hold GET /identity on openTab across recovery + re-sign-in so the stale write arrives before identity refreshes.
  let holdIdentityRefresh = true;
  let releaseIdentityRefresh = null;
  await openTab.route("**/api/ui/v1/identity", async (route) => {
    if (holdIdentityRefresh) {
      await new Promise((resolve) => {
        const prev = releaseIdentityRefresh;
        releaseIdentityRefresh = () => {
          prev?.();
          resolve();
        };
      });
    }
    try {
      await route.continue();
    } catch {
      // Ignore if the tab already reloaded before the held identity request resumed.
    }
  });

  // 4. Stop Core, recover offline from the exact browser-downloaded archive, and restart Core on the same ports.
  await core.stop();
  core = null;
  await runOfflineCore("recover", ["--data-dir", dataDir, "--archive", archivePath]);
  const restarted = await launchCore(dataDir, { anyPort: false });
  core = restarted;
  assert.equal(restarted.adminUrl, adminUrl, "restarted Core must rebind the same admin origin");

  // 5. Open tab observes session expiry after recovery, rejects the pre-backup password, and accepts pwCurrent.
  await openTab.getByRole("heading", { name: "Session expired" }).waitFor();
  await openTab.getByLabel("Password", { exact: true }).fill(pwBefore);
  await openTab.getByRole("button", { name: "Sign in" }).click();
  await openTab.getByText("The password is wrong.").waitFor();

  await openTab.getByLabel("Password", { exact: true }).fill(pwCurrent);
  await openTab.getByRole("button", { name: "Sign in" }).click();
  await openTab.getByRole("heading", { name: "Session expired" }).waitFor({ state: "detached" });

  // Stale draft survived expiry, and GET /identity is still held; submitting must be refused with 409 dataset_replaced.
  assert.equal(await openTab.getByRole("textbox", { name: "Idle timeout" }).inputValue(), "75m");
  const refusedWritePromise = openTab.waitForResponse(
    (res) => res.request().method() === "PUT" && pathnameOf(res.url()) === "/api/ui/v1/settings",
  );
  await openTab.getByRole("button", { name: "Apply Changes" }).click();
  const refusedWrite = await refusedWritePromise;
  assert.equal(refusedWrite.status(), 409);
  assert.equal(refusedWrite.request().headers()["x-picket-dataset"], datasetBefore);
  const refusedBody = await refusedWrite.json();
  assert.equal(refusedBody?.error?.code, "dataset_replaced");

  // Even before identity refresh finishes, the user sees both the write refusal and the reload banner.
  await openTab.getByText("Core data replaced").waitFor();
  await openTab.getByRole("button", { name: "Reload page" }).waitFor();
  await openTab.getByText(/Core's data was replaced by a recovery\. Reload the page to continue making changes\./i).waitFor();

  // Release GET /identity and follow the Reload page path to recover the tab onto the new dataset.
  holdIdentityRefresh = false;
  releaseIdentityRefresh?.();
  await openTab.unroute("**/api/ui/v1/identity");
  await Promise.all([
    openTab.waitForEvent("load"),
    openTab.getByRole("button", { name: "Reload page" }).click(),
  ]);
  await openTab.getByRole("heading", { name: "Administration" }).waitFor();
  assert.equal(await openTab.getByText("Core data replaced").count(), 0);

  // 6. Verify restored state, uncorrupted settings, recovery history, and working writes on the new dataset.
  const identityAfter = await apiJson(openTab, "GET", adminUrl + "/api/ui/v1/identity");
  assert.ok(identityAfter.boot_id);
  assert.notEqual(identityAfter.boot_id, identityBefore.boot_id, "Core restarted during recovery");
  const datasetAfter = identityAfter.dataset;
  assert.ok(typeof datasetAfter === "string" && datasetAfter.length > 0, "expected recovered dataset id");
  assert.notEqual(datasetAfter, datasetBefore, "recovery must issue a new dataset id");

  assert.equal(
    await openTab.getByRole("textbox", { name: "Idle timeout" }).inputValue(),
    "45m",
    "stale draft must not have overwritten recovered settings",
  );

  const restoredFeed = await apiJson(openTab, "GET", adminUrl + "/api/ui/v1/feeds/backup-feed/file");
  assert.equal(restoredFeed.content, "restored.example\n");
  const goneFeedRes = await openTab.request.get(adminUrl + "/api/ui/v1/feeds/after-backup-feed");
  assert.equal(goneFeedRes.status(), 404, "post-backup feed should be removed after recovery");

  // Check recovery history on /backup shows the completed offline CLI recovery.
  await openTab.goto(adminUrl + "/backup");
  await openTab.getByRole("heading", { name: "Backup and recovery" }).waitFor();
  await openTab.getByText("Offline archive recovery").first().waitFor();
  await openTab.getByText("Completed", { exact: true }).first().waitFor();
  await openTab.getByText("Restored instance confirmed at startup.").first().waitFor();
  await openTab.getByText(datasetAfter).first().waitFor();
  assert.equal(
    await openTab.getByText("No recoveries or automatic upgrades have run on this data directory yet.").count(),
    0,
  );

  // Fresh write after reload carries datasetAfter and succeeds.
  await openTab.goto(adminUrl + "/administration");
  await openTab.getByRole("heading", { name: "Administration" }).waitFor();
  await openTab.getByRole("textbox", { name: "Idle timeout" }).fill("50m");
  const freshWritePromise = openTab.waitForResponse(
    (res) => res.request().method() === "PUT" && pathnameOf(res.url()) === "/api/ui/v1/settings",
  );
  await openTab.getByRole("button", { name: "Apply Changes" }).click();
  const freshWrite = await freshWritePromise;
  assert.equal(freshWrite.status(), 200);
  assert.equal(freshWrite.request().headers()["x-picket-dataset"], datasetAfter);
  await openTab.getByText("Changes saved").waitFor();

  // 7. Check clean sign-out separately on both the stale-dataset tab (exempt from 409 dataset_replaced) and the reloaded tab.
  await staleSignOutTab.getByRole("heading", { name: "Session expired" }).waitFor();
  await staleSignOutTab.getByLabel("Password", { exact: true }).fill(pwCurrent);
  await staleSignOutTab.getByRole("button", { name: "Sign in" }).click();
  await staleSignOutTab.getByText("Core data replaced").waitFor();
  const staleSignOut = staleSignOutTab.waitForResponse(
    (res) =>
      res.request().method() === "DELETE" &&
      pathnameOf(res.url()) === "/api/ui/v1/session" &&
      res.status() === 204,
  );
  await staleSignOutTab.getByRole("button", { name: "Account menu" }).click();
  await staleSignOutTab.getByRole("menuitem", { name: "Log out" }).click();
  await staleSignOut;
  await staleSignOutTab.getByRole("heading", { name: "Sign in to Picket" }).waitFor();
  assert.equal(await staleSignOutTab.getByText("Sign-out failed").count(), 0);
  await staleContext.close();

  await verifyCleanSignOut(openTab, pwBefore, pwCurrent);
  assert.deepEqual(pageErrors, []);
});

function postEdgeLogsBatch(edgeUrl, cert, key, records) {
  const ndjson = records.map((r) => JSON.stringify(r)).join("\n") + "\n";
  const body = gzipSync(Buffer.from(ndjson, "utf8"));
  const target = new URL("/v1/logs", edgeUrl);
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: target.hostname,
        port: target.port,
        path: target.pathname,
        method: "POST",
        cert,
        key,
        rejectUnauthorized: false,
        headers: {
          "Content-Encoding": "gzip",
          "Content-Type": "application/x-ndjson",
          "Content-Length": body.length,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          if (res.statusCode !== 200) {
            reject(new Error(`POST /v1/logs failed (${res.statusCode}): ${text}`));
            return;
          }
          resolve(JSON.parse(text));
        });
      },
    );
    req.on("error", reject);
    req.write(body);
    req.end();
  });
}

function notifyNameWaiters(waiters, name) {
  for (let i = waiters.length - 1; i >= 0; i -= 1) {
    if (waiters[i].name === name) {
      const [{ resolve }] = waiters.splice(i, 1);
      resolve();
    }
  }
}

function waitForSeenName(seenNames, waiters, targetName, timeoutMs) {
  const wanted = targetName.toLowerCase();
  if (seenNames.has(wanted)) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const entry = { name: wanted, resolve: null };
    const timer = setTimeout(() => {
      const idx = waiters.indexOf(entry);
      if (idx >= 0) waiters.splice(idx, 1);
      reject(new Error(`Timed out waiting for Core after_answer HTTP lookup for ${wanted}`));
    }, timeoutMs);
    entry.resolve = () => {
      clearTimeout(timer);
      resolve();
    };
    waiters.push(entry);
  });
}

async function generateLoopbackTlsCert(dir, name) {
  const caKey = path.join(dir, `${name}-ca.key.pem`);
  const caCert = path.join(dir, `${name}-ca.cert.pem`);
  const leafKey = path.join(dir, `${name}-leaf.key.pem`);
  const leafCsr = path.join(dir, `${name}-leaf.csr.pem`);
  const leafCert = path.join(dir, `${name}-leaf.cert.pem`);
  const extFile = path.join(dir, `${name}-leaf.ext`);
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-keyout",
      caKey,
      "-out",
      caCert,
      "-days",
      "1",
      "-subj",
      "/CN=E2E Lookup Test CA",
      "-addext",
      "basicConstraints=critical,CA:TRUE",
      "-addext",
      "keyUsage=critical,keyCertSign,cRLSign",
    ],
    { stdio: "ignore" },
  );
  execFileSync(
    "openssl",
    [
      "req",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-keyout",
      leafKey,
      "-out",
      leafCsr,
      "-subj",
      "/CN=127.0.0.1",
    ],
    { stdio: "ignore" },
  );
  await writeFile(
    extFile,
    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
  );
  execFileSync(
    "openssl",
    ["x509", "-req", "-in", leafCsr, "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", leafCert, "-days", "1", "-extfile", extFile],
    { stdio: "ignore" },
  );
  const [caCertPem, keyPem, certPem] = await Promise.all([
    readFile(caCert, "utf8"),
    readFile(leafKey, "utf8"),
    readFile(leafCert, "utf8"),
  ]);
  return { caCertPem, keyPem, certPem };
}

// Holds an http_json after_answer lookup response open on 127.0.0.1 until release() (Core allows
// up to 30 s per HTTP exchange, so deep-link navigation and timeline setup never race a timeout).
async function startHoldableHttpsLookupResponder(certDir) {
  const { caCertPem, keyPem, certPem } = await generateLoopbackTlsCert(certDir, "e2e-q-lookup");
  const state = { released: false, held: [], seenNames: new Set(), waiters: [] };
  const replyClean = (res) => {
    if (res.writableEnded) return;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ risk: 0 }));
  };
  const server = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
    const pathname = new URL(req.url || "/", "https://127.0.0.1").pathname;
    const rawDomain = pathname.replace(/^\/lookup\//, "");
    const domain = decodeURIComponent(rawDomain).toLowerCase();
    state.seenNames.add(domain);
    if (state.released) replyClean(res);
    else state.held.push(res);
    notifyNameWaiters(state.waiters, domain);
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  assert.ok(typeof addr === "object" && addr !== null);
  return {
    port: addr.port,
    caCertPem,
    waitForDomain: (targetName, timeoutMs = 15_000) =>
      waitForSeenName(state.seenNames, state.waiters, targetName, timeoutMs),
    release() {
      state.released = true;
      for (const res of state.held.splice(0, state.held.length)) replyClean(res);
    },
    close() {
      for (const res of state.held.splice(0, state.held.length)) res.destroy();
      server.closeAllConnections?.();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

function makeCoreRecordId(tsIso, edge, boot, seq) {
  return Buffer.from(`${tsIso.slice(0, 13)}\t${edge}\t${boot}\t${seq}`, "utf8").toString("base64url");
}

function formatMicrosIso(ms) {
  const iso = new Date(ms).toISOString();
  return iso.replace(/\.(\d{3})Z$/, ".$1000Z");
}

function makeSyntheticQueryRecord({
  tsMs,
  boot,
  seq,
  qname,
  decision,
  profile,
  rcode = "NOERROR",
  reason = null,
  refusal = null,
  answers = [],
  trials = [],
  trialOnly = false,
  trace = null,
}) {
  return {
    t: "q",
    ts: formatMicrosIso(tsMs),
    boot,
    seq,
    listener: "lan",
    proto: "udp",
    source_addr: "192.0.2.15",
    device: "aa:bb:cc:dd:ee:11",
    mac: "aa:bb:cc:dd:ee:11",
    device_key: "mac:aa:bb:cc:dd:ee:11",
    network: profile ? "net-e2e-q" : null,
    profile,
    selected: profile ? "network_profile" : null,
    refusal,
    qname,
    qtype: "A",
    rcode,
    decision,
    reason,
    answers,
    us: { total: 800, filter: 40, ...(trace ? { trace } : {}) },
    versions: { config: "cfg-e2e-1", bundles: {} },
    trials,
    trial_only: trialOnly,
  };
}

async function ensureDefaultUpstreamGroup(page, adminUrl) {
  const groupsPage = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/upstream-groups`);
  if (groupsPage.items[0]?.id) return groupsPage.items[0].id;
  await apiJson(page, "POST", `${adminUrl}/api/ui/v1/upstream-groups`, {
    id: "default-cf",
    name: "Cloudflare Default",
    preset: { id: "cloudflare", params: { transport: "dot" } },
  });
  return "default-cf";
}

async function setupQueriesUnifiAssignment(page, adminUrl, edgePort, edgeIdentity) {
  await apiJson(page, "PUT", `${adminUrl}/api/ui/v1/secrets/e2e-q-unifi-key`, {
    value: "synthetic-unifi-api-key",
  });
  const ctl = await apiJson(page, "PUT", `${adminUrl}/api/ui/v1/unifi/controllers/e-queries-e2e`, {
    url: "https://192.0.2.1",
    api_key_secret: "e2e-q-unifi-key",
  });
  assert.ok(ctl.generation, "Expected controller generation for e-queries-e2e");

  const invNow = new Date().toISOString();
  const invRes = await postEdgeHttpJson(edgePort, edgeIdentity, "/v1/unifi/inventory", {
    read_id: "e2e-q-read-1",
    generation: ctl.generation,
    url: ctl.url,
    started_at: invNow,
    observed_at: invNow,
    clock_synced: true,
    complete: true,
    capabilities: { groups: true, tags: true, adoption: true },
    site: {
      id: "site-e2e-q",
      name: "default",
      desc: "E2E Site",
      networks: [
        {
          id: "net-e2e-q",
          name: "E2E LAN",
          purpose: "corporate",
          subnets: ["192.0.2.1/24"],
          enabled: true,
        },
      ],
      clients: [
        {
          id: "client-e2e-q",
          mac: "aa:bb:cc:dd:ee:11",
          name: "E2E Client",
          network_id: "net-e2e-q",
          ips: ["192.0.2.15"],
          active: true,
        },
      ],
      devices: [],
      groups: [],
      tags: [],
    },
  });
  assert.equal(invRes.status, 200, `Edge inventory upload failed: ${invRes.status} ${invRes.bodyText}`);

  const binding = {
    edge: "e-queries-e2e",
    generation: ctl.generation,
    object: "net-e2e-q",
    profile: "e2e-q-prof",
    additional: false,
  };
  await apiJson(page, "POST", `${adminUrl}/api/ui/v1/unifi/bindings`, { base: {}, upsert: [binding] });
}

async function setupQueriesE2eFixtures(page, adminUrl, edgePort, edgeIdentity, lookupResponder) {
  const defaultGroupId = await ensureDefaultUpstreamGroup(page, adminUrl);

  await apiJson(page, "POST", `${adminUrl}/api/ui/v1/feeds`, {
    id: "e2e-q-allow",
    name: "E2E Queries Allow",
    format: "adblock",
    category: "mixed",
  });
  await apiJson(page, "POST", `${adminUrl}/api/ui/v1/feeds`, {
    id: "e2e-q-block",
    name: "E2E Queries Block",
    format: "adblock",
    category: "privacy",
  });
  await apiJson(page, "POST", `${adminUrl}/api/ui/v1/feeds`, {
    id: "e2e-q-trial",
    name: "E2E Queries Trial",
    format: "adblock",
    category: "privacy",
  });

  const trialUpload = await page.request.put(`${adminUrl}/api/ui/v1/feeds/e2e-q-trial/file`, {
    headers: { "X-Picket-UI": "1", "Content-Type": "text/plain; charset=utf-8" },
    data: "||trial-hit.example^\n",
  });
  assert.equal(trialUpload.status(), 200, "Uploading trial feed file should succeed");
  const trialUploadBody = await trialUpload.json();
  await waitForAcceptedFeedVersion(page, adminUrl, "e2e-q-trial", trialUploadBody.version);

  await apiJson(page, "POST", `${adminUrl}/api/ui/v1/bundles`, {
    id: "e2e-q-allow-b",
    name: "E2E Allow Bundle",
    purpose: "allow",
    feeds: [{ feed: "e2e-q-allow" }],
  });
  await apiJson(page, "POST", `${adminUrl}/api/ui/v1/bundles`, {
    id: "e2e-q-block-b",
    name: "E2E Block Bundle",
    purpose: "block",
    feeds: [{ feed: "e2e-q-block" }],
  });
  await apiJson(page, "POST", `${adminUrl}/api/ui/v1/bundles`, {
    id: "e2e-q-trial-b",
    name: "E2E Trial Bundle",
    purpose: "block",
    feeds: [{ feed: "e2e-q-trial" }],
  });
  const trialHead = await waitForSettledBundleHead(page, adminUrl, "e2e-q-trial-b", { expectedDnsKeys: 1 });

  await apiJson(page, "POST", `${adminUrl}/api/ui/v1/trust-stores`, {
    id: "e2e-q-lookup-ca",
    name: "E2E Local Lookup CA",
    pem: lookupResponder.caCertPem,
    mozilla_roots: false,
  });

  await apiJson(page, "POST", `${adminUrl}/api/ui/v1/lookup-providers`, {
    id: "e2e-q-lookup",
    name: "E2E Local HTTP Lookup",
    module: "http_json",
    category: "security",
    trust_store: "e2e-q-lookup-ca",
    after_answer_timeout_ms: 30000,
    retries: false,
    recheck: { enabled: false },
    scope: { include_bundles: [], exclude_bundles: [], qtypes: ["A", "AAAA"] },
    config: {
      url: `https://127.0.0.1:${lookupResponder.port}/lookup/{domain}`,
      verdict: { path: "$.risk", block_if: ">= 7", clean_if: "< 7" },
    },
  });

  await apiJson(page, "POST", `${adminUrl}/api/ui/v1/profiles`, {
    id: "e2e-q-prof",
    name: "E2E Queries Profile",
    dns_name: "e2e-q-prof",
    colour: "indigo",
    upstream_group: defaultGroupId,
    allow: ["e2e-q-allow-b"],
    block: ["e2e-q-block-b"],
    forward_zones: [],
    trial_bundles: ["e2e-q-trial-b"],
    query_log: "blocked_and_problems",
    ttl: { min: 15, max: 120 },
    temporary_allows: { ips: true, max_duration: "1h", self_service: true },
    lookup_providers: [{ provider: "e2e-q-lookup", timing: "after_answer", include_bundles: [], exclude_bundles: [] }],
  });

  await apiJson(page, "POST", `${adminUrl}/api/ui/v1/edges`, {
    id: "e-queries-e2e",
    name: "E2E Queries Gateway",
    key: edgeIdentity.fingerprint,
  });
  await setupQueriesUnifiAssignment(page, adminUrl, edgePort, edgeIdentity);

  return { trialHead };
}

function buildQueriesE2eBatch(nowMs, boot, trialHead) {
  const records = [];
  for (let i = 1; i <= 105; i += 1) {
    const num = String(i).padStart(3, "0");
    const tsMs = i <= 55 ? nowMs - 20 * 60_000 + i * 1000 : nowMs - 6 * 60_000 + (i - 55) * 1000;
    records.push(
      makeSyntheticQueryRecord({
        tsMs,
        boot,
        seq: i,
        qname: `page-${num}.blocked.example`,
        decision: "block",
        profile: "e2e-q-prof",
        reason: {
          step: 3,
          bundle: "e2e-q-block-b",
          kind: "exact",
          stage: "query",
          key: `page-${num}.blocked.example`,
          block_id: `blk-e2e-${num}`,
        },
      }),
    );
  }

  const firstBlockTsMs = nowMs - 20 * 60_000 + 1000;

  records.push(
    makeSyntheticQueryRecord({
      tsMs: nowMs - 4 * 60_000,
      boot,
      seq: 200,
      qname: "allowed-out-of-scope.example",
      decision: "allow",
      profile: "e2e-q-prof",
      reason: { step: 2, bundle: "e2e-q-allow-b", kind: "exact", stage: "query", key: "allowed-out-of-scope.example" },
      answers: ["198.51.100.19"],
    }),
    makeSyntheticQueryRecord({
      tsMs: nowMs,
      boot,
      seq: 203,
      qname: "trial-hit.example",
      decision: "allow",
      profile: "e2e-q-prof",
      answers: ["198.51.100.22"],
      trials: [{ bundle: "e2e-q-trial-b", head: trialHead, stage: "query", key: "trial-hit.example" }],
      trialOnly: true,
    }),
    makeSyntheticQueryRecord({
      tsMs: nowMs - 2 * 3_600_000,
      boot,
      seq: 301,
      qname: "outside-window.example",
      decision: "block",
      profile: "e2e-q-prof",
      reason: { step: 3, bundle: "e2e-q-block-b", kind: "exact", stage: "query", key: "outside-window.example" },
    }),
    makeSyntheticQueryRecord({
      tsMs: nowMs - 10 * 60_000,
      boot,
      seq: 302,
      qname: "refused-out.example",
      decision: "refused",
      rcode: "REFUSED",
      profile: null,
      refusal: "network_unassigned",
    }),
  );

  return {
    records,
    firstBlockRecId: makeCoreRecordId(formatMicrosIso(firstBlockTsMs), "e-queries-e2e", boot, 1),
  };
}

function buildLateInspectorBatch(nowMs, boot) {
  const lateTsMs = nowMs - 2 * 60_000;
  const unrelatedTsMs = lateTsMs - 1000;
  const baseTrace = {
    spans: [
      {
        id: 0,
        parent: null,
        operation: "admission",
        source: "listener",
        outcome: "ok",
        start_us: 0,
        duration_us: 80,
      },
    ],
    truncated: false,
  };
  return {
    lateTsMs,
    unrelatedTsMs,
    lateRecId: makeCoreRecordId(formatMicrosIso(lateTsMs), "e-queries-e2e", boot, 201),
    records: [
      makeSyntheticQueryRecord({
        tsMs: lateTsMs,
        boot,
        seq: 201,
        qname: "late-trace.example",
        decision: "allow",
        profile: "e2e-q-prof",
        answers: ["198.51.100.20"],
        trace: baseTrace,
      }),
      makeSyntheticQueryRecord({
        tsMs: unrelatedTsMs,
        boot,
        seq: 202,
        qname: "unrelated-other.example",
        decision: "allow",
        profile: "e2e-q-prof",
        answers: ["198.51.100.21"],
        trace: baseTrace,
      }),
    ],
  };
}

async function verifyQueriesFilterAndExport(page, filteredUrl) {
  await page.goto(filteredUrl);
  await page.getByRole("heading", { name: "Queries" }).waitFor();
  await page.getByText("Showing 100 queries (more available)").waitFor();

  assert.equal(await page.getByText("outside-window.example").count(), 0);
  assert.equal(await page.getByText("refused-out.example").count(), 0);
  assert.equal(await page.getByText("allowed-out-of-scope.example").count(), 0);
  await page.getByText(/105\s+blocked/i).waitFor();

  const renderedQnames = await page.locator("tbody tr a.row-link span").allInnerTexts();
  assert.equal(renderedQnames.length, 100);

  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Export matching queries" }).click(),
  ]);
  const downloadPath = await download.path();
  assert.ok(downloadPath, "Export download should produce a local file");
  const exported = JSON.parse(await readFile(downloadPath, "utf8"));
  assert.equal(exported.truncated, false);
  assert.equal(exported.filter.decision, "block");
  assert.equal(exported.totals.by_decision.block, 105);
  assert.equal(exported.items.length, 105);
  assert.ok(exported.items.every((item) => item.decision === "block" && item.profile === "e2e-q-prof"));
  assert.deepEqual(
    renderedQnames.map((name) => name.trim()),
    exported.items.slice(0, 100).map((item) => item.qname),
    "First 100 rendered table rows should match the exported JSON items in order",
  );
  const outOfScope = new Set(["outside-window.example", "refused-out.example", "allowed-out-of-scope.example"]);
  assert.equal(
    exported.items.some((item) => outOfScope.has(item.qname)),
    false,
    "Exported JSON must exclude out-of-window and out-of-scope records",
  );
}

async function verifyQueriesPagingFollowAndZoom(page, filteredUrl, fromIso, toIso) {
  await page.getByRole("button", { name: "Load more" }).click();
  await page.getByText("Showing 105 queries").waitFor();
  assert.equal(await page.locator("tbody tr").count(), 105);

  const followSwitch = page.getByRole("switch", { name: "Follow" });
  await followSwitch.click();
  await page.locator('[aria-label="Follow"][aria-checked="true"]').waitFor();
  await page.locator(".grid-scroll").evaluate((el) => {
    el.scrollTop = 120;
    el.dispatchEvent(new Event("scroll", { bubbles: true }));
  });
  await page.locator('[aria-label="Follow"][aria-checked="false"]').waitFor();

  await page.goto(filteredUrl);
  await page.getByText("Showing 100 queries (more available)").waitFor();
  const chart = page.locator(".bars[data-zoom]").first();
  const box = await chart.boundingBox();
  assert.ok(box && box.width > 40, "Volume chart should have non-zero bounding box");
  await page.mouse.move(box.x + box.width * 0.25, box.y + box.height * 0.5);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width * 0.65, box.y + box.height * 0.5, { steps: 6 });
  await page.mouse.up();
  await page.getByRole("button", { name: "Reset zoom" }).waitFor();
  const zoomedSearch = new URL(page.url()).searchParams;
  assert.equal(zoomedSearch.get("parent_from"), fromIso);
  assert.equal(zoomedSearch.get("parent_to"), toIso);
  assert.notEqual(zoomedSearch.get("from"), fromIso);

  await page.getByRole("button", { name: "Reset zoom" }).click();
  await page.waitForFunction(
    ([wantFrom, wantTo]) => {
      const sp = new URLSearchParams(window.location.search);
      return sp.get("from") === wantFrom && sp.get("to") === wantTo && sp.get("parent_from") === null;
    },
    [fromIso, toIso],
  );
}

async function waitForTrialLogMatch(page, adminUrl, { fromIso, toIso, profile, bundle, qname, timeoutMs = 15_000 }) {
  const deadline = Date.now() + timeoutMs;
  const url =
    `${adminUrl}/api/ui/v1/logs?from=${encodeURIComponent(fromIso)}&to=${encodeURIComponent(toIso)}` +
    `&profile=${encodeURIComponent(profile)}&would_block=${encodeURIComponent(bundle)}&limit=10`;
  while (Date.now() < deadline) {
    const body = await apiJson(page, "GET", url);
    if (body.items.some((item) => item.qname === qname)) return;
    await new Promise((r) => setTimeout(r, 150));
  }
  assert.fail(`Timed out waiting for trial analysis to index ${qname} under would_block=${bundle}`);
}

async function verifyQueriesTrialAndLateEvents(page, { core, edgeUrl, events, cert, key, lookupResponder, boot, nowMs, fromIso, toIso }) {
  await waitForTrialLogMatch(page, core.adminUrl, {
    fromIso,
    toIso,
    profile: "e2e-q-prof",
    bundle: "e2e-q-trial-b",
    qname: "trial-hit.example",
  });
  await page.goto(
    `${core.adminUrl}/queries?from=${encodeURIComponent(fromIso)}&to=${encodeURIComponent(toIso)}` +
      "&profile=e2e-q-prof&would_block=e2e-q-trial-b",
  );
  await page.getByText("trial-hit.example").waitFor();
  assert.equal(await page.getByText("page-001.blocked.example").count(), 0);
  await page.getByRole("link", { name: /trial-hit\.example/i }).click();
  await page.locator(".inspector").getByText("Trial bundle matches").waitFor();

  const lateBatch = buildLateInspectorBatch(nowMs, boot);
  const { lateRecId, lateTsMs, unrelatedTsMs } = lateBatch;
  // Admission and completion both emit lookup_trace. Observe admission while the
  // responder is held so its frame cannot be mistaken for completion after navigation.
  const tracesLateRecord = (f) => f.type === "lookup_trace" && (f.data?.truncated || f.data?.records?.includes(lateRecId));
  await page.waitForFunction(() => !document.querySelector(".live-status"));
  const admissionCursor = events.cursor();
  await postEdgeLogsBatch(edgeUrl, cert, key, lateBatch.records);
  await lookupResponder.waitForDomain("late-trace.example");
  await events.waitForEvent(tracesLateRecord, {
    after: admissionCursor,
    description: "lookup_trace admission for the held lookup",
  });

  const lateRecordPath = `/api/ui/v1/logs/${encodeURIComponent(lateRecId)}`;
  // A response to an earlier read can arrive during the unrelated delivery.
  let lateRecordRequests = 0;
  const onLateRequest = (request) => {
    if (request.method() === "GET" && pathnameOf(request.url()) === lateRecordPath) {
      lateRecordRequests += 1;
    }
  };
  page.on("request", onLateRequest);
  try {
    await page.goto(`${core.adminUrl}/queries/${encodeURIComponent(lateRecId)}`);
    await page.locator(".inspector").getByRole("heading", { name: "late-trace.example", exact: true }).waitFor();
    await page.getByRole("tab", { name: "Timeline" }).click();
    const lookupGroup = page.locator(".inspector .timing-group").filter({ hasText: "E2E Local HTTP Lookup" });
    await lookupGroup.waitFor();
    assert.equal(await page.locator(".inspector").getByText("Answer sent").count(), 0);

    // 1. Release held HTTP lookup -> real Core emits lookup_trace and settles the pending span.
    await page.waitForFunction(() => !document.querySelector(".live-status"));
    const lookupCursor = events.cursor();
    lookupResponder.release();
    await events.waitForEvent(tracesLateRecord, {
      after: lookupCursor,
      description: "lookup_trace completion for open record",
    });
    await lookupGroup.getByText(/\bclean\b/i).waitFor();

    // 2. With no pending lookup spans left (polling off), an unrelated record's log_delivery must NOT refetch lateRecId.
    const readsBeforeUnrelated = lateRecordRequests;
    const unrelatedCursor = events.cursor();
    await postEdgeLogsBatch(edgeUrl, cert, key, [
      {
        t: "delivery",
        ts: formatMicrosIso(unrelatedTsMs),
        boot,
        seq: 901,
        query_seq: 202,
        delivery: { start_us: 900, end_us: 1050, outcome: "sent" },
      },
    ]);
    await events.waitForEvent((f) => f.type === "log_delivery", {
      after: unrelatedCursor,
      description: "unrelated log_delivery event",
    });
    await new Promise((r) => setTimeout(r, 250));
    assert.equal(
      lateRecordRequests,
      readsBeforeUnrelated,
      "Unrelated log_delivery event must not refetch the open query record",
    );
    assert.equal(await page.locator(".inspector").getByText("Answer sent").count(), 0);

    // 3. Delayed delivery for late-trace.example -> real Core emits log_delivery and refreshes the open inspector live.
    const readsBeforeOwnDelivery = lateRecordRequests;
    const deliveryCursor = events.cursor();
    await postEdgeLogsBatch(edgeUrl, cert, key, [
      {
        t: "delivery",
        ts: formatMicrosIso(lateTsMs),
        boot,
        seq: 902,
        query_seq: 201,
        delivery: { start_us: 920, end_us: 1080, outcome: "sent" },
      },
    ]);
    await events.waitForEvent(
      (f) => f.type === "log_delivery" && (f.data?.truncated || f.data?.records?.includes(lateRecId)),
      { after: deliveryCursor, description: "late log_delivery event for open record" },
    );
    await page.locator(".inspector").getByText("Answer sent").waitFor();
    assert.ok(
      lateRecordRequests > readsBeforeOwnDelivery,
      "Open query record should refresh via log_delivery for its own record ID",
    );
  } finally {
    page.off("request", onLateRequest);
  }
}

async function verifyQueriesOutOfOrderGrants(
  page,
  { adminUrl, edgeUrl, cert, key, boot, firstBlockRecId, pendingGrantId },
) {
  const inspector = page.locator(".inspector");
  const grantsUrl = `${adminUrl}/api/ui/v1/allow-grants?edge=e-queries-e2e&record=${encodeURIComponent(firstBlockRecId)}`;
  const activeUrl = `${adminUrl}/api/ui/v1/temp-allows?state=active&edge=e-queries-e2e`;

  // 1. Early `expired` record without prior `created` reconciles the pending grant out of
  //    `requested` and re-enables creating a clean replacement grant.
  const expMs = Date.now();
  await postEdgeLogsBatch(edgeUrl, cert, key, [
    {
      t: "allow",
      ts: formatMicrosIso(expMs),
      boot,
      seq: 951,
      action: "expired",
      allow_id: pendingGrantId,
      source_addr: "192.0.2.15",
      device: "aa:bb:cc:dd:ee:11",
      kind: "dns",
      target: "page-001.blocked.example",
      profile: "e2e-q-prof",
      expires_at: formatMicrosIso(expMs),
      via: "expiry",
    },
  ]);
  await inspector.getByText("Gateway acknowledged the allow; it has since expired.").waitFor();
  const afterExp = await apiJson(page, "GET", grantsUrl);
  const expGrant = afterExp.items.find((g) => g.id === pendingGrantId);
  assert.equal(expGrant?.state, "made");
  assert.equal(expGrant?.allow_state, "expired");

  // 2. Clean replacement grant, cancelled before delivery, then raced with a late `created`
  //    record: Query Inspector and `/temp-allows` agree on `revoke_pending`, then settle on end.
  await inspector.getByRole("button", { name: "Allow temporarily" }).click();
  const allowDialog = page.getByRole("dialog");
  await allowDialog.getByRole("button", { name: "Allow temporarily" }).click();
  await allowDialog.waitFor({ state: "hidden" });
  await inspector.getByText("Pending", { exact: true }).waitFor();

  const afterRep = await apiJson(page, "GET", grantsUrl);
  const pendingGrants = afterRep.items.filter((g) => g.state === "requested");
  assert.equal(pendingGrants.length, 1);
  const replacementId = pendingGrants[0].id;
  assert.notEqual(replacementId, pendingGrantId);

  await inspector.getByRole("button", { name: "Cancel request", exact: true }).click();
  const revokeDialog = page.getByRole("dialog");
  await revokeDialog.getByRole("button", { name: "Cancel request", exact: true }).click();
  await revokeDialog.waitFor({ state: "hidden" });
  await inspector.getByText("Revoked before the gateway activated the allow.").waitFor();

  const createdMs = Math.max(Date.now(), expMs + 1000);
  const laterIso = formatMicrosIso(createdMs + 600_000);
  await postEdgeLogsBatch(edgeUrl, cert, key, [
    {
      t: "allow",
      ts: formatMicrosIso(createdMs),
      boot,
      seq: 952,
      action: "created",
      allow_id: replacementId,
      source_addr: "192.0.2.15",
      device: "aa:bb:cc:dd:ee:11",
      kind: "dns",
      target: "page-001.blocked.example",
      profile: "e2e-q-prof",
      expires_at: laterIso,
      via: "core",
    },
  ]);
  await inspector.getByText("Acknowledged · Revoke pending").waitFor();
  await inspector
    .getByText("Gateway acknowledged the allow; revocation was requested and awaits gateway confirmation.")
    .waitFor();
  const activeDuringRace = await apiJson(page, "GET", activeUrl);
  const raceAllow = activeDuringRace.items.find((a) => a.allow_id === replacementId);
  assert.equal(raceAllow?.state, "active");
  assert.equal(raceAllow?.revoke_pending, true);
  const grantsDuringRace = await apiJson(page, "GET", grantsUrl);
  const raceGrant = grantsDuringRace.items.find((g) => g.id === replacementId);
  assert.equal(raceGrant?.state, "made");
  assert.equal(raceGrant?.allow_state, "revoke_pending");

  const revokedMs = createdMs + 1000;
  await postEdgeLogsBatch(edgeUrl, cert, key, [
    {
      t: "allow",
      ts: formatMicrosIso(revokedMs),
      boot,
      seq: 953,
      action: "revoked",
      allow_id: replacementId,
      source_addr: "192.0.2.15",
      device: "aa:bb:cc:dd:ee:11",
      kind: "dns",
      target: "page-001.blocked.example",
      profile: "e2e-q-prof",
      expires_at: laterIso,
      via: "core",
    },
  ]);
  await inspector.getByText("Gateway acknowledged the allow and later confirmed its revocation.").waitFor();
  const activeAfterRev = await apiJson(page, "GET", activeUrl);
  assert.equal(
    activeAfterRev.items.some((a) => a.allow_id === replacementId),
    false,
  );
  const grantsAfterRev = await apiJson(page, "GET", grantsUrl);
  const settledGrant = grantsAfterRev.items.find((g) => g.id === replacementId);
  assert.equal(settledGrant?.state, "made");
  assert.equal(settledGrant?.allow_state, "revoked");

  // 3. Core refuses a pending grant on a policy change after the gateway made it from an earlier
  //    object (#1433): once the gateway's `created` arrives, the Query Inspector, `/allow-grants`
  //    and `/temp-allows` agree the allow is active and the refusal alert is withdrawn; the
  //    gateway's own config re-check then ends it.
  await inspector.getByRole("button", { name: "Allow temporarily" }).click();
  const flightDialog = page.getByRole("dialog");
  await flightDialog.getByRole("button", { name: "Allow temporarily" }).click();
  await flightDialog.waitFor({ state: "hidden" });
  await inspector.getByText("Pending", { exact: true }).waitFor();
  const flightGrant = (await apiJson(page, "GET", grantsUrl)).items.find((g) => g.state === "requested");
  assert.ok(flightGrant, "expected the in-flight grant to be pending");

  const profileUrl = `${adminUrl}/api/ui/v1/profiles/e2e-q-prof`;
  const profile = await apiJson(page, "GET", profileUrl);
  await apiJson(page, "PUT", profileUrl, {
    ...profile,
    temporary_allows: { ...profile.temporary_allows, self_service: false },
  });
  await inspector.getByText("Refused", { exact: true }).waitFor();
  const refused = (await apiJson(page, "GET", grantsUrl)).items.find((g) => g.id === flightGrant.id);
  assert.equal(refused?.state, "refused");
  assert.equal(refused?.refusal, "bypass_off");
  assert.equal(typeof refused?.alert_id, "number");
  const alertHref = await inspector.getByRole("link", { name: "View alert" }).getAttribute("href");
  assert.match(alertHref ?? "", new RegExp(`/alerts/${refused.alert_id}(?:[?#]|$)`));
  const refusalAlertsUrl = `${adminUrl}/api/ui/v1/alerts?kind=temporary_allow_refused`;
  const refusalKey = `temporary_allow_refused:e-queries-e2e:${flightGrant.id}`;
  assert.ok((await apiJson(page, "GET", refusalAlertsUrl)).items.some((a) => a.dedupe_key === refusalKey));

  const flightMs = Math.max(Date.now(), revokedMs + 1000);
  const flightExpiresIso = formatMicrosIso(flightMs + 600_000);
  const flightRecord = (seq, ms, action, via) => ({
    t: "allow",
    ts: formatMicrosIso(ms),
    boot,
    seq,
    action,
    allow_id: flightGrant.id,
    source_addr: "192.0.2.15",
    device: "aa:bb:cc:dd:ee:11",
    kind: "dns",
    target: "page-001.blocked.example",
    profile: "e2e-q-prof",
    expires_at: flightExpiresIso,
    via,
  });
  await postEdgeLogsBatch(edgeUrl, cert, key, [flightRecord(954, flightMs, "created", "core")]);
  await inspector.getByText("Confirmed and active on the gateway.").waitFor();
  const made = (await apiJson(page, "GET", grantsUrl)).items.find((g) => g.id === flightGrant.id);
  assert.equal(made?.state, "made");
  assert.equal(made?.allow_state, "active");
  assert.equal(made?.refusal ?? null, null);
  assert.equal(made?.alert_id ?? null, null);
  const activeFlight = (await apiJson(page, "GET", activeUrl)).items.find((a) => a.allow_id === flightGrant.id);
  assert.equal(activeFlight?.state, "active");
  assert.equal(
    (await apiJson(page, "GET", refusalAlertsUrl)).items.some((a) => a.dedupe_key === refusalKey),
    false,
  );
  assert.equal(await inspector.getByText(`Refused temporary allow alert #${refused.alert_id}`).count(), 0);

  await postEdgeLogsBatch(edgeUrl, cert, key, [flightRecord(955, flightMs + 1000, "revoked", "config")]);
  await inspector.getByText("Gateway acknowledged the allow; it has since ended.").waitFor();
  const ended = (await apiJson(page, "GET", grantsUrl)).items.find((g) => g.id === flightGrant.id);
  assert.equal(ended?.state, "made");
  assert.equal(ended?.allow_state, "ended");
  assert.equal(
    (await apiJson(page, "GET", activeUrl)).items.some((a) => a.allow_id === flightGrant.id),
    false,
  );
  await apiJson(page, "PUT", profileUrl, profile);
}

async function verifyQueriesRuleActions(page, { adminUrl, edgeUrl, cert, key, boot, firstBlockRecId }) {
  await page.getByRole("tab", { name: "Overview" }).click();
  await page.locator(".inspector").getByRole("button", { name: "Block", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Add block rule" }).click();
  await page.getByText(/Rule added to E2E Queries Block|Rule already present in E2E Queries Block/i).waitFor();
  const blockFeedText = await (
    await page.request.get(`${adminUrl}/api/ui/v1/feeds/e2e-q-block/file`, {
      headers: { "X-Picket-UI": "1" },
    })
  ).text();
  assert.match(blockFeedText, /\|\|late-trace\.example\^/);

  await page.goto(`${adminUrl}/queries/${encodeURIComponent(firstBlockRecId)}`);
  await page.locator(".inspector").getByRole("heading", { name: "page-001.blocked.example", exact: true }).waitFor();

  await page.locator(".inspector").getByRole("button", { name: "Allow temporarily" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Allow temporarily" }).click();
  await page.getByText(/Temporary allow queued|Temporary allow requested/i).waitFor();
  const grants = await apiJson(
    page,
    "GET",
    `${adminUrl}/api/ui/v1/allow-grants?edge=e-queries-e2e&record=${encodeURIComponent(firstBlockRecId)}`,
  );
  const pendingGrant = grants.items.find((g) => g.record === firstBlockRecId && g.state === "requested");
  assert.ok(pendingGrant, "expected newly requested grant");
  await verifyQueriesOutOfOrderGrants(page, {
    adminUrl,
    edgeUrl,
    cert,
    key,
    boot,
    firstBlockRecId,
    pendingGrantId: pendingGrant.id,
  });

  await page.locator(".inspector").getByRole("button", { name: "Allow permanently", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Add allow rule" }).click();
  await page.getByText(/Rule added to E2E Queries Allow|Rule already present in E2E Queries Allow/i).waitFor();
  const allowFeedText = await (
    await page.request.get(`${adminUrl}/api/ui/v1/feeds/e2e-q-allow/file`, {
      headers: { "X-Picket-UI": "1" },
    })
  ).text();
  assert.match(allowFeedText, /@@\|\|page-001\.blocked\.example\^/);
}

// Populated Queries E2E against a real picket-core binary using synthetic mTLS edge log ingestion.
// Edge/hardware-only checks that remain outside Core-only CI: live picket-edge DNS forwarding,
// edge-emitted DeliveryRecord capture, edge grant confirmation/revocation ("made"/"active"),
// picket-fw-helper nftables/fw.servfail enforcement, and live UniFi controller polling/MAC resolution.
test("populated live Queries verifies filters, totals, export, paging, zoom, deep link, late lookup and delivery updates, trial-only match, and rule actions (#1252)", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-queries-e2e-");
  const lookupResponder = await startHoldableHttpsLookupResponder(core.dataDir);
  t.after(() => lookupResponder.close());

  const context = await browser.newContext({ ignoreHTTPSErrors: true, acceptDownloads: true, colorScheme: "light" });
  t.after(() => context.close());

  const page = await context.newPage();
  page.setDefaultTimeout(15_000);
  const events = trackUiEvents(page);
  const errors = [];
  const status401 = [];
  const badStatuses = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  page.on("response", (res) => {
    const u = new URL(res.url());
    if (res.status() === 401) {
      status401.push(`${res.request().method()} ${u.pathname}`);
    } else if (res.status() >= 400) {
      badStatuses.push(`${res.status()} ${res.request().method()} ${u.pathname}`);
    }
  });

  await page.goto(`${core.adminUrl}/`);
  await completeFirstRunLogin(page, core, "queries-e2e-pass-1!");
  await page.waitForFunction(() => !document.querySelector(".live-status"));

  const edgeIdentity = await generateEdgeIdentity(core.dataDir, "e-queries-e2e");
  const { certPem: cert, keyPem: key } = edgeIdentity;
  assert.ok(core.edgePort, "Expected Core edge listener port");
  const edgeUrl = `https://127.0.0.1:${core.edgePort}`;
  const { trialHead } = await setupQueriesE2eFixtures(page, core.adminUrl, core.edgePort, edgeIdentity, lookupResponder);

  const nowMs = Date.now();
  const fromIso = new Date(nowMs - 30 * 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const toIso = new Date(nowMs + 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const boot = "boot-e2e";

  const batch = buildQueriesE2eBatch(nowMs, boot, trialHead);
  await postEdgeLogsBatch(edgeUrl, cert, key, batch.records);

  const filteredUrl =
    `${core.adminUrl}/queries?from=${encodeURIComponent(fromIso)}&to=${encodeURIComponent(toIso)}` +
    "&profile=e2e-q-prof&decision=block";

  await verifyQueriesFilterAndExport(page, filteredUrl);
  await verifyQueriesPagingFollowAndZoom(page, filteredUrl, fromIso, toIso);
  await verifyQueriesTrialAndLateEvents(page, {
    core,
    edgeUrl,
    events,
    cert,
    key,
    lookupResponder,
    boot,
    nowMs,
    fromIso,
    toIso,
  });
  await verifyQueriesRuleActions(page, {
    adminUrl: core.adminUrl,
    edgeUrl,
    cert,
    key,
    boot,
    firstBlockRecId: batch.firstBlockRecId,
  });

  assert.deepEqual(status401, ["GET /api/ui/v1/session"]);
  assert.deepEqual(badStatuses, []);
  const unexpectedErrors = errors.filter((e) => !/status of 401 \(/.test(e));
  assert.deepEqual(unexpectedErrors, []);
});

const BLAKE3_IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const BLAKE3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

function blake3Rotr(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function blake3G(s, a, b, c, d, x, y) {
  s[a] = (s[a] + s[b] + x) >>> 0;
  s[d] = blake3Rotr(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = blake3Rotr(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b] + y) >>> 0;
  s[d] = blake3Rotr(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = blake3Rotr(s[b] ^ s[c], 7);
}

function blake3Compress(cv, m, len, flags) {
  const s = [...cv, BLAKE3_IV[0], BLAKE3_IV[1], BLAKE3_IV[2], BLAKE3_IV[3], 0, 0, len, flags];
  let w = m.slice();
  for (let r = 0; r < 7; r++) {
    blake3G(s, 0, 4, 8, 12, w[0], w[1]);
    blake3G(s, 1, 5, 9, 13, w[2], w[3]);
    blake3G(s, 2, 6, 10, 14, w[4], w[5]);
    blake3G(s, 3, 7, 11, 15, w[6], w[7]);
    blake3G(s, 0, 5, 10, 15, w[8], w[9]);
    blake3G(s, 1, 6, 11, 12, w[10], w[11]);
    blake3G(s, 2, 7, 8, 13, w[12], w[13]);
    blake3G(s, 3, 4, 9, 14, w[14], w[15]);
    w = BLAKE3_PERM.map((idx) => w[idx]);
  }
  return s.slice(0, 8).map((v, idx) => (v ^ s[idx + 8]) >>> 0);
}

function blake3Hex16(buf) {
  assert.ok(buf.length <= 1024, "Single-chunk BLAKE3 helper supports inputs up to 1024 bytes");
  let cv = BLAKE3_IV.slice();
  const blocks = Math.max(1, Math.ceil(buf.length / 64));
  for (let i = 0; i < blocks; i++) {
    const block = Buffer.alloc(64);
    const part = buf.subarray(i * 64, i * 64 + 64);
    part.copy(block);
    const m = Array.from({ length: 16 }, (_, j) => block.readUInt32LE(j * 4));
    const flags = (i === 0 ? 1 : 0) | (i === blocks - 1 ? 10 : 0);
    cv = blake3Compress(cv, m, part.length, flags);
  }
  const out = Buffer.alloc(32);
  cv.forEach((v, idx) => out.writeUInt32LE(v, idx * 4));
  return out.toString("hex").slice(0, 16);
}

function encodeDnsName(name) {
  const parts = [];
  for (const label of name.split(".").filter(Boolean)) {
    const b = Buffer.from(label, "ascii");
    parts.push(Buffer.from([b.length]), b);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

function buildDnsAResponseWire(qname, ipv4Octets) {
  const owner = encodeDnsName(qname);
  return Buffer.concat([
    Buffer.from([0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]),
    owner,
    Buffer.from([0, 1, 0, 1]),
    owner,
    Buffer.from([0, 1, 0, 1, 0, 0, 1, 0, 0, 4]),
    Buffer.from(ipv4Octets),
  ]);
}

function edgeHttpsRequest(opts, body) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: opts.host,
        port: opts.port,
        method: opts.method,
        path: opts.path,
        headers: opts.headers,
        key: opts.key,
        cert: opts.cert,
        rejectUnauthorized: false,
        minVersion: "TLSv1.3",
        ALPNProtocols: ["http/1.1"],
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          let json;
          try {
            json = JSON.parse(buf.toString("utf8"));
          } catch {
            json = null;
          }
          resolve({ status: res.statusCode ?? 0, buf, json });
        });
      },
    );
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

async function waitForCondition(description, fn, timeout = 25_000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const value = await fn().catch(() => null);
    if (value) return value;
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${description}`);
}

async function fetchEdgeVersions(page, core, edge, bundleId, expectedHead) {
  await waitForCondition(
    `edge ${edge.id} config naming ${bundleId} head`,
    async () => {
      const cfg = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/edges/${encodeURIComponent(edge.id)}/config`);
      return cfg?.id && cfg.manifest?.bundles?.[bundleId] === expectedHead ? cfg : null;
    },
    30_000,
  );
  const res = await edgeHttpsRequest({
    ...edge.opts,
    host: core.edgeHost,
    port: core.edgePort,
    method: "GET",
    path: `/objects/configs/${edge.fpPath}.json`,
  });
  assert.equal(res.status, 200, `Edge manifest fetch failed (${res.status})`);
  assert.ok(res.json?.config && res.json?.bundles?.[bundleId], "Manifest must include config and bundle head");
  return {
    config: res.json.config.slice(0, 16),
    bundles: { [bundleId]: res.json.bundles[bundleId].slice(0, 16) },
  };
}

async function registerFakeEdge(page, core, edgeName, bundleId, expectedHead) {
  const keyPath = path.join(core.dataDir, `${edgeName}.key`);
  const certPath = path.join(core.dataDir, `${edgeName}.crt`);
  execFileSync("openssl", ["genpkey", "-algorithm", "ed25519", "-out", keyPath], { stdio: "ignore" });
  execFileSync(
    "openssl",
    ["req", "-x509", "-new", "-key", keyPath, "-subj", `/CN=${edgeName}`, "-days", "30", "-out", certPath],
    { stdio: "ignore" },
  );
  const keyPem = await readFile(keyPath);
  const certPem = await readFile(certPath);
  const spki = crypto.createPublicKey(keyPem).export({ type: "spki", format: "der" });
  const fp = "SHA256:" + crypto.createHash("sha256").update(spki).digest("base64").replace(/=+$/, "");
  const fpPath = crypto.createHash("sha256").update(spki).digest("base64url");
  const edge = await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/edges`, { name: edgeName, key: fp });
  const handle = { id: edge.id, fpPath, opts: { key: keyPem, cert: certPem } };
  const versions = await fetchEdgeVersions(page, core, handle, bundleId, expectedHead);
  return { ...handle, versions };
}

async function postEdgeLogs(core, edge, lines) {
  const gz = zlib.gzipSync(Buffer.from(lines.map((line) => JSON.stringify(line) + "\n").join(""), "utf8"));
  const res = await edgeHttpsRequest(
    {
      host: core.edgeHost,
      port: core.edgePort,
      key: edge.opts.key,
      cert: edge.opts.cert,
      method: "POST",
      path: "/v1/logs",
      headers: {
        "content-encoding": "gzip",
        "content-type": "application/jsonl",
        "content-length": String(gz.length),
      },
    },
    gz,
  );
  assert.equal(res.status, 200, `POST /v1/logs failed (${res.status}): ${res.buf.toString("utf8").slice(0, 300)}`);
}

async function fetchAllEvidencePages(page, adminUrl, alertId) {
  const pages = [];
  let cursor = null;
  let total = 0;
  for (;;) {
    const query = cursor ? `?limit=50&cursor=${encodeURIComponent(cursor)}` : "?limit=50";
    const data = await apiJson(page, "GET", `${adminUrl}/api/ui/v1/alerts/${alertId}/evidence${query}`);
    pages.push(data);
    if (pages.length === 1) total = data.total;
    if (!data.next_cursor) break;
    cursor = data.next_cursor;
  }
  return { pages, items: pages.flatMap((p) => p.items), total };
}

function verifyDownloadedEvidenceExport(exported, { alertId, expectedCopies, expectedAnswerId }) {
  assert.ok(exported && typeof exported === "object", "Exported snapshot must be a JSON object");
  assert.equal(exported.alert?.alert?.id, alertId, "Exported snapshot alert ID must match target alert");
  assert.equal(exported.evidence?.total, expectedCopies.length, "Exported total must equal all retained copies");
  assert.ok(Array.isArray(exported.evidence?.items), "Exported evidence.items must be an array");
  assert.equal(
    exported.evidence.items.length,
    expectedCopies.length,
    "Exported snapshot must include every retained copy including copies beyond page 1",
  );
  const exportedIds = new Set(exported.evidence.items.map((it) => it.id));
  for (const copy of expectedCopies) {
    assert.ok(exportedIds.has(copy.id), `Exported snapshot missing retained copy ${copy.id}`);
  }
  assert.ok(
    Array.isArray(exported.evidence?.answers) &&
      exported.evidence.answers.some((ans) => ans.answer_id === expectedAnswerId),
    "Exported snapshot must preserve the DNS wire answer",
  );
}

async function saveManualFeed(page, adminUrl, feedId, content, baseVersion) {
  const qs = baseVersion ? `?base_version=${encodeURIComponent(baseVersion)}` : "";
  const res = await page.request.put(`${adminUrl}/api/ui/v1/feeds/${encodeURIComponent(feedId)}/file${qs}`, {
    headers: { "X-Picket-UI": "1", "Content-Type": "text/plain" },
    data: content,
  });
  assert.equal(res.status(), 200, `PUT /feeds/${feedId}/file failed (${res.status()})`);
  const saved = await res.json();
  await waitForAcceptedFeedVersion(page, adminUrl, feedId, saved.version, { timeout: 20_000 });
  return saved;
}

async function verifyAutoClearReopenConflict(page, core, { feedId, bundleId, initialVersion, initialHead, cleanRules }) {
  const broadAlert = await waitForAlertKind(page, core.adminUrl, "broad_block", { timeout: 25_000 });
  await page.goto(`${core.adminUrl}/alerts/${broadAlert.id}`);
  await page.locator(".inspector .identity").waitFor();
  await page.locator(".inspector").getByRole("button", { name: "Resolve" }).waitFor();

  // Remove the broad rule so Core auto-clears the open condition alert (resolved_by_hand = false).
  await saveManualFeed(page, core.adminUrl, feedId, cleanRules, initialVersion);
  const cleanHead = await waitForSettledBundleHead(page, core.adminUrl, bundleId, {
    notHead: initialHead,
    timeout: 25_000,
  });

  await waitForCondition(
    "broad_block alert auto-cleared by Core",
    async () => {
      const detail = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/alerts/${broadAlert.id}`);
      return detail.alert.state === "resolved" && detail.alert.resolved_by_hand === false ? detail.alert : null;
    },
    25_000,
  );
  await page.locator(".inspector").getByText("Cleared automatically").waitFor({ timeout: 15_000 });
  await page.locator('.inspector button[aria-disabled="true"]', { hasText: "Reopen" }).waitFor();

  // Core refuses reopening an auto-cleared alert with 409 Conflict.
  const reopenRes = await page.request.post(`${core.adminUrl}/api/ui/v1/alerts/${broadAlert.id}/reopen`, {
    headers: { "X-Picket-UI": "1" },
  });
  assert.equal(reopenRes.status(), 409, "Reopening an auto-cleared alert must return 409 Conflict");
  return cleanHead;
}

async function verifyResolveReopenAndFilterPreservingDelete(page, core, { otherAlert }) {
  await page.goto(`${core.adminUrl}/alerts?type=security&q=e2e.example`);
  await page.getByRole("heading", { name: "Alerts" }).waitFor();
  await page.locator(".grid tbody a.row-link", { hasText: "other-e2e[.]example" }).click();
  await page.locator(".inspector .identity").waitFor();

  // Resolve -> reload persists resolved state.
  await page.locator(".inspector").getByRole("button", { name: "Resolve" }).click();
  await page.locator(".inspector").getByRole("button", { name: "Reopen" }).waitFor();
  await page.reload();
  await page.locator(".inspector").getByRole("button", { name: "Reopen" }).waitFor();

  // Reopen -> reload persists open state.
  await page.locator(".inspector").getByRole("button", { name: "Reopen" }).click();
  await page.locator(".inspector").getByRole("button", { name: "Resolve" }).waitFor();
  await page.reload();
  await page.locator(".inspector").getByRole("button", { name: "Resolve" }).waitFor();

  // Delete preserves ?type=security&q=e2e.example with history replacement (Back/Forward/reload never reopen deleted alert).
  await page.locator(".inspector").getByRole("button", { name: "Delete" }).click();
  await page.getByRole("button", { name: "Delete alert" }).click();
  await page.waitForFunction(() => window.location.pathname === "/alerts");
  const afterDeleteUrl = new URL(page.url());
  assert.equal(afterDeleteUrl.searchParams.get("type"), "security");
  assert.equal(afterDeleteUrl.searchParams.get("q"), "e2e.example");
  assert.equal(await page.locator(".inspector").count(), 0);
  await page.locator(".grid tbody a.row-link", { hasText: "malware-e2e[.]example" }).waitFor();
  assert.equal(await page.locator(".grid tbody a.row-link", { hasText: "other-e2e[.]example" }).count(), 0);

  await page.goBack();
  assert.notEqual(new URL(page.url()).pathname, `/alerts/${otherAlert.id}`);
  await page.goForward();
  assert.equal(new URL(page.url()).pathname, "/alerts");
  assert.equal(new URL(page.url()).searchParams.get("type"), "security");
  assert.equal(new URL(page.url()).searchParams.get("q"), "e2e.example");
  assert.equal(await page.locator(".inspector").count(), 0);

  await page.reload();
  await page.locator(".grid tbody a.row-link", { hasText: "malware-e2e[.]example" }).waitFor();
  assert.equal(await page.locator(".inspector").count(), 0);

  const deletedRes = await page.request.get(`${core.adminUrl}/api/ui/v1/alerts/${otherAlert.id}`, {
    headers: { "X-Picket-UI": "1" },
  });
  assert.equal(deletedRes.status(), 404, "Deleted alert must return 404 from Core");
}

async function expireOlderLogPartition(dataDir, olderHourPrefix) {
  const logsDir = path.join(dataDir, "logs");
  const files = await readdir(logsDir);
  const matching = files.filter((f) => f.startsWith(`${olderHourPrefix}.db`));
  assert.ok(matching.length > 0, `Expected older log partition ${olderHourPrefix}.db in ${logsDir}`);
  for (const name of matching) {
    await rm(path.join(logsDir, name), { force: true });
  }
}

async function signInExistingCore(page, adminUrl, password) {
  await page.goto(`${adminUrl}/`);
  const signInHeading = page.getByRole("heading", { name: /Sign in to Picket|Session expired/ });
  const overviewHeading = page.getByRole("heading", { name: "Overview" });
  await Promise.race([signInHeading.waitFor(), overviewHeading.waitFor()]);
  if (await signInHeading.isVisible()) {
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Sign in" }).click();
    await overviewHeading.waitFor();
  }
}

async function verifyExpiredCopyCheckAndExport(page, core, { malwareAlertId, olderCopy, allCopies, aid }) {
  const logRes = await page.request.get(`${core.adminUrl}/api/ui/v1/logs/${encodeURIComponent(olderCopy.id)}`, {
    headers: { "X-Picket-UI": "1" },
  });
  assert.equal(logRes.status(), 404, "Older copy original query log record must be expired (404)");

  // Direct URL selects the page-2 expired copy across reload while page 1 only holds 50 of 55 copies.
  const directCopyPath = `/alerts/${malwareAlertId}/evidence/${encodeURIComponent(olderCopy.id)}`;
  await page.goto(`${core.adminUrl}${directCopyPath}`);
  await page.locator(".inspector").getByText("Original query expired from query log").waitFor({ timeout: 15_000 });
  await page.locator(".inspector").getByText("50 of 55", { exact: true }).waitFor();

  await page.reload();
  assert.equal(new URL(page.url()).pathname, directCopyPath);
  await page.locator(".inspector").getByText("Original query expired from query log").waitFor({ timeout: 15_000 });
  await page.locator(".inspector").getByText(/192\.0\.2\.77/).first().waitFor();

  // Load page 2 of retained copies in the browser list (50 -> 55).
  await page.locator(".inspector").getByRole("button", { name: "Load more copies" }).click();
  await page.locator(".inspector").getByText("55 of 55", { exact: true }).waitFor();

  // Check current feeds evaluates live policy separately from historical evidence.
  const checkSection = page.locator(".inspector section.section", {
    has: page.getByRole("heading", { name: "Current feeds check", exact: true }),
  });
  await checkSection.getByRole("button", { name: "Check current feeds" }).click();
  const checkOutput = checkSection.locator("output.check-result").first();
  await checkOutput.waitFor({ timeout: 15_000 });
  await checkSection.getByText(/Checking current feeds/).waitFor({ state: "detached", timeout: 15_000 });
  const checkOutputText = (await checkOutput.textContent()) ?? "";
  assert.match(checkOutputText, /Blocked/i, `Current feeds check must report Blocked, got: ${checkOutputText}`);
  const checkSectionText = (await checkSection.textContent()) ?? "";
  assert.match(
    checkSectionText,
    /E2E Alert Block|E2E Security Feed/,
    `Current feeds check must identify the matching live bundle/feed, got: ${checkSectionText}`,
  );

  // Trigger an actual browser download of the atomic JSON snapshot and compare against all 55 retained copies.
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.locator(".inspector").getByRole("button", { name: "Export evidence" }).click(),
  ]);
  assert.equal(download.suggestedFilename(), `picket-alert-${malwareAlertId}.json`);
  const downloadPath = await download.path();
  assert.ok(downloadPath, "Browser download must write snapshot file to disk");
  const exported = JSON.parse(await readFile(downloadPath, "utf8"));
  verifyDownloadedEvidenceExport(exported, { alertId: malwareAlertId, expectedCopies: allCopies, expectedAnswerId: aid });
  return exported;
}

async function verifyAlertsAndEvidenceNegativeCases(
  page,
  core,
  { malwareAlertId, edgeId, olderHourPrefix, allCopies, aid, exported },
) {
  // Missing alert ID surfaces explicit error instead of misattributed or demo data.
  await page.goto(`${core.adminUrl}/alerts/999999`);
  await page.locator(".inspector").getByText(/Could not load alert|not found/i).first().waitFor();

  // Missing copy ID (valid Core base64url record ID absent from alert evidence) surfaces explicit not-retained notice.
  const missingCopyId = Buffer.from(`${olderHourPrefix}\t${edgeId}\tboot-missing\t99999`, "utf8").toString("base64url");
  await page.goto(`${core.adminUrl}/alerts/${malwareAlertId}/evidence/${encodeURIComponent(missingCopyId)}`);
  await page.locator(".inspector").getByText("Evidence copy no longer retained").waitFor();
  assert.equal(await page.locator(".inspector").getByText("Original query expired from query log").count(), 0);

  // Verifier rejects a truncated export missing page-2 copies (50 vs 55) and a misattributed alert ID.
  assert.throws(
    () =>
      verifyDownloadedEvidenceExport(
        {
          ...exported,
          evidence: { ...exported.evidence, items: exported.evidence.items.slice(0, 50) },
        },
        { alertId: malwareAlertId, expectedCopies: allCopies, expectedAnswerId: aid },
      ),
    /every retained copy/,
  );
  assert.throws(
    () =>
      verifyDownloadedEvidenceExport(
        { ...exported, alert: { ...exported.alert, alert: { ...exported.alert.alert, id: malwareAlertId + 1 } } },
        { alertId: malwareAlertId, expectedCopies: allCopies, expectedAnswerId: aid },
      ),
    /alert ID must match/,
  );
}

function buildTrafficLogBatches({ nowMs, profileId, bundleId, versions }) {
  // Place 3 copies in a closed earlier hour (2h ago) so expiring that partition leaves recent copies intact.
  const olderHourBaseMs = Math.floor((nowMs - 2 * 3_600_000) / 3_600_000) * 3_600_000 + 60_000;
  const olderHourPrefix = new Date(olderHourBaseMs).toISOString().slice(0, 13);
  const recentBaseMs = nowMs - 90_000;
  const wire = buildDnsAResponseWire("malware-e2e.example", [192, 0, 2, 77]);
  const aid = blake3Hex16(wire);
  const wireB64 = wire.toString("base64");

  const makeBlockRecord = (seq, atMs, qname, key) => ({
    t: "q",
    ts: formatMicrosIso(atMs),
    boot: "boot-e2e",
    seq,
    listener: "lan-dns",
    proto: "udp",
    source_addr: "192.0.2.44",
    device: "02:aa:bb:cc:dd:44",
    profile: profileId,
    qname,
    qtype: "A",
    do: false,
    rcode: "NOERROR",
    decision: "block",
    reason: { step: 3, bundle: bundleId, key, kind: "subs", stage: "query" },
    answers: ["192.0.2.77"],
    targets: [],
    truncated: false,
    cname: [],
    lookups: [],
    upstream: null,
    fw: null,
    us: { total: 42, filter: 7 },
    versions,
    answer_id: aid,
    response: wireB64,
  });

  const olderLines = [
    { t: "answer", ts: formatMicrosIso(olderHourBaseMs), boot: "boot-e2e", seq: 1, id: aid, wire: wireB64 },
    makeBlockRecord(2, olderHourBaseMs + 1_000, "malware-e2e.example", "malware-e2e.example"),
    makeBlockRecord(3, olderHourBaseMs + 2_000, "malware-e2e.example", "malware-e2e.example"),
    makeBlockRecord(4, olderHourBaseMs + 3_000, "malware-e2e.example", "malware-e2e.example"),
  ];
  const recentLines = [];
  for (let i = 0; i < 52; i++) {
    recentLines.push(makeBlockRecord(5 + i, recentBaseMs + i * 500, "malware-e2e.example", "malware-e2e.example"));
  }
  recentLines.push(makeBlockRecord(100, recentBaseMs + 30_000, "other-e2e.example", "other-e2e.example"));
  return { olderHourPrefix, aid, olderLines, recentLines };
}

async function ingestTrafficBatchesAndWaitAlerts(page, core, edge, events, batches) {
  const wsCursor = events.cursor();
  // Ingest the 3 older-hour copies first so their lower alert_evidence IDs land on page 2 after the 52 newer copies.
  await postEdgeLogs(core, edge, batches.olderLines);

  await events.waitForEvent(
    (ev) => ev.type === "alert" && Array.isArray(ev.data?.alerts) && ev.data.alerts.length > 0,
    { after: wsCursor, timeout: 30_000, description: "live alert WebSocket frame after mTLS log ingest" },
  );

  const malwareAlert = await waitForCondition(
    "malware-e2e.example security alert with initial 3 older-hour copies",
    async () => {
      const res = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/alerts?type=security&limit=50`);
      const found = res.items.find((a) => a.title.includes("malware-e2e.example"));
      if (!found) return null;
      const ev = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/alerts/${found.id}/evidence?limit=1`);
      return ev.total === 3 ? found : null;
    },
    30_000,
  );

  await postEdgeLogs(core, edge, batches.recentLines);

  const securityAlerts = await waitForCondition(
    "both category_blocked security alerts",
    async () => {
      const res = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/alerts?type=security&limit=50`);
      const malware = res.items.find((a) => a.id === malwareAlert.id);
      const other = res.items.find((a) => a.title.includes("other-e2e.example"));
      return malware && other ? { malware, other } : null;
    },
    30_000,
  );
  await waitForCondition(
    "all 55 retained evidence copies stored",
    async () => {
      const ev = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/alerts/${securityAlerts.malware.id}/evidence?limit=1`);
      return ev.total === 55 ? ev : null;
    },
    30_000,
  );
  return securityAlerts;
}

test("exercises populated alerts, live updates, actions, auto-clear conflict, multi-page evidence, log expiry, current-feed checks, export snapshot, and negative assertions against real picket-core", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-alerts-e2e-");
  const context = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: "light", acceptDownloads: true });
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);

  const errors = [];
  const events = trackUiEvents(page);
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });

  const adminPassword = "short!";
  await page.goto(`${core.adminUrl}/`);
  await completeFirstRunLogin(page, core, adminPassword);

  // Seed a security feed (initially containing ||com^ to trigger a real auto-resolving broad_block alert),
  // a block bundle, and a profile alerting on security feeds.
  const feedId = "e2e-sec-feed";
  const bundleId = "e2e-alert-block";
  const profileId = "e2e-alert-profile";
  const cleanRules = "||malware-e2e.example^\n||other-e2e.example^\n";
  await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/feeds`, {
    id: feedId,
    name: "E2E Security Feed",
    category: "security",
    format: "adblock",
  });
  const initialSave = await saveManualFeed(page, core.adminUrl, feedId, `${cleanRules}||com^\n`);
  await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/bundles`, {
    id: bundleId,
    name: "E2E Alert Block",
    purpose: "block",
    feeds: [{ feed: feedId }],
  });
  const initialHead = await waitForSettledBundleHead(page, core.adminUrl, bundleId, { timeout: 25_000 });
  await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/profiles`, {
    id: profileId,
    name: "E2E Alert Profile",
    block: [bundleId],
    traffic_alerts: { feed_categories: ["security"] },
  });

  const edge = await registerFakeEdge(page, core, "e2e-alerts-gw", bundleId, initialHead);

  // 1. Trigger a real auto-resolving condition alert, auto-clear it, and assert real Core 409 on reopen.
  const cleanHead = await verifyAutoClearReopenConflict(page, core, {
    feedId,
    bundleId,
    initialVersion: initialSave.version,
    initialHead,
    cleanRules,
  });
  const versions = await fetchEdgeVersions(page, core, edge, bundleId, cleanHead);

  // 2. Open /alerts, verify WS live update renders new traffic alerts in place without reload, and persists across reload.
  await page.goto(`${core.adminUrl}/alerts`);
  await page.getByRole("heading", { name: "Alerts" }).waitFor();
  await page.waitForFunction(() => !document.querySelector(".live-status"));
  await page.evaluate(() => {
    window.__liveCoreAlertNoReload = "alerts-sentinel";
  });
  let reloaded = false;
  const onLoad = () => {
    reloaded = true;
  };
  page.on("load", onLoad);

  const batches = buildTrafficLogBatches({ nowMs: Date.now(), profileId, bundleId, versions });
  const securityAlerts = await ingestTrafficBatchesAndWaitAlerts(page, core, edge, events, batches);
  const { olderHourPrefix, aid } = batches;

  // Verify live in-place update without page reload (defanged domain title) and exact open-alert count in navigation.
  await page.locator(".grid tbody a.row-link", { hasText: "malware-e2e[.]example" }).waitFor({ timeout: 15_000 });
  await page.getByRole("link", { name: "Alerts, 2 open" }).waitFor({ timeout: 15_000 });
  assert.equal(reloaded, false, "Alert live update must render in place without reloading");
  assert.equal(await page.evaluate(() => window.__liveCoreAlertNoReload), "alerts-sentinel");
  page.off("load", onLoad);

  await page.reload();
  await page.locator(".grid tbody a.row-link", { hasText: "malware-e2e[.]example" }).waitFor();
  await page.getByRole("link", { name: "Alerts, 2 open" }).waitFor();

  // 3. Exercise resolve, reopen, and filter-preserving delete with history replacement, Back/Forward, and reload.
  await verifyResolveReopenAndFilterPreservingDelete(page, core, {
    otherAlert: securityAlerts.other,
  });

  // 4. Collect all 55 copies across page 1 (50) and page 2 (5), expire the older hour's log partition across restart,
  //    then verify direct copy URL across reload, expired log notice, current-feed check, and downloaded JSON snapshot.
  const allEvidence = await fetchAllEvidencePages(page, core.adminUrl, securityAlerts.malware.id);
  assert.equal(allEvidence.total, 55);
  assert.equal(allEvidence.pages.length, 2, "55 retained copies at limit=50 must span 2 pages");
  assert.equal(allEvidence.pages[0].items.length, 50);
  assert.equal(allEvidence.pages[1].items.length, 5);
  const olderCopy = allEvidence.pages[1].items.find((it) => it.ts.startsWith(olderHourPrefix));
  assert.ok(olderCopy, "Expected an older-hour copy on page 2 beyond the initial 50 copies");

  const beforeExpireRes = await page.request.get(
    `${core.adminUrl}/api/ui/v1/logs/${encodeURIComponent(olderCopy.id)}`,
    { headers: { "X-Picket-UI": "1" } },
  );
  assert.equal(beforeExpireRes.status(), 200, "Older copy must exist in query log before partition expiry");

  // Navigate away from the pre-restart port before stopping Core so WS reconnects do not log ERR_CONNECTION_REFUSED.
  await page.goto("about:blank");
  await core.restart(async () => {
    await expireOlderLogPartition(core.dataDir, olderHourPrefix);
  });
  await signInExistingCore(page, core.adminUrl, adminPassword);

  const exported = await verifyExpiredCopyCheckAndExport(page, core, {
    malwareAlertId: securityAlerts.malware.id,
    olderCopy,
    allCopies: allEvidence.items,
    aid,
  });

  // 5. Negative assertions for missing alert, missing copy, truncated export, and misattributed alert ID.
  await verifyAlertsAndEvidenceNegativeCases(page, core, {
    malwareAlertId: securityAlerts.malware.id,
    edgeId: edge.id,
    olderHourPrefix,
    allCopies: allEvidence.items,
    aid,
    exported,
  });

  const unexpectedErrors = errors.filter((e) => !/status of (401|404|409) \(/.test(e));
  assert.deepEqual(unexpectedErrors, []);
});

async function waitForProfileBrowserLists(page, adminUrl, profileId, { timeout = 25_000 } = {}) {
  const deadline = Date.now() + timeout;
  const url = `${adminUrl}/api/ui/v1/browser-lists`;
  while (Date.now() < deadline) {
    const lists = await apiJson(page, "GET", url);
    if (
      Array.isArray(lists) &&
      lists.some((l) => l.target === profileId && l.kind === "not_covered_by_dns") &&
      lists.some((l) => l.target === profileId && l.kind === "all")
    ) {
      return lists;
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for browser lists of profile ${profileId}`);
}

async function copyValueText(page, buttonLabel) {
  const span = page.locator("span", { has: page.getByRole("button", { name: buttonLabel }) });
  await span.locator("code").waitFor();
  return (await span.locator("code").innerText()).trim();
}

async function fetchLocalDownload(page, advertisedUrl) {
  const parsed = new URL(advertisedUrl);
  assert.ok(parsed.hostname.length > 0, `Download URL must include a hostname: ${advertisedUrl}`);
  assert.ok(parsed.port.length > 0, `Download URL must include a port: ${advertisedUrl}`);
  const localUrl = `${parsed.protocol}//127.0.0.1:${parsed.port}${parsed.pathname}${parsed.search}`;
  return page.request.get(localUrl);
}

test("publishes browser subscriptions, original Suricata rules, and safety alert links against real picket-core", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-publication-e2e-");
  const context = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: "light" });
  t.after(async () => {
    await context.close();
  });

  const page = await context.newPage();
  page.setDefaultTimeout(20_000);

  const errors = [];
  const badStatuses = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  page.on("response", (res) => {
    if (res.status() >= 400 && res.status() !== 401) {
      badStatuses.push(`${res.status()} ${res.request().method()} ${pathnameOf(res.url())}`);
    }
  });

  await page.goto(`${core.adminUrl}/`);
  await completeFirstRunLogin(page, core, "short!");
  await page.waitForFunction(() => !document.querySelector(".live-status"));

  // 1. Seed real manual feeds (Adblock + Suricata + reference), bundles, safety settings, and a profile.
  await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/feeds`, {
    id: "pub-adblock",
    name: "Pub Adblock",
    format: "adblock",
    category: "security",
    enabled: true,
    modes: { browser: { mode: "replace" } },
  });
  const initialAdblock = [
    "||ads.example^",
    "||ads.example/ad.js",
    "||cdn.example/tracker.js",
  ].join("\n") + "\n";
  const saveAdblock1 = await page.request.put(`${core.adminUrl}/api/ui/v1/feeds/pub-adblock/file`, {
    headers: { "X-Picket-UI": "1", "Content-Type": "text/plain" },
    data: initialAdblock,
  });
  assert.equal(saveAdblock1.status(), 200);
  const adblockV1 = await saveAdblock1.json();
  await waitForAcceptedFeedVersion(page, core.adminUrl, "pub-adblock", adblockV1.version);

  await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/feeds`, {
    id: "pub-suri",
    name: "Pub Suricata",
    format: "suricata",
    category: "security",
    enabled: true,
  });
  const suriSig = 'alert tcp any any -> any any (msg:"Picket E2E signature"; content:"picket-e2e-sig"; sid:9900001; rev:1;)\n';
  const saveSuri = await page.request.put(`${core.adminUrl}/api/ui/v1/feeds/pub-suri/file`, {
    headers: { "X-Picket-UI": "1", "Content-Type": "text/plain" },
    data: suriSig,
  });
  assert.equal(saveSuri.status(), 200);
  const suriV1 = await saveSuri.json();
  await waitForAcceptedFeedVersion(page, core.adminUrl, "pub-suri", suriV1.version);

  await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/feeds`, {
    id: "pub-ref-feed",
    name: "Pub Ref Feed",
    format: "plain",
    category: "mixed",
    enabled: true,
  });
  const saveRef = await page.request.put(`${core.adminUrl}/api/ui/v1/feeds/pub-ref-feed/file`, {
    headers: { "X-Picket-UI": "1", "Content-Type": "text/plain" },
    data: "ads.example\n",
  });
  assert.equal(saveRef.status(), 200);
  const refV1 = await saveRef.json();
  await waitForAcceptedFeedVersion(page, core.adminUrl, "pub-ref-feed", refV1.version);

  await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/bundles`, {
    id: "pub-ref",
    name: "Pub Reference",
    purpose: "reference",
    feeds: [{ feed: "pub-ref-feed" }],
  });

  const currentSettings = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/settings`);
  await apiJson(
    page,
    "PUT",
    `${core.adminUrl}/api/ui/v1/settings?base_version=${encodeURIComponent(currentSettings.version)}`,
    { safety_checks: { security: ["pub-ref"], privacy: [], mixed: [] } },
  );

  await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/bundles`, {
    id: "pub-block",
    name: "Pub Block",
    purpose: "block",
    feeds: [{ feed: "pub-adblock" }, { feed: "pub-suri" }],
  });

  const groupsPage = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/upstream-groups`);
  let defaultGroupId = groupsPage.items[0]?.id;
  if (!defaultGroupId) {
    await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/upstream-groups`, {
      id: "pub-cf",
      name: "Cloudflare Pub",
      preset: { id: "cloudflare", params: { transport: "dot" } },
    });
    defaultGroupId = "pub-cf";
  }

  await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/profiles`, {
    id: "pub-profile",
    name: "Pub Profile",
    dns_name: "pub-profile",
    colour: "teal",
    upstream_group: defaultGroupId,
    block: ["pub-block"],
    allow: [],
    forward_zones: [],
    lookup_providers: [],
    trial_bundles: [],
    ttl: { min: 15, max: 120 },
  });

  await waitForSettledBundleHead(page, core.adminUrl, "pub-block");
  await waitForProfileBrowserLists(page, core.adminUrl, "pub-profile");

  // 2. Browser subscriptions: verify DNS-pruned vs Full generation, actual downloads, and reload persistence.
  await page.goto(`${core.adminUrl}/browser-integration`);
  await page.getByRole("heading", { name: "Browser lists" }).waitFor();
  await pickChoice(page, "Profile", "Pub Profile");

  const prunedUrl = await copyValueText(page, "Copy subscription URL");
  assert.match(prunedUrl, /\/lists\/profiles\/pub-profile\.txt$/);
  const prunedRes = await fetchLocalDownload(page, prunedUrl);
  assert.equal(prunedRes.status(), 200);
  const prunedBody = await prunedRes.text();
  assert.match(prunedBody, /cdn\.example\/tracker\.js/);
  assert.doesNotMatch(prunedBody, /ads\.example\/ad\.js/, "DNS-pruned browser list must prune rules covered by DNS");

  await page.getByRole("button", { name: "Full" }).click();
  const fullUrl = await copyValueText(page, "Copy subscription URL");
  assert.match(fullUrl, /\/lists\/profiles\/pub-profile-all\.txt$/);
  const fullRes = await fetchLocalDownload(page, fullUrl);
  assert.equal(fullRes.status(), 200);
  const fullBody = await fullRes.text();
  assert.match(fullBody, /cdn\.example\/tracker\.js/);
  assert.match(fullBody, /ads\.example\/ad\.js/, "Full browser list must retain DNS-covered browser rules");

  await page.reload();
  // The address keeps the profile and the list.
  await page.getByRole("heading", { name: "Browser lists" }).waitFor();
  assert.equal(await copyValueText(page, "Copy subscription URL"), fullUrl);
  await page.getByRole("button", { name: "DNS-pruned" }).click();
  assert.equal(await copyValueText(page, "Copy subscription URL"), prunedUrl);

  // 3. Suricata publication: the original signatures' .rules file.
  await page.goto(`${core.adminUrl}/ids/pub-block`);
  const rulesUrl = await copyValueText(page, "Copy Suricata rules URL");
  assert.match(rulesUrl, /\/lists\/pub-block\.rules$/);

  const rulesRes = await fetchLocalDownload(page, rulesUrl);
  assert.equal(rulesRes.status(), 200);
  assert.match(await rulesRes.text(), /sid:9900001/);

  // 4. Safety finding coordination: verify bidirectional links between Bundle Safety checks and Alerts.
  const safetyAlert = await waitForAlertKind(page, core.adminUrl, "safety_finding", { timeout: 20_000 });
  assert.equal(safetyAlert.feed, "pub-adblock");
  await page.goto(`${core.adminUrl}/bundles/pub-block/safety`);
  const findingsTable = page.getByRole("table", { name: "Safety findings" });
  await findingsTable.getByRole("button", { name: /ads\.example/ }).click({ timeout: 20_000 });
  await findingsTable.getByRole("link", { name: "Pub Reference" }).waitFor();

  await page.locator(".inspector").getByRole("link", { name: safetyAlert.title.slice(0, 24) }).click();
  await page.getByText("Safety check finding").waitFor();
  await page.locator(".inspector").getByRole("link", { name: /Pub Reference/ }).waitFor();
  await page.locator(".inspector").getByRole("link", { name: /Pub Adblock/ }).waitFor();
  await page.locator(".inspector").getByRole("link", { name: /Pub Block/ }).waitFor();

  assert.deepEqual(badStatuses, []);
  const unexpectedErrors = errors.filter((e) => !/status of 401 \(/.test(e));
  assert.deepEqual(unexpectedErrors, []);
});

async function waitUntil(description, probe, { timeout = 20_000, interval = 150 } = {}) {
  const deadline = Date.now() + timeout;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const value = await probe();
      if (value) return value;
    } catch (err) {
      lastErr = err;
    }
    await new Promise((r) => setTimeout(r, interval));
  }
  const suffix = lastErr instanceof Error ? ` (${lastErr.message})` : "";
  throw new Error(`Timed out waiting for ${description}${suffix}`);
}

function clientEdgeHttpsRequest({ port, ca, cert, key, method, reqPath, body, headers = {} }) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: "127.0.0.1",
        port,
        path: reqPath,
        method,
        ca,
        cert,
        key,
        servername: "picket-core",
        minVersion: "TLSv1.3",
        ALPNProtocols: ["http/1.1"],
        headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          let json;
          try {
            json = JSON.parse(buf.toString("utf8"));
          } catch {
            json = undefined;
          }
          resolve({ status: res.statusCode ?? 0, buf, json });
        });
      },
    );
    req.on("error", reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

function edgeWsConnect({ port, ca, cert, key, reqPath }) {
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: "127.0.0.1",
      port,
      path: reqPath,
      method: "GET",
      ca,
      cert,
      key,
      servername: "picket-core",
      minVersion: "TLSv1.3",
      ALPNProtocols: ["http/1.1"],
      headers: {
        connection: "Upgrade",
        upgrade: "websocket",
        "sec-websocket-version": "13",
        "sec-websocket-key": crypto.randomBytes(16).toString("base64"),
      },
    });
    req.on("upgrade", (_res, socket, head) => {
      const frames = [];
      const waiters = [];
      let buf = head;
      let open = true;
      const writeFrame = (payload, opcode) => {
        if (!open) return;
        const mask = crypto.randomBytes(4);
        const len = payload.length;
        const header =
          len < 126
            ? Buffer.from([0x80 | opcode, 0x80 | len])
            : Buffer.from([0x80 | opcode, 0x80 | 126, (len >> 8) & 0xff, len & 0xff]);
        const masked = Buffer.allocUnsafe(len);
        for (let i = 0; i < len; i += 1) masked[i] = payload[i] ^ mask[i % 4];
        try {
          socket.write(Buffer.concat([header, mask, masked]));
        } catch {
          open = false;
        }
      };
      socket.on("error", () => {
        open = false;
      });
      socket.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        for (;;) {
          if (buf.length < 2) return;
          let len = buf[1] & 0x7f;
          let off = 2;
          if (len === 126) {
            if (buf.length < 4) return;
            len = buf.readUInt16BE(2);
            off = 4;
          } else if (len === 127) {
            if (buf.length < 10) return;
            len = Number(buf.readBigUInt64BE(2));
            off = 10;
          }
          if (buf.length < off + len) return;
          const opcode = buf[0] & 0x0f;
          const payload = buf.subarray(off, off + len);
          buf = buf.subarray(off + len);
          if (opcode === 1) {
            frames.push(JSON.parse(payload.toString("utf8")));
            for (const wake of waiters.splice(0)) wake();
          } else if (opcode === 9) {
            writeFrame(payload, 0xa);
          } else if (opcode === 8) {
            socket.end();
          }
        }
      });
      socket.on("close", () => {
        open = false;
      });
      resolve({
        send: (value) => writeFrame(Buffer.from(JSON.stringify(value)), 1),
        async next(predicate, timeout = 15_000) {
          const deadline = Date.now() + timeout;
          for (;;) {
            const hit = frames.find(predicate);
            if (hit) return hit;
            if (Date.now() > deadline || !open) throw new Error(`Timed out waiting for frame on ${reqPath}`);
            await new Promise((wake) => {
              waiters.push(wake);
              setTimeout(wake, 200);
            });
          }
        },
        close() {
          if (open) writeFrame(Buffer.alloc(0), 8);
          open = false;
          socket.destroy();
        },
      });
    });
    req.on("response", (res) => reject(new Error(`Edge WebSocket ${reqPath} rejected (${res.statusCode})`)));
    req.on("error", reject);
    req.end();
  });
}

async function createSyntheticTestEdge(t, page, core, edgeName) {
  assert.ok(core.edgePort, "picket-core must report its edge listener port");
  const keyPath = path.join(core.dataDir, `${edgeName}.key`);
  const certPath = path.join(core.dataDir, `${edgeName}.crt`);
  execFileSync("openssl", ["genpkey", "-algorithm", "ed25519", "-out", keyPath], { stdio: "ignore" });
  execFileSync(
    "openssl",
    ["req", "-x509", "-new", "-key", keyPath, "-subj", `/CN=${edgeName}`, "-days", "7", "-out", certPath],
    { stdio: "ignore" },
  );
  const key = await readFile(keyPath);
  const cert = await readFile(certPath);
  const ca = await readFile(path.join(core.dataDir, "identity", "core.crt"));
  const spki = crypto.createPublicKey(key).export({ type: "spki", format: "der" });
  const fp = `SHA256:${crypto.createHash("sha256").update(spki).digest("base64").replace(/=+$/, "")}`;
  const fpPath = crypto.createHash("sha256").update(spki).digest("base64url");

  const edge = await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/edges`, { name: edgeName, key: fp });
  const identity = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/identity`);
  const tls = { port: core.edgePort, ca, cert, key };
  const ws = await edgeWsConnect({ ...tls, reqPath: "/v1/session" });
  const startedAt = Date.now();
  let lastHave = {};
  let lastApplied = {};
  const isoMicros = (ms) => new Date(ms).toISOString().replace(/Z$/, "000Z");

  ws.send({
    type: "hello",
    data: {
      edge_version: identity.version,
      arch: "x86_64",
      os: "unifi",
      kernel: "6.1",
      boot: "boot-e2e-1",
      updates_enabled: false,
      have: lastHave,
      starts: 0,
      conditions: [],
      applied: lastApplied,
      cert_roots: {},
    },
  });
  await ws.next((f) => f.type === "welcome");

  const sendHeartbeat = (overrides = {}) => {
    if (overrides.have !== undefined) lastHave = overrides.have;
    if (overrides.applied !== undefined) lastApplied = overrides.applied;
    ws.send({
      type: "heartbeat",
      data: {
        ts: isoMicros(Date.now()),
        boot: "boot-e2e-1",
        up_ms: Math.max(1, Date.now() - startedAt),
        metrics: { queries: 4, by_decision: { allow: 3, block: 1 } },
        have: lastHave,
        conditions: [],
        applied: lastApplied,
        cert_roots: {},
      },
    });
  };
  const timer = setInterval(() => sendHeartbeat(), 4_000);
  t.after(() => {
    clearInterval(timer);
    ws.close();
  });

  return {
    id: edge.id,
    isoMicros,
    sendHeartbeat,
    async fetchManifest() {
      const res = await clientEdgeHttpsRequest({ ...tls, method: "GET", reqPath: `/objects/configs/${fpPath}.json` });
      assert.equal(res.status, 200, `manifest fetch failed (${res.status})`);
      return res.json;
    },
    async postInventory(read) {
      const gz = zlib.gzipSync(Buffer.from(JSON.stringify(read)));
      const res = await clientEdgeHttpsRequest({
        ...tls,
        method: "POST",
        reqPath: "/v1/unifi/inventory",
        body: gz,
        headers: {
          "content-encoding": "gzip",
          "content-type": "application/json",
          "content-length": String(gz.length),
        },
      });
      assert.equal(res.status, 200, `POST /v1/unifi/inventory failed (${res.status}): ${res.buf.toString()}`);
      assert.equal(res.json?.stored, true, "complete synthetic inventory must be stored");
      return res.json;
    },
    async postLogs(lines) {
      const gz = zlib.gzipSync(Buffer.from(lines.map((l) => JSON.stringify(l) + "\n").join("")));
      const res = await clientEdgeHttpsRequest({
        ...tls,
        method: "POST",
        reqPath: "/v1/logs",
        body: gz,
        headers: {
          "content-encoding": "gzip",
          "content-type": "application/jsonl",
          "content-length": String(gz.length),
        },
      });
      assert.equal(res.status, 200, `POST /v1/logs failed (${res.status}): ${res.buf.toString()}`);
      return res.json;
    },
  };
}

function buildClientsE2eInventory({ readId, generation, observedAt, laptopName, laptopGroups }) {
  const nowSec = Math.floor(Date.now() / 1000);
  const laptopInWork = laptopGroups.includes("g-def-work");
  const laptopInKids = laptopGroups.includes("g-allow-kids");
  return {
    read_id: readId,
    generation,
    url: "https://192.0.2.1",
    started_at: observedAt,
    observed_at: observedAt,
    clock_synced: true,
    complete: true,
    capabilities: { groups: true, tags: true, adoption: true, port_history: true, nat: true },
    site: {
      id: "site-e2e-1",
      name: "default",
      desc: "Home Lab",
      networks: [
        {
          id: "net-lan",
          name: "Main Office LAN",
          purpose: "corporate",
          vlan: 10,
          subnets: ["192.0.2.1/24"],
          ipv6_pd: false,
          enabled: true,
        },
      ],
      devices: [
        {
          id: "dev-gw",
          mac: "02:aa:bb:cc:00:01",
          name: "Home Gateway",
          model: "UDM-Pro",
          type: "udm",
          adoption: "adopted",
          connected: true,
          is_gateway: true,
          last_seen: nowSec - 30,
          ips: ["192.0.2.1"],
          uplink: {},
        },
        {
          id: "dev-ap",
          mac: "02:aa:bb:cc:00:02",
          name: "Hallway AP",
          model: "U6-Pro",
          type: "uap",
          adoption: "adopted",
          connected: true,
          is_gateway: false,
          last_seen: nowSec - 30,
          ips: ["192.0.2.2"],
          uplink: {},
        },
      ],
      groups: [
        { id: "g-none", name: "Picket:Default:none", members: ["02:aa:bb:cc:00:12"] },
        { id: "g-allow-work", name: "Picket:Allow:work", members: ["02:aa:bb:cc:00:12"] },
        { id: "g-def-work", name: "Picket:Default:work", members: laptopInWork ? ["02:aa:bb:cc:00:11"] : [] },
        { id: "g-allow-kids", name: "Picket:Allow:kids", members: laptopInKids ? ["02:aa:bb:cc:00:11"] : [] },
      ],
      tags: [],
      clients: [
        {
          id: "c-laptop",
          mac: "02:aa:bb:cc:00:11",
          name: laptopName,
          hostname: "studio-laptop.lan",
          ips: ["192.0.2.11"],
          network_id: "net-lan",
          wired: false,
          active: true,
          last_seen: nowSec - 20,
          groups: laptopGroups,
          uplink: { ap_mac: "02:aa:bb:cc:00:02", essid: "Studio-WiFi" },
        },
        {
          id: "c-named",
          mac: "02:aa:bb:cc:00:12",
          name: "Lab Tablet",
          hostname: "lab-tablet.lan",
          ips: ["192.0.2.12"],
          network_id: "net-lan",
          wired: true,
          active: true,
          last_seen: nowSec - 40,
          groups: ["g-none", "g-allow-work"],
          uplink: { switch_mac: "02:aa:bb:cc:00:01", port: 2, port_name: "Lab-Port-2" },
        },
      ],
    },
  };
}

test("populated Client Devices exercises inventory, Activity, related links, write reload/readback/activation, named access, and temporary access against real picket-core", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-clients-e2e-");
  const context = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: "light" });
  const page = await context.newPage();
  page.setDefaultTimeout(20_000);
  const errors = [];
  page.on("pageerror", (err) => errors.push(`pageerror: ${err.message}`));
  page.on("console", (msg) => {
    if (msg.type() === "error") errors.push(`console: ${msg.text()}`);
  });

  await page.goto(`${core.adminUrl}/`);
  await completeFirstRunLogin(page, core, "clients-e2e-pass!");

  // Seed real profiles, synthetic test edge, controller secret/config, initial inventory, and network binding.
  await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/profiles`, { id: "work", name: "Work Profile" });
  await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/profiles`, { id: "kids", name: "Kids Profile" });
  const edge = await createSyntheticTestEdge(t, page, core, "Home Gateway");
  await apiJson(page, "PUT", `${core.adminUrl}/api/ui/v1/secrets/unifi-e2e-key`, { value: "synthetic-test-key" });
  const ctrl = await apiJson(page, "PUT", `${core.adminUrl}/api/ui/v1/unifi/controllers/${edge.id}`, {
    url: "https://192.0.2.1",
    api_key_secret: "unifi-e2e-key",
  });
  const generation = ctrl.generation;

  await edge.postInventory(
    buildClientsE2eInventory({
      readId: "r-e2e-1",
      generation,
      observedAt: edge.isoMicros(Date.now() - 4_000),
      laptopName: "Studio Laptop",
      laptopGroups: [],
    }),
  );

  // Bind Main Office LAN -> Default profile.
  const bindChange = {
    base: {},
    upsert: [{ edge: edge.id, generation, object: "net-lan", profile: "default", additional: false }],
  };
  await apiJson(page, "POST", `${core.adminUrl}/api/ui/v1/unifi/bindings`, bindChange);

  const initialStatus = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/unifi/status`);
  const expectedAssignmentId = initialStatus.edges.find((item) => item.edge === edge.id)?.assignment;
  assert.ok(expectedAssignmentId, "binding save must issue a UniFi assignment");

  const initialManifest = await waitUntil("initial UniFi assignment lease", async () => {
    const m = await edge.fetchManifest();
    return m?.assignment?.id === expectedAssignmentId ? m : null;
  });
  edge.sendHeartbeat({ have: { assignment: initialManifest.assignment } });
  await waitUntil("initial UniFi status active", async () => {
    const st = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/unifi/status`);
    const e = st.edges.find((item) => item.edge === edge.id);
    return e?.ready && e?.state === "active" && e?.applied === expectedAssignmentId ? e : null;
  });

  // Post synthetic DNS queries for Studio Laptop and Hallway AP plus an active temporary allow on Studio Laptop.
  const nowMs = Date.now() - 30_000;
  const configShort = initialManifest.config.slice(0, 16);
  const makeQuery = (seq, atMs, device, mac, qname, decision, extra = {}) => ({
    t: "q",
    ts: edge.isoMicros(atMs),
    boot: "boot-e2e-1",
    seq,
    listener: "lan-dns",
    proto: "udp",
    source_addr: "192.0.2.11",
    device,
    mac,
    network: "net-lan",
    profile: "default",
    selected: "network_profile",
    qname,
    qtype: "A",
    do: false,
    rcode: "NOERROR",
    decision,
    reason: null,
    answers: decision === "allow" ? ["192.0.2.50"] : ["0.0.0.0"],
    targets: [],
    truncated: false,
    cname: [],
    lookups: [],
    upstream: null,
    fw: null,
    us: { total: 20, filter: 4 },
    versions: { config: configShort, bundles: {} },
    ...extra,
  });
  await edge.postLogs([
    makeQuery(1, nowMs, "02:aa:bb:cc:00:11", "02:aa:bb:cc:00:11", "docs.example", "allow"),
    makeQuery(2, nowMs + 1000, "02:aa:bb:cc:00:11", "02:aa:bb:cc:00:11", "ads.example", "block"),
    makeQuery(3, nowMs + 2000, "02:aa:bb:cc:00:02", "02:aa:bb:cc:00:02", "ap-check.example", "allow", {
      source_addr: "192.0.2.2",
    }),
    {
      t: "allow",
      ts: edge.isoMicros(nowMs + 3000),
      boot: "boot-e2e-1",
      seq: 4,
      action: "created",
      allow_id: "a-e2e-1",
      source_addr: "192.0.2.11",
      device: "02:aa:bb:cc:00:11",
      profile: "default",
      kind: "dns",
      target: "ads.example",
      expires_at: edge.isoMicros(Date.now() + 3_600_000),
      via: "extension",
    },
  ]);

  await waitUntil("observed client logs and active temp allow", async () => {
    const devs = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/devices?per_edge=true&window=24h`);
    const allows = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/temp-allows?state=active`);
    return devs.items.some((d) => d.id === "c-laptop") && allows.items.some((a) => a.allow_id === "a-e2e-1");
  });

  // 1. Open /clients: verify Studio Laptop & Lab Tablet appear, Hallway AP is excluded, and named-only access is shown.
  await page.goto(`${core.adminUrl}/client-devices`);
  await page.getByRole("heading", { name: "Client Devices", level: 1 }).waitFor();
  const laptopRow = page.locator("main.workspace tbody tr", { hasText: "Studio Laptop" }).first();
  const tabletRow = page.locator("main.workspace tbody tr", { hasText: "Lab Tablet" }).first();
  await laptopRow.waitFor({ state: "visible" });
  await tabletRow.waitFor({ state: "visible" });
  assert.equal(
    await page.locator("main.workspace tbody tr", { hasText: "Hallway AP" }).count(),
    0,
    "Known UniFi AP must stay excluded from Client Devices",
  );
  await tabletRow.getByText(/Work Profile/).waitFor({ state: "visible" });

  // Open Lab Tablet to verify named-only access (ordinary DNS refused, named Work Profile permitted).
  await tabletRow.locator("a.row-link").click();
  const inspector = page.locator("aside.inspector");
  await inspector.waitFor({ state: "visible" });
  await inspector.getByText("Work Profile").first().waitFor({ state: "visible" });
  await inspector.getByRole("button", { name: "Close details" }).click();
  await inspector.waitFor({ state: "detached" });

  // 2. Open Studio Laptop: verify Overview, temporary access Queries link + confirmation Cancel/Confirm, Activity, and related links.
  await laptopRow.locator("a.row-link").click();
  await inspector.waitFor({ state: "visible" });
  await inspector.getByText("studio-laptop.lan").first().waitFor({ state: "visible" });
  await inspector.getByText("ads.example").first().waitFor({ state: "visible" });

  // Follow temporary allow -> Open in Queries, then return.
  await inspector.getByRole("link", { name: /Open in Queries/i }).first().click();
  await page.getByRole("heading", { name: "Queries", level: 1 }).waitFor();
  await page.getByText("ads.example").first().waitFor({ state: "visible" });
  await page.goBack();
  await inspector.waitFor({ state: "visible" });

  // Revoke confirmation: Cancel sends nothing; confirming sends revoke and edge ack removes active allow.
  await inspector.getByRole("button", { name: "Revoke" }).first().click();
  const dialog = page.getByRole("dialog");
  await dialog.waitFor({ state: "visible" });
  await dialog.getByText("ads.example").first().waitFor({ state: "visible" });
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await dialog.waitFor({ state: "hidden" });
  const stillActive = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/temp-allows?state=active`);
  const activeAfterCancel = stillActive.items.find((a) => a.allow_id === "a-e2e-1");
  assert.ok(activeAfterCancel, "temp allow must still be active after Cancel");
  assert.equal(activeAfterCancel.revoke_pending ?? false, false, "Cancel must not queue a revoke");

  await inspector.getByRole("button", { name: "Revoke" }).first().click();
  await dialog.waitFor({ state: "visible" });
  await dialog.getByRole("button", { name: "Revoke allow" }).click();
  await dialog.waitFor({ state: "hidden" });
  const revokeReqId = await waitUntil("revoke request in edge manifest", async () => {
    const m = await edge.fetchManifest();
    return m?.requests?.revoked_allows?.id ?? null;
  });
  edge.sendHeartbeat({ applied: { revoked_allows: revokeReqId } });
  await edge.postLogs([
    {
      t: "allow",
      ts: edge.isoMicros(Date.now()),
      boot: "boot-e2e-1",
      seq: 5,
      action: "revoked",
      allow_id: "a-e2e-1",
      source_addr: "192.0.2.11",
      device: "02:aa:bb:cc:00:11",
      profile: "default",
      kind: "dns",
      target: "ads.example",
      expires_at: edge.isoMicros(Date.now() + 3_600_000),
      via: "ui",
    },
  ]);
  await waitUntil("revoked allow removed from active list", async () => {
    const active = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/temp-allows?state=active`);
    return !active.items.some((a) => a.allow_id === "a-e2e-1");
  });

  // Follow Activity tab: verify the profiles used and queried domains from real Core.
  await inspector.getByRole("tab", { name: "Activity" }).click();
  await inspector.getByText("Profiles used").first().waitFor({ state: "visible" });
  await inspector.getByText("docs.example").first().waitFor({ state: "visible" });

  // Follow related links (Uplink AP and Network) from Overview and return to Studio Laptop.
  await inspector.getByRole("tab", { name: "Overview" }).click();
  await inspector.getByRole("link", { name: /Hallway AP/ }).first().click();
  await page.getByRole("heading", { name: "UniFi Devices", level: 1 }).waitFor();
  await inspector.getByText("Hallway AP").first().waitFor({ state: "visible" });
  await page.goBack();
  await inspector.waitFor({ state: "visible" });

  await inspector.getByRole("link", { name: /Main Office LAN/ }).first().click();
  await page.getByRole("heading", { name: "Networks", level: 1 }).waitFor();
  await inspector.getByText("Main Office LAN").first().waitFor({ state: "visible" });
  await page.goBack();
  await inspector.waitFor({ state: "visible" });

  // 3. Edit client alias, reload during pending write, verify controller readback then complete-read confirmation.
  await inspector.getByRole("tab", { name: "Settings" }).click();
  const aliasInput = inspector.getByLabel("Client name");
  await aliasInput.waitFor({ state: "visible" });
  await aliasInput.fill("Desk Laptop");
  await inspector.getByRole("button", { name: "Rename in UniFi" }).click();
  await inspector.getByText("Queued for gateway").first().waitFor({ state: "visible" });

  // Reload page while rename is still queued in Core.
  await page.reload();
  await inspector.waitFor({ state: "visible" });
  await inspector.getByText("Queued for gateway").first().waitFor({ state: "visible" });
  assert.equal(await inspector.getByLabel("Client name").inputValue(), "Desk Laptop");
  assert.equal(await inspector.getByLabel("Client name").isDisabled(), true);

  const renameWriteId = await waitUntil("rename write in Core", async () => {
    const ws = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/unifi/writes?edge=${encodeURIComponent(edge.id)}`);
    return ws.find((w) => "rename_client" in w.op)?.id ?? null;
  });

  // Step A: Edge reports targeted controller readback ONLY (no complete read yet).
  edge.sendHeartbeat({
    applied: {
      revoked_allows: revokeReqId,
      controller_writes: { [renameWriteId]: { state: "verified" } },
    },
  });
  await inspector.getByText("Read back on controller").first().waitFor({ state: "visible" });
  assert.equal(await inspector.getByLabel("Client name").isDisabled(), true);

  // Step B: Edge posts complete inventory read confirming Desk Laptop -> UI refreshes inventory & unlocks editor.
  await edge.postInventory(
    buildClientsE2eInventory({
      readId: "r-e2e-2",
      generation,
      observedAt: edge.isoMicros(Date.now() - 2_000),
      laptopName: "Desk Laptop",
      laptopGroups: [],
    }),
  );
  await page.locator("main.workspace tbody tr", { hasText: "Desk Laptop" }).first().waitFor({ state: "visible" });
  await page.waitForFunction(
    () => {
      const input = document.querySelector('aside.inspector input[aria-label="Client name"]');
      return Boolean(input && !input.hasAttribute("disabled"));
    },
    null,
    { timeout: 15_000 },
  );

  // 4. Edit profile assignment (Work Profile + additional Kids Profile), reload while pending,
  //    then verify readback -> controller confirmation (Awaiting gateway activation) -> gateway activation separately.
  await inspector.getByRole("combobox", { name: "Default profile" }).click();
  await page.getByRole("option", { name: "Work Profile" }).click();
  await inspector.getByRole("combobox", { name: "Additional profiles" }).click();
  await page.getByRole("option", { name: /Kids Profile/ }).waitFor();
  assert.equal(await page.getByRole("option", { name: /Work Profile/ }).count(), 0);
  await page.getByRole("option", { name: /Kids Profile/ }).click();
  await page.keyboard.press("Escape");
  await inspector.getByRole("button", { name: "Queue UniFi change" }).click();
  await inspector.getByText("Queued for gateway").first().waitFor({ state: "visible" });

  await page.reload();
  await inspector.waitFor({ state: "visible" });
  await inspector.getByText("Queued for gateway").first().waitFor({ state: "visible" });

  const profileWriteId = await waitUntil("profile write in Core", async () => {
    const ws = await apiJson(page, "GET", `${core.adminUrl}/api/ui/v1/unifi/writes?edge=${encodeURIComponent(edge.id)}`);
    return ws.find((w) => "set_profiles" in w.op)?.id ?? null;
  });

  // Step A: Edge reports controller readback without complete inventory read yet.
  edge.sendHeartbeat({
    applied: {
      revoked_allows: revokeReqId,
      controller_writes: {
        [renameWriteId]: { state: "verified" },
        [profileWriteId]: { state: "verified" },
      },
    },
  });
  await inspector.getByText("Read back on controller").first().waitFor({ state: "visible" });

  // Step B: Complete inventory read confirms Work + Kids on controller, while edge still runs the OLD assignment lease.
  await edge.postInventory(
    buildClientsE2eInventory({
      readId: "r-e2e-3",
      generation,
      observedAt: edge.isoMicros(Date.now()),
      laptopName: "Desk Laptop",
      laptopGroups: ["g-def-work", "g-allow-kids"],
    }),
  );
  const nextManifest = await waitUntil("updated UniFi assignment lease", async () => {
    const m = await edge.fetchManifest();
    return m?.assignment?.id && m.assignment.id !== initialManifest.assignment.id ? m : null;
  });
  await inspector.getByText("Awaiting gateway activation").first().waitFor({ state: "visible" });

  // Step C: Edge activates the new assignment lease -> UI updates from Awaiting gateway activation to Active on gateway.
  edge.sendHeartbeat({
    have: { assignment: nextManifest.assignment },
    applied: {
      revoked_allows: revokeReqId,
      controller_writes: {
        [renameWriteId]: { state: "verified" },
        [profileWriteId]: { state: "verified" },
      },
    },
  });
  await inspector.getByText("Active on gateway").first().waitFor({ state: "visible" });

  // A subsequent controller read can change the inventory with no open inspector or pending write.
  await inspector.getByRole("button", { name: "Close details" }).click();
  await inspector.waitFor({ state: "detached" });
  await edge.postInventory(
    buildClientsE2eInventory({
      readId: "r-e2e-4",
      generation,
      observedAt: edge.isoMicros(Date.now()),
      laptopName: "Office Laptop",
      laptopGroups: ["g-def-work", "g-allow-kids"],
    }),
  );
  // Report a dropped lease so Core publishes the heartbeat without the periodic storage delay.
  edge.sendHeartbeat({ have: {} });
  await page.getByRole("link", { name: "Office Laptop", exact: true }).waitFor({ timeout: 45_000 });

  const unexpectedErrors = errors.filter((e) => !/status of 401 \(/.test(e));
  assert.deepEqual(unexpectedErrors, [], `Unexpected console/page errors: ${JSON.stringify(unexpectedErrors)}`);
});

test("LAN CA rotation keeps the verified replacement available until acknowledged", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-root-");
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  page.setDefaultTimeout(10_000);
  await page.goto(core.adminUrl);
  await completeFirstRunLogin(page, core, "root-test-only");
  const readSettings = () => apiJson(page, "GET", core.adminUrl + "/api/ui/v1/settings");
  const before = await readSettings();
  await page.goto(core.adminUrl + "/lan-ca");
  await page.getByText(before.lanca.fingerprint, { exact: true }).waitFor();
  await page.getByLabel("Permitted zones", { exact: true }).fill("branch.test, home.arpa");
  await page.getByRole("button", { name: "Review zone rotation" }).click();
  await page.getByRole("button", { name: "Replace root" }).click();
  const reminder = page.getByText("Download the replacement root", { exact: true });
  await reminder.waitFor();
  const after = await readSettings();
  assert.notEqual(after.lanca.fingerprint, before.lanca.fingerprint);
  await page.getByText(after.lanca.fingerprint, { exact: true }).waitFor();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download PEM" }).click();
  const file = await download;
  const certificate = new crypto.X509Certificate(await readFile(await file.path()));
  const fingerprint = "SHA256:" + crypto.createHash("sha256").update(certificate.raw).digest("hex");
  assert.equal(fingerprint, after.lanca.fingerprint);
  assert.ok(await reminder.isVisible());
  await page.getByRole("button", { name: "Account menu" }).click();
  await page.getByRole("menuitem", { name: /Log out/i }).click();
  await page.getByRole("button", { name: "Stay on LAN CA" }).click();
  await page.getByRole("button", { name: "I have the root file" }).click();
  await reminder.waitFor({ state: "hidden" });
  await page.reload();
  await page.getByText(fingerprint, { exact: true }).waitFor();
  assert.equal(await page.getByLabel("Permitted zones", { exact: true }).inputValue(), "branch.test, home.arpa");
});

test("inactive assignments block profile deletion until removed after controller replacement", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-bindings-");
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  page.setDefaultTimeout(10_000);
  await page.goto(core.adminUrl);
  await completeFirstRunLogin(page, core, "cleanup-test-only");
  const api = (method, route, body) => apiJson(page, method, core.adminUrl + "/api/ui/v1" + route, body);
  await api("POST", "/profiles", { id: "extra", name: "Extra profile" });
  const edge = await createSyntheticTestEdge(t, page, core, "Cleanup Gateway");
  await api("PUT", "/secrets/controller-test", { value: "synthetic-test-key" });
  const controller = (url, pin_sha256) =>
    api("PUT", "/unifi/controllers/" + edge.id, { url, api_key_secret: "controller-test", pin_sha256 });
  const { generation } = await controller("https://192.0.2.1");
  await edge.postInventory(buildClientsE2eInventory({
    readId: "cleanup-1", generation, observedAt: edge.isoMicros(Date.now() - 1000), laptopName: "Laptop", laptopGroups: [],
  }));
  for (const profile of ["default", "extra"]) {
    const base = Object.fromEntries((await api("GET", "/unifi/bindings")).map((b) => [b.id, b.profile]));
    const binding = { edge: edge.id, generation, object: "net-lan", profile, additional: profile === "extra" };
    await api("POST", "/unifi/bindings", { base, upsert: [binding] });
  }
  const replacement = await controller("https://192.0.2.2", "b".repeat(64));
  assert.notEqual(replacement.generation, generation);
  assert.deepEqual(await api("GET", "/unifi/networks"), []);
  const profileUrl = core.adminUrl + "/profiles/extra/settings";
  await page.goto(profileUrl);
  const remove = page.getByRole("button", { name: "Delete profile", exact: true });
  await remove.click();
  const dialog = page.getByRole("dialog");
  await dialog.getByText("Assigned to networks", { exact: true }).waitFor();
  assert.ok(await dialog.getByRole("button", { name: "Delete profile" }).isDisabled());
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await page.goto(core.adminUrl + "/networks/" + encodeURIComponent(edge.id + ":net-lan") + "/settings");
  await page.getByRole("button", { name: "Remove assignments" }).click();
  await dialog.getByRole("button", { name: "Remove assignments" }).click();
  await page.getByText("Inactive network assignments removed").waitFor();
  assert.deepEqual(await api("GET", "/unifi/bindings"), []);
  await page.goto(profileUrl);
  await remove.click();
  const deleted = page.waitForResponse((r) => r.request().method() === "DELETE" && pathnameOf(r.url()) === "/api/ui/v1/profiles/extra");
  await dialog.getByRole("button", { name: "Delete profile" }).click();
  assert.ok((await deleted).ok());
  assert.equal((await api("GET", "/profiles")).items.some((profile) => profile.id === "extra"), false);
});

test("provider archive membership survives a replaced held update during alert review", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-files-");
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  page.setDefaultTimeout(10_000);
  await page.goto(core.adminUrl);
  await completeFirstRunLogin(page, core, "files-test-only");
  const api = (method, route, body) => apiJson(page, method, core.adminUrl + "/api/ui/v1" + route, body);
  const { caCertPem, keyPem, certPem } = await generateLoopbackTlsCert(core.dataDir, "archive");
  await api("POST", "/trust-stores", { id: "archive-ca", name: "Archive CA", pem: caCertPem, mozilla_roots: false });
  const makeArchive = async (prefix) => {
    const names = Array.from({ length: 50 }, (_, i) => prefix + i + ".example");
    await writeFile(path.join(core.dataDir, "test.txt"), names.join("\n") + "\n");
    return execFileSync("tar", ["-cf", "-", "-C", core.dataDir, "test.txt"]);
  };
  let archive = await makeArchive("initial");
  const server = https.createServer({ key: keyPem, cert: certPem }, (_req, res) => {
    res.writeHead(200, { "Content-Type": "application/x-tar", "Content-Length": archive.length });
    res.end(archive);
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  await api("POST", "/feed-providers", {
    id: "archive", name: "Local archive", module: "http", trust_store: "archive-ca",
    config: { url: "https://127.0.0.1:" + server.address().port + "/test.tar", archive: "tar" },
    files: [{ match: "*.txt", feed: { format: "plain", update_gates: { max_change_ratio: 0.1, min_change_allowance: 5, reject_drop_ratio: null } } }],
  });
  const listing = () => api("GET", "/feed-providers/archive/listing");
  const feed = await waitUntil("provider membership", async () => (await listing()).items.find((f) => f.file === "test.txt")?.feed);
  const status = () => api("GET", "/feeds/" + feed + "/status");
  const original = await waitUntil("initial feed", async () => {
    const current = await status();
    return !current.busy && current.latest_run?.status === "accepted" ? current.last_change : null;
  });
  await page.goto(core.adminUrl + "/feed-providers/archive/files");
  await page.getByRole("checkbox", { name: "Select test.txt" }).waitFor();
  async function replace(prefix, previous) {
    archive = await makeArchive(prefix);
    // A source edit checks the new URL immediately, without waiting for the previous URL's minimum interval.
    const provider = await api("GET", "/feed-providers/archive");
    provider.config.url = "https://127.0.0.1:" + server.address().port + "/" + prefix + ".tar";
    await api("PUT", "/feed-providers/archive", provider);
    return waitUntil("changed held content", async () => {
      const pending = (await status()).pending_update;
      return pending?.status === "held" && pending.blob && pending.blob !== previous ? pending : null;
    });
  }
  const first = await replace("changed");
  const alert = await waitUntil("held alert", async () =>
    (await api("GET", "/alerts?kind=feed_held&state=open")).items.find((a) => a.feed === feed));
  await page.goto(core.adminUrl + "/alerts/" + alert.id);
  await page.getByRole("button", { name: "Accept update", exact: true }).click();
  const newer = await replace("replacement", first.blob);
  const stale = await page.request.post(core.adminUrl + "/api/ui/v1/feeds/" + feed + "/runs/" + first.run + "/accept", {
    headers: { "X-Picket-UI": "1" }, data: { blob: first.blob },
  });
  assert.equal(stale.status(), 409);
  assert.equal((await status()).pending_update.blob, newer.blob);
  assert.equal((await status()).last_change, original);
  assert.equal((await listing()).items.find((f) => f.file === "test.txt")?.feed, feed);
});

test("dataset recovery takes precedence over stale gateway, controller, lookup and trial edits", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-recovery-conflicts-");
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  page.setDefaultTimeout(15_000);
  const base = core.adminUrl + "/api/ui/v1";
  const seed = (path, data) => apiJson(page, "POST", base + path, data);
  const button = (name, parent = page) => parent.getByRole("button", { name, exact: true });
  await page.goto(core.adminUrl);
  await completeFirstRunLogin(page, core, "test-recovery");
  await seed("/edges", { id: "gate", name: "Lab gateway", key: "SHA256:" + crypto.randomBytes(32).toString("base64").replace(/=+$/, "") });
  await apiJson(page, "PUT", base + "/secrets/probe-key", { value: "test-value" });
  await seed("/lookup-providers", {
    id: "probe", name: "Local probe", module: "http_json", category: "security",
    config: {
      self_test: { name: "probe.example", expect: "block", cron: "0 */6 * * *" },
      url: "https://127.0.0.1:1/lookup/{domain}",
      verdict: { path: "$.risk", block_if: ">= 7", clean_if: "< 7" },
    },
  });
  await seed("/profiles", { id: "probe", name: "Probe client" });
  await seed("/feeds", { id: "probe", name: "Sample feed", format: "adblock", category: "privacy" });

  // Simulate a tab holding the previous dataset ID. Core supplies the actual refusal.
  await page.route("**/api/ui/v1/**", (route) => {
    const req = route.request();
    return req.method() === "GET" ? route.continue()
      : route.continue({ headers: { ...req.headers(), "x-picket-dataset": "previous-dataset" } });
  });
  async function expectReload(trigger) {
    const refused = page.waitForResponse((r) => r.status() === 409);
    await trigger.click();
    assert.equal((await (await refused).json()).error.code, "dataset_replaced");
    await page.getByText("Core data replaced", { exact: true }).waitFor();
    await page.getByText(/Core's data was replaced by a recovery/).first().waitFor();
    assert.equal(await button("Save mine over it").count(), 0);
    assert.equal(await page.getByText("Provider is reloading", { exact: true }).count(), 0);
  }

  await page.goto(core.adminUrl + "/unifi-devices/gate/settings");
  await page.getByLabel("Gateway name", { exact: true }).fill("Another name");
  await expectReload(button("Apply Changes"));
  await page.reload();
  await page.getByLabel("Console URL", { exact: true }).fill("https://127.0.0.1:1");
  await pickChoice(page, "API key secret name", /probe-key/);
  await page.getByRole("textbox", { name: "Console certificate" }).fill("a".repeat(64));
  await expectReload(button("Save controller"));

  await page.goto(core.adminUrl + "/lookup-providers/probe");
  await expectReload(button("Test now"));
  await page.goto(core.adminUrl + "/feeds/probe");
  await button("Start trial").click();
  await pickChoice(page, "Profile", "Probe client");
  const start = button("Start trial", page.getByRole("dialog"));
  await start.click({ trial: true });
  let revisionReads = 0;
  page.on("request", (r) => {
    if (pathnameOf(r.url()).endsWith("/profiles/probe/resolved")) revisionReads++;
  });
  await expectReload(start);
  // Mutation settlement refreshes the profile once. A resource-conflict retry would refresh it again.
  assert.equal(revisionReads, 1);
});

test("provider files reject stale source writes across concurrent sessions and recover vanished files without losing formats", async (t) => {
  const { core, browser } = await startTestEnvironment(t, "live-core-source-bind-");
  const ctxA = await browser.newContext({ ignoreHTTPSErrors: true });
  const ctxB = await browser.newContext({ ignoreHTTPSErrors: true });
  t.after(async () => {
    await ctxA.close();
    await ctxB.close();
  });
  const pageA = await ctxA.newPage();
  const pageB = await ctxB.newPage();
  pageA.setDefaultTimeout(15_000);
  pageB.setDefaultTimeout(15_000);

  await pageA.goto(core.adminUrl);
  await completeFirstRunLogin(pageA, core, "source-bind-pass");
  await pageB.goto(core.adminUrl);
  await pageB.getByLabel("Password", { exact: true }).fill("source-bind-pass");
  await pageB.getByRole("button", { name: "Sign in", exact: true }).click();
  await pageB.getByRole("navigation", { name: "Main navigation" }).waitFor();

  const apiA = (method, route, body) => apiJson(pageA, method, core.adminUrl + "/api/ui/v1" + route, body);
  const apiB = (method, route, body) => apiJson(pageB, method, core.adminUrl + "/api/ui/v1" + route, body);

  const { caCertPem, keyPem, certPem } = await generateLoopbackTlsCert(core.dataDir, "srcbind");
  await apiA("POST", "/trust-stores", { id: "sb-ca", name: "SB CA", pem: caCertPem, mozilla_roots: false });

  async function makeTar(filesMap) {
    const dir = await mkdtemp(path.join(core.dataDir, "tar-"));
    try {
      const relPaths = [];
      for (const [rel, content] of Object.entries(filesMap)) {
        const full = path.join(dir, rel);
        await mkdir(path.dirname(full), { recursive: true });
        await writeFile(full, content, "utf8");
        relPaths.push(rel);
      }
      return execFileSync("tar", ["-cf", "-", "-C", dir, ...relPaths]);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  const routes = new Map();
  routes.set("/s1.tar", await makeTar({ "only-s1.txt": "||s1.example^\n", "common.txt": "||s1-common.example^\n" }));
  routes.set("/s2.tar", await makeTar({ "only-s2.txt": "||s2.example^\n", "common.txt": "0.0.0.0 s2-common.example\n" }));
  routes.set("/ghost.tar", await makeTar({ "dir/keep.txt": "bare1.example\n" }));

  const server = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
    const buf = routes.get(pathnameOf(new URL(req.url || "/", "https://127.0.0.1").toString()));
    if (!buf) {
      res.writeHead(404);
      res.end();
      return;
    }
    res.writeHead(200, { "Content-Type": "application/x-tar", "Content-Length": buf.length });
    res.end(buf);
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  const origin = "https://127.0.0.1:" + server.address().port;

  // 1. Same-session Settings source switch clears Files selection and blocks wrong-source writes.
  await apiA("POST", "/feed-providers", {
    id: "src-bind",
    name: "Source Bind",
    module: "http",
    trust_store: "sb-ca",
    config: { url: origin + "/s1.tar", archive: "tar" },
    files: [],
  });
  await waitUntil("s1 listed", async () =>
    (await apiA("GET", "/feed-providers/src-bind/listing")).items.some((i) => i.file === "only-s1.txt"));

  await pageA.goto(core.adminUrl + "/feed-providers/src-bind/files");
  await pageA.getByRole("checkbox", { name: "Select only-s1.txt" }).waitFor();
  await pageA.getByRole("checkbox", { name: "Select only-s1.txt" }).click();

  await pageA.getByRole("tab", { name: "Settings" }).click();
  await pageA.getByLabel("Download URL", { exact: true }).fill(origin + "/s2.tar");
  await pageA.getByRole("button", { name: "Apply Changes", exact: true }).click();
  await pageA.getByText("Provider saved").waitFor();
  await waitUntil("s2 listed and settled", async () => {
    const [st, l] = await Promise.all([
      apiA("GET", "/feed-providers/src-bind/status"),
      apiA("GET", "/feed-providers/src-bind/listing"),
    ]);
    return !st.checking && l.items.some((i) => i.file === "only-s2.txt");
  });

  await pageA.getByRole("tab", { name: "Files" }).click();
  await pageA.getByRole("checkbox", { name: "Select only-s2.txt" }).waitFor();
  assert.equal(await pageA.getByRole("group", { name: "Selected files" }).count(), 0);
  assert.deepEqual((await apiB("GET", "/feed-providers/src-bind")).exclude, []);

  // 2. Concurrent second-session source switch (with identical path `common.txt`):
  //    real Core rejects pageA's stale POST /files/apply with 409 source_changed, leaves Source 2
  //    untouched, refreshes pageA to s2.tar, and allows a fresh apply afterward.
  await apiA("POST", "/feed-providers", {
    id: "src-race",
    name: "Source Race",
    module: "http",
    trust_store: "sb-ca",
    config: { url: origin + "/s1.tar", archive: "tar" },
    files: [],
  });
  await waitUntil("src-race s1 listed and settled", async () => {
    const [st, l] = await Promise.all([
      apiA("GET", "/feed-providers/src-race/status"),
      apiA("GET", "/feed-providers/src-race/listing"),
    ]);
    return !st.checking && l.items.some((i) => i.file === "only-s1.txt");
  });

  await pageA.goto(core.adminUrl + "/feed-providers/src-race/files");
  await pageA.getByRole("checkbox", { name: "Select common.txt" }).waitFor();
  await pageA.getByRole("checkbox", { name: "Select common.txt" }).click();

  // A live event makes page A read the provider again. It must not see the new source before its stale request.
  const providerReads = /\/api\/ui\/v1\/feed-providers[/?]/;
  let release;
  const refused = new Promise((resolve) => (release = resolve));
  await pageA.route(providerReads, async (route) => {
    if (route.request().method() === "GET") await refused;
    await route.continue();
  });
  const storedRace = (await apiB("GET", "/feed-providers/src-race/resolved")).stored;
  await apiB("PUT", "/feed-providers/src-race", {
    ...storedRace,
    config: { ...storedRace.config, url: origin + "/s2.tar" },
  });
  await waitUntil("src-race s2 listed and settled", async () => {
    const [st, l] = await Promise.all([
      apiB("GET", "/feed-providers/src-race/status"),
      apiB("GET", "/feed-providers/src-race/listing"),
    ]);
    return !st.checking && l.items.some((i) => i.file === "only-s2.txt");
  });

  const staleRespPromise = pageA.waitForResponse(
    (r) => r.request().method() === "POST" && pathnameOf(r.url()) === "/api/ui/v1/feed-providers/src-race/files/apply",
  );
  await pageA.getByRole("button", { name: "Ignore", exact: true }).click();
  const staleResp = await staleRespPromise;
  assert.equal(staleResp.status(), 409);
  assert.equal((await staleResp.json()).error.code, "source_changed");
  release();

  await pageA.getByText("Provider source changed", { exact: true }).waitFor();
  await pageA.getByRole("checkbox", { name: "Select only-s2.txt" }).waitFor();
  assert.equal(await pageA.getByRole("group", { name: "Selected files" }).count(), 0);

  await pageA.unroute(providerReads);
  const persistedAfterConflict = await apiB("GET", "/feed-providers/src-race");
  assert.deepEqual(persistedAfterConflict.exclude, []);
  assert.deepEqual(persistedAfterConflict.files, []);

  // Re-selecting on refreshed Source 2 succeeds and persists cleanly.
  await pageA.getByRole("checkbox", { name: "Select only-s2.txt" }).click();
  const freshRespPromise = pageA.waitForResponse(
    (r) => r.request().method() === "POST" && pathnameOf(r.url()) === "/api/ui/v1/feed-providers/src-race/files/apply",
  );
  await pageA.getByRole("button", { name: "Ignore", exact: true }).click();
  assert.equal((await freshRespPromise).status(), 200);
  assert.deepEqual((await apiB("GET", "/feed-providers/src-race")).exclude, ["only-s2.txt"]);

  // 3. Vanished file during dirty manual-format selection hits real Core 422 unknown_file, flags the
  //    removed file for individual removal without losing dir/keep.txt's manual format, and persists on retry.
  await apiA("POST", "/feed-providers", {
    id: "ghost-bind",
    name: "Ghost Bind",
    module: "http",
    trust_store: "sb-ca",
    config: { url: origin + "/ghost.tar", archive: "tar" },
    files: [],
  });
  await waitUntil("ghost listed", async () =>
    (await apiA("GET", "/feed-providers/ghost-bind/listing")).items.some((i) => i.file === "dir/keep.txt"));

  // Inject one prior member on listing reads until right before Apply so the user selects both and
  // sets manual formats before it vanishes; Apply and every refresh afterward hit real Core directly.
  let serveVanished = true;
  const injectVanishedWhileOpen = async (route) => {
    if (!serveVanished) {
      await route.continue();
      return;
    }
    const resp = await route.fetch();
    const body = await resp.json();
    body.items = [
      ...body.items,
      {
        file: "dir/vanish.txt",
        selected: false,
        excluded: false,
        excluded_by: [],
        feed: null,
        no_feed: null,
        detected_format: null,
        detect_outcome: null,
        detect_candidates: [],
        previews: [],
        confirmed_format: null,
      },
    ];
    if (body.listing) body.listing = { ...body.listing, files: body.items.length };
    await route.fulfill({ response: resp, json: body });
  };
  await pageA.route("**/api/ui/v1/feed-providers/ghost-bind/listing*", injectVanishedWhileOpen);

  await pageA.goto(core.adminUrl + "/feed-providers/ghost-bind/files");
  await pageA.getByRole("checkbox", { name: "Select dir/vanish.txt" }).waitFor();
  await pageA.getByRole("checkbox", { name: "Select dir/keep.txt" }).click();
  await pageA.getByRole("checkbox", { name: "Select dir/vanish.txt" }).click();
  await pageA.getByRole("button", { name: "Add as feeds", exact: true }).click();
  await pickChoice(pageA, "Format for dir/keep.txt", "Adblock");
  await pickChoice(pageA, "Format for dir/vanish.txt", "Hosts");

  // Stop injecting the vanished member; applying hits real Core's 422 unknown_file, refreshes listing, and flags dir/vanish.txt.
  serveVanished = false;
  await pageA.unroute("**/api/ui/v1/feed-providers/ghost-bind/listing*", injectVanishedWhileOpen);
  const unknownRespPromise = pageA.waitForResponse(
    (r) => r.request().method() === "POST" && pathnameOf(r.url()) === "/api/ui/v1/feed-providers/ghost-bind/files/apply",
  );
  await pageA.getByRole("button", { name: "Add 2 feeds", exact: true }).click();
  const unknownResp = await unknownRespPromise;
  assert.equal(unknownResp.status(), 422);
  assert.equal((await unknownResp.json()).error.issues[0].code, "unknown_file");

  await pageA.getByText("Not in listing", { exact: true }).waitFor();
  await pageA.getByRole("button", { name: "Unselect dir/vanish.txt" }).click();

  await pageA.getByRole("dialog", { name: "Add 1 feed" }).waitFor();
  assert.match(await pageA.getByRole("combobox", { name: "Format for dir/keep.txt" }).innerText(), /Adblock/);

  const applyOkPromise = pageA.waitForResponse(
    (r) => r.request().method() === "POST" && pathnameOf(r.url()) === "/api/ui/v1/feed-providers/ghost-bind/files/apply",
  );
  await pageA.getByRole("button", { name: "Add 1 feed", exact: true }).click();
  assert.equal((await applyOkPromise).status(), 200);

  const feedsAfter = (await apiB("GET", "/feeds")).items.filter((f) => f.provider === "ghost-bind");
  assert.equal(feedsAfter.length, 1);
  assert.equal(feedsAfter[0].file, "dir/keep.txt");
  assert.equal(feedsAfter[0].format, "adblock");
  await pageA.unrouteAll({ behavior: "ignoreErrors" });
});

test("uploads a plugin, uses, replaces and removes it, and uploads it again in a browser against real picket-core", async (t) => {
  const program = await readFile(PLUGIN_BIN);
  const { core, browser } = await startTestEnvironment(t, "live-core-plugins-");
  // The test program takes its module and version from the end of its file.
  const fileOf = async (version) => {
    const file = path.join(core.dataDir, "..", `${path.basename(core.dataDir)}-example-${version}`);
    await writeFile(file, Buffer.concat([program, Buffer.from(`\nplugin example_list ${version}`)]));
    t.after(() => rm(file, { force: true }));
    return file;
  };
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  page.setDefaultTimeout(20_000);
  await page.goto(core.adminUrl);
  const password = "plugins-test-only";
  await completeFirstRunLogin(page, core, password);
  const api = (method, route, body) => apiJson(page, method, core.adminUrl + "/api/ui/v1" + route, body);
  const { caCertPem, keyPem, certPem } = await generateLoopbackTlsCert(core.dataDir, "plugin-list");
  const server = https.createServer({ key: keyPem, cert: certPem }, (_req, res) => res.end("one.example\n"));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  await api("POST", "/trust-stores", { id: "list-ca", name: "List CA", pem: caCertPem, mozilla_roots: false });

  async function upload(version) {
    await page.goto(core.adminUrl + "/plugins/new");
    const panel = page.getByRole("dialog", { name: "Upload plugin" });
    await panel.getByLabel("Plugin file").setInputFiles(await fileOf(version));
    await panel.getByRole("button", { name: "Upload", exact: true }).click();
    await panel.getByText("Check before you install").waitFor();
    const summary = await panel.innerText();
    await panel.getByRole("button", { name: "Install", exact: true }).click();
    await page.waitForURL(/\/plugins\/example_list/);
    return summary;
  }
  assert.match(await upload("1.0.0"), /1\.0\.0/);
  // Its module is there for a new provider, with a form of its own.
  await page.goto(core.adminUrl + "/feed-providers/new");
  const create = page.getByRole("dialog", { name: "New feed provider" });
  await create.getByRole("textbox", { name: "Name", exact: true }).fill("Listed");
  await create.getByRole("combobox", { name: "Module" }).click();
  await page.getByRole("option", { name: "Example list · plugin" }).click();
  await create.getByRole("textbox", { name: /^URL/ }).fill("ftp://127.0.0.1/list");
  const submit = create.getByRole("button", { name: /^(Create|Add)/ });
  await submit.click();
  await create.getByText(/https/).first().waitFor();
  assert.deepEqual((await api("GET", "/feed-providers")).items.filter((p) => p.module === "example_list"), []);
  await create.getByRole("textbox", { name: /^URL/ }).fill(`https://127.0.0.1:${server.address().port}/list`);
  await submit.click();
  const provider = await waitUntil("the provider", async () =>
    (await api("GET", "/feed-providers")).items.find((p) => p.module === "example_list"));
  await api("PUT", `/feed-providers/${provider.id}`, {
    ...provider, trust_store: "list-ca", files: [{ match: "domains.txt", feed: { format: "plain" } }],
  });
  const first = await waitUntil("the first check", async () => {
    const all = (await api("GET", `/feed-providers/${provider.id}/checks`)).items;
    return all[0]?.ok ? all : null;
  });
  assert.ok(first.length > 0);

  const replaced = await upload("2.0.0");
  assert.match(replaced, /Version 1\.0\.0/);
  assert.match(replaced, /Listed/);
  assert.equal((await api("GET", "/plugins")).items[0].version, "2.0.0");

  await page.getByRole("button", { name: "Switch off", exact: true }).click();
  const off = page.getByRole("dialog", { name: "Switch Example list off?" });
  assert.match(await off.innerText(), /Listed/);
  await off.getByRole("button", { name: "Switch off", exact: true }).click();
  await page.getByText("This plugin is switched off").waitFor();
  assert.match((await api("GET", `/feed-providers/${provider.id}/status`)).waiting, /is switched off/);
  await page.getByRole("button", { name: "Switch on", exact: true }).click();
  const on = page.getByRole("dialog", { name: "Switch Example list on?" });
  await on.getByRole("button", { name: "Switch on", exact: true }).click();
  await on.waitFor({ state: "hidden" });
  assert.equal((await api("GET", `/feed-providers/${provider.id}/status`)).waiting, null);

  await page.getByRole("tab", { name: "Settings" }).click();
  await page.getByRole("button", { name: "Remove plugin" }).click();
  const removal = page.getByRole("dialog", { name: "Remove Example list?" });
  assert.match(await removal.innerText(), /Listed/);
  await removal.getByRole("button", { name: "Remove", exact: true }).click();
  await removal.waitFor({ state: "hidden" });
  await page.goto(`${core.adminUrl}/feed-providers/${provider.id}`);
  await page.getByText("Waiting for its plugin").first().waitFor();
  await page.getByRole("link", { name: "Open plugin" }).first().click();
  await page.waitForURL(/\/plugins\/example_list/);
  await upload("2.0.0");
  assert.equal((await api("GET", `/feed-providers/${provider.id}/status`)).waiting, null);
});

describe("embedded live core", { concurrency: 3 }, () => {
  for (const [name, run] of tests) nodeTest(name, run);
});
