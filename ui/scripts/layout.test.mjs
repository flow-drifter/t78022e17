// Browser layout, CSP, demo isolation, route parity, live Core HTTP/WS integration, navigation,
// theme, responsive, keyboard, touch, and overlay checks against both the embedded live build
// (ui/dist) and the standalone demo build (ui/dist-demo) served with Core's Content-Security-Policy.
import assert from "node:assert/strict";
import { readdir, readFile, rm, stat } from "node:fs/promises";
import path from "node:path";
import { after, before, test } from "node:test";
import { chromium } from "playwright-core";
import { build, preview } from "vite";
import { coreExtensionPage, parseEdgeUrl } from "../../browser-extension/src/shared/settings.ts";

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

const ALL_PAGES = [
  ["overview", "Overview"],
  ["queries", "Queries"],
  ["alerts", "Alerts"],
  ["clients", "Client Devices"],
  ["unifi", "UniFi Devices"],
  ["networks", "Networks"],
  ["profiles", "Profiles"],
  ["feeds", "Feeds"],
  ["bundles", "Bundles"],
  ["providers", "Feed providers"],
  ["lookups", "Lookup providers"],
  ["browser", "Browser integration"],
  ["ids", "IDS integration"],
  ["upstreams", "Upstreams"],
  ["groups", "Upstream groups"],
  ["zones", "Forward zones"],
  ["stores", "Trust stores"],
  ["ca", "LAN CA"],
  ["health", "System status"],
  ["diagnostics", "Diagnostics"],
  ["settings", "Settings"],
  ["admin", "Administration"],
  ["backup", "Backup and recovery"],
  ["proxies", "Proxies"],
  ["secrets", "Secrets"],
  ["queues", "SQS queues"],
];

let liveServer;
let demoServer;
let liveURL;
let demoURL;
let browser;
const distDemo = path.resolve("dist-demo");

before(async () => {
  const source = await readFile("../apps/picket-core/src/web/protect.rs", "utf8");
  const policy = source.match(/pub const CSP: &str = "([^"]+)"/)?.[1];
  assert.ok(policy, "Core CSP unavailable");

  liveServer = await preview({
    preview: { host: "127.0.0.1", port: 0, headers: { "Content-Security-Policy": policy } },
  });
  liveURL = liveServer.resolvedUrls.local[0].replace(/\/$/, "");

  await build({ mode: "demo", logLevel: "silent" });
  demoServer = await preview({
    mode: "demo",
    preview: { host: "127.0.0.1", port: 0, headers: { "Content-Security-Policy": policy } },
  });
  demoURL = demoServer.resolvedUrls.local[0];

  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  await liveServer?.close();
  await demoServer?.close();
  await rm(distDemo, { recursive: true, force: true });
});

function attachDemoErrorListeners(page) {
  const errors = [];
  page.on("pageerror", (error) => errors.push(`pageerror: ${error.message}`));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(`console: ${message.text()}`);
  });
  page.on("request", (request) => {
    if (["fetch", "xhr"].includes(request.resourceType())) errors.push(`unexpected request: ${request.url()}`);
  });
  page.on("websocket", (socket) => errors.push(`unexpected websocket: ${socket.url()}`));
  return errors;
}

/** Visible enabled interactive controls that do not show a pointer cursor. */
function controlsWithoutPointer(page, scope = "body") {
  return page.evaluate((sel) => {
    const clickable =
      'a[href], button, summary, select, input:is([type="checkbox"], [type="radio"], [type="file"], [type="button"], [type="submit"], [type="reset"]), ' +
      '[role="button"], [role="tab"], [role="radio"], [role="checkbox"], [role="switch"], [role="option"], [role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"]';
    const isDisabled = (el) =>
      el.matches(':disabled, [aria-disabled="true"], [data-disabled], [aria-hidden="true"]') ||
      el.closest('[inert], [aria-hidden="true"]');
    return [...document.querySelector(sel).querySelectorAll(clickable)]
      .filter((el) => !isDisabled(el) && el.checkVisibility({ checkOpacity: true }) && getComputedStyle(el).pointerEvents !== "none")
      .filter((el) => getComputedStyle(el).cursor !== "pointer")
      .map((el) => `<${el.localName}> ${(el.getAttribute("aria-label") ?? el.textContent).trim().slice(0, 40)}`);
  }, scope);
}

/**
 * Checks container bounds, clipped controls outside independent horizontal scroll boxes, and
 * table-cell control containment (catching overflows hidden by `.console { overflow: hidden }`).
 */
async function layoutBoundsViolations(page) {
  // Wait two animation frames so ResizeObserver-driven responsive column folding settles before measuring.
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  return page.evaluate(() => {
    const issues = [];
    const vw = window.innerWidth;
    if (document.documentElement.scrollWidth > vw + 1) {
      issues.push(`document scrollWidth ${document.documentElement.scrollWidth} > ${vw}`);
    }
    for (const sel of ["header.top", "main.workspace", "aside.inspector", ".grid-scroll"]) {
      for (const el of document.querySelectorAll(sel)) {
        if (!el.checkVisibility({ checkOpacity: true })) continue;
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        if (r.left < -1 || r.right > vw + 1) {
          issues.push(`${sel} extends outside viewport [${r.left.toFixed(1)}, ${r.right.toFixed(1)}] vs 0..${vw}`);
        }
      }
    }
    // Check visible controls outside horizontally scrollable containers stay within viewport, and
    // interactive controls, status badges, and timestamps inside table cells stay within their cell.
    const controls = document.querySelectorAll(
      "header.top button, header.top a, main.workspace button, .grid-scroll td a, .grid-scroll td .state, .grid-scroll td time, aside.inspector button, aside.inspector input, aside.inspector select",
    );
    for (const el of controls) {
      if (!el.checkVisibility({ checkOpacity: true })) continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      if (el.closest(".grid-scroll")) {
        const td = el.closest("td, th");
        if (td) {
          const cell = td.getBoundingClientRect();
          if (r.left < cell.left - 1 || r.right > cell.right + 1) {
            issues.push(`table control clipped by cell: ${(el.getAttribute("aria-label") ?? el.textContent).trim().slice(0, 30)}`);
          }
        }
        continue;
      }
      if (r.left < -1 || r.right > vw + 1) {
        issues.push(
          `control extends outside viewport: ${(el.getAttribute("aria-label") ?? el.textContent).trim().slice(0, 30)} (${r.left.toFixed(1)}..${r.right.toFixed(1)} vs ${vw})`,
        );
      }
    }
    return issues;
  });
}

/** Samples layout coordinates across requestAnimationFrame while `action` runs. */
async function stableBackground(page, action) {
  const finish = await page.evaluateHandle(() => {
    const elements = [...document.querySelectorAll("header.top, nav.sidebar, main.workspace")];
    const measure = () => [
      window.scrollY,
      ...elements.flatMap((el) => {
        const { left, right, top } = el.getBoundingClientRect();
        return [left, right, top];
      }),
    ];
    const start = measure();
    let worst = 0;
    let frame;
    function sample() {
      measure().forEach((value, i) => {
        worst = Math.max(worst, Math.abs(value - start[i]));
      });
      frame = requestAnimationFrame(sample);
    }
    sample();
    return () => {
      cancelAnimationFrame(frame);
      return worst;
    };
  });
  await action();
  await page.waitForTimeout(250);
  const shift = await finish.evaluate((stop) => stop());
  await finish.dispose();
  assert.ok(shift <= 0.5, `Background shifted by ${shift}px`);
}

/** Installs realistic Core HTTP & WebSocket handlers on a Playwright page for testing live ui/dist. */
async function installLiveCoreStub(page, { startSignedIn = false, edgeDns = { name: "dns.home.arpa" } } = {}) {
  const state = {
    signedIn: startSignedIn,
    savedTheme: null,
    idle: "1h",
    settingsVersion: "v1",
    failDiagnostics: false,
    sockets: [],
    requests: [],
    putDatasetHeaders: [],
    alerts: [
      {
        id: 1,
        kind: "edge_offline",
        dedupe_key: "edge_offline:gw-1",
        type: "operational",
        severity: "critical",
        area: "health",
        state: "open",
        resolved_by_hand: false,
        title: "Workshop gateway offline",
        details: { edge: "gw-1" },
        edge: "gw-1",
        bundle: null,
        feed: null,
        feed_provider: null,
        first_seen: "2026-11-24T01:00:00Z",
        last_seen: "2026-11-24T02:00:00Z",
        count: 1,
      },
    ],
  };

  await page.routeWebSocket("**/api/ui/v1/events", (ws) => {
    state.sockets.push(ws);
    ws.send(JSON.stringify({ type: "hello", dataset: "d-layout-1", version: "0.2.0" }));
  });

  await page.route("**/api/ui/v1/**", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const apiPath = url.pathname.slice("/api/ui/v1".length);
    state.requests.push(`${req.method()} ${apiPath}`);
    const json = (status, body) =>
      route.fulfill({
        status,
        headers: { "content-type": "application/json" },
        body: status === 204 ? "" : JSON.stringify(body),
      });

    if (apiPath === "/session" && req.method() === "POST") {
      state.signedIn = true;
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
      state.signedIn = false;
      return json(204, undefined);
    }
    if (!state.signedIn) {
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
        theme: state.savedTheme,
      });
    }
    if (apiPath === "/account/preferences" && req.method() === "PUT") {
      const body = req.postDataJSON();
      state.savedTheme = body.theme ?? null;
      return json(200, {
        user: "admin",
        provider: "local",
        initial_password: false,
        password_changed_at: "2026-11-24T01:00:00Z",
        theme: state.savedTheme,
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
        services: { downloads: "", root: "", downloads_http: null, metrics: null, edge_api: null },
      });
    }
    if (apiPath === "/settings" && req.method() === "PUT") {
      state.putDatasetHeaders.push(req.headers()["x-picket-dataset"] ?? null);
      const body = req.postDataJSON();
      if (body?.web?.session_idle === "800m") {
        return json(422, {
          error: {
            code: "invalid",
            message: "invalid settings",
            issues: [
              {
                severity: "error",
                entity: "settings",
                id: "web.session_lifetime",
                code: "bad_setting",
                message: "must be at least web.session_idle",
              },
            ],
          },
        });
      }
      if (body?.web?.session_idle) state.idle = body.web.session_idle;
      state.settingsVersion = "v2";
    }
    if (apiPath === "/settings" && (req.method() === "GET" || req.method() === "PUT")) {
      return json(200, {
        version: state.settingsVersion,
        stored: state.idle === "1h" ? [] : ["web.session_idle"],
        release_keys: ["RWLayoutKey1"],
        settings: {
          web: { port: 8443, tls: "managed", session_idle: state.idle, session_lifetime: "12h", names: ["picket.home.arpa"] },
          downloads: { port: 8444 },
          edge_api: { port: 7443 },
          edge_dns: edgeDns,
          retention: { short_term: "3d", long_term: "60d", raw_downloads_previous: 2 },
          feeds: { max_download_mib: 256, max_per_provider: 50 },
          dnssec: { audit: { enabled: true }, group: "cloudflare", dedupe_window: "1d", max_per_minute: 120 },
          crosscheck: { enabled: false, group: null, dedupe_window: "1d", max_per_minute: 60, negative: true, sinkhole: true },
          resolver: "system",
          metrics: { enabled: false, port: 9464, bind: null },
        },
        lanca: { zones: ["home.arpa"], fingerprint: "SHA256:layout", pem: "", clock_synced: true, listeners: [] },
      });
    }
    if (apiPath === "/alerts" && req.method() === "GET") {
      return json(200, { items: state.alerts, next_cursor: null });
    }
    if (apiPath === "/alerts/counts" && req.method() === "GET") {
      const stateParam = url.searchParams.get("state");
      const matching = stateParam ? state.alerts.filter((a) => a.state === stateParam) : state.alerts;
      return json(200, {
        total: matching.length,
        by_severity: {
          critical: matching.filter((a) => a.severity === "critical").length,
          warning: matching.filter((a) => a.severity === "warning").length,
          info: matching.filter((a) => a.severity === "info").length,
        },
        by_area: {
          traffic: matching.filter((a) => a.area === "traffic").length,
          lists: matching.filter((a) => a.area === "lists").length,
          health: matching.filter((a) => a.area === "health").length,
        },
        by_kind: {},
      });
    }
    if (apiPath === "/alert-kinds" && req.method() === "GET") {
      return json(200, [
        {
          kind: "edge_offline",
          title: "Gateway offline",
          description: "A gateway has stopped sending heartbeats.",
          area: "health",
          from_query_records: false,
          keeps_evidence: false,
          resolves: { how: "condition", condition: null, when: null },
          boundary: null,
          delay: {
            applicable: false,
            default_s: null,
            effective_s: null,
            overridden: false,
            min_s: null,
            max_s: null,
            measures: null,
          },
        },
      ]);
    }
    if (apiPath.startsWith("/alerts/") && req.method() === "GET") {
      const id = Number(apiPath.slice("/alerts/".length));
      const found = state.alerts.find((a) => a.id === id);
      if (!found) return json(404, { error: { code: "not_found", message: "alert not found" } });
      return json(200, {
        alert: found,
        device_id: null,
        device_context: null,
        history: [
          {
            at: "2026-11-24T01:00:00Z",
            change: "raised",
            detail: found.details ?? null,
          },
        ],
        history_dropped: 0,
      });
    }
    if (apiPath === "/coverage" && req.method() === "GET") {
      return json(200, {
        query_logs: { retained_from: null, retention_s: 604800, sample_s: null },
        dnssec_results: { retained_from: null, retention_s: 604800, sample_s: null },
        metrics: { retained_from: null, retention_s: 2592000, sample_s: 300 },
        alerts: { retained_from: null, retention_s: null, sample_s: null },
      });
    }
    if (apiPath === "/logs" && req.method() === "GET") {
      return json(200, { items: [], next_cursor: null });
    }
    if (apiPath === "/logs/totals" && req.method() === "GET") {
      return json(200, {
        total: 0,
        by_decision: { allow: 0, block: 0, rewrite: 0, refused: 0, servfail: 0 },
        complete: true,
        from: url.searchParams.get("from") ?? "2026-11-23T01:00:00Z",
        to: url.searchParams.get("to") ?? "2026-11-24T01:00:00Z",
        over_time: [],
        step_s: 300,
        most: { names: [], blocked_names: [], devices: [], profiles: [] },
      });
    }
    if (apiPath === "/unifi/known-devices" && req.method() === "GET") {
      return json(200, []);
    }
    if (apiPath === "/allow-grants" && req.method() === "GET") {
      return json(200, { items: [], next_cursor: null });
    }
    if (apiPath === "/edges" && req.method() === "GET") {
      return json(200, {
        items: [
          {
            id: "gw-1",
            name: "Workshop Gateway",
            status: {
              online: true,
              last_seen: "2026-11-24T02:00:00Z",
              version: "0.2.0",
              config_version: 2,
              conditions: [],
              bundles: [],
            },
          },
        ],
      });
    }
    if (apiPath === "/edges/gw-1/status" && req.method() === "GET") {
      return json(200, {
        id: "gw-1",
        online: true,
        last_seen: "2026-11-24T02:00:00Z",
        version: "0.2.0",
        config_version: 2,
        conditions: [],
        bundles: [],
      });
    }
    if (apiPath === "/edges/gw-1/resolved" && req.method() === "GET") {
      return json(200, {
        stored: { id: "gw-1", name: "Workshop Gateway", key: "SHA256:test" },
        effective: { id: "gw-1", name: "Workshop Gateway", key: "SHA256:test", auto_update: true, firewall: { ack_wait_ms: 20 } },
        inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
        revision: "rev-gw-1",
      });
    }
    if (
      (apiPath === "/edges/pending" ||
        apiPath === "/temp-allows" ||
        apiPath === "/allow-grants") &&
      req.method() === "GET"
    ) {
      return json(200, { items: [], next_cursor: null });
    }
    if (
      (apiPath === "/unifi/devices" ||
        apiPath === "/unifi/networks" ||
        apiPath === "/unifi/clients" ||
        apiPath === "/unifi/bindings" ||
        apiPath === "/unifi/network-policies" ||
        apiPath === "/unifi/profile-usage" ||
        apiPath === "/unifi/controllers" ||
        apiPath === "/unifi/writes") &&
      req.method() === "GET"
    ) {
      return json(200, []);
    }
    if (apiPath === "/unifi/status" && req.method() === "GET") {
      return json(200, { edges: [] });
    }
    if (apiPath === "/bundles" && req.method() === "GET") {
      return json(200, {
        items: [{ id: "core-block", name: "Core Blocklist", purpose: "block", suricata_rules: false, feeds: [] }],
        next_cursor: null,
      });
    }
    if (apiPath === "/bundle-status" && req.method() === "GET") {
      return json(200, [
        {
          bundle: "core-block",
          purpose: "block",
          status: "ok",
          building: false,
          attempt: 1,
          head: "abcdef0123456789abcdef0123456789",
          built_at: "2026-11-24T02:00:00Z",
          behind_feeds: [],
          open_alerts: 0,
          previous: "version",
          compiled_totals: {
            dns_keys: 1200,
            hot_keys: 1200,
            cold_keys: 0,
            wildcard_patterns: 0,
            regex_patterns: 0,
            rich_rules: 0,
            ip_runs: 0,
            browser_rules: 0,
            suricata_signatures: 0,
          },
        },
      ]);
    }
    if (apiPath === "/bundles/core-block/status" && req.method() === "GET") {
      return json(200, {
        bundle: "core-block",
        purpose: "block",
        status: "ok",
        building: false,
        attempt: 1,
        head: "abcdef0123456789abcdef0123456789",
        built_at: "2026-11-24T02:00:00Z",
        behind_feeds: [],
        open_alerts: 0,
        previous: "version",
        feed_runs: {},
        shards: [],
        ip_shards: [],
        edges: {},
        safety_checks: [],
        compiled_totals: {
          dns_keys: 1200,
          hot_keys: 1200,
          cold_keys: 0,
          wildcard_patterns: 0,
          regex_patterns: 0,
          rich_rules: 0,
          ip_runs: 0,
          browser_rules: 0,
          suricata_signatures: 0,
        },
      });
    }
    if (apiPath === "/feeds" || apiPath === "/feed-status" || apiPath === "/feed-providers" || apiPath === "/feed-provider-status" || apiPath === "/sqs-queues" || apiPath === "/secrets") {
      return json(200, { items: [], next_cursor: null });
    }
    if (apiPath === "/feed-presets" || apiPath === "/download-modules" || apiPath === "/browser-lists" || apiPath === "/safety-findings") {
      return json(200, []);
    }
    if (apiPath === "/browser-extension") {
      return json(200, { items: [] });
    }
    if (apiPath === "/lookup-providers" && req.method() === "GET") {
      return json(200, {
        items: [{ id: "lp-1", name: "DNSBL Check", module: "dns", category: "malware", enabled: true }],
      });
    }
    if (apiPath === "/profiles" && req.method() === "GET") {
      return json(200, { items: [{ id: "default", name: "Default", upstream_group: "g-cf", forward_zones: ["home-lan"] }], next_cursor: null });
    }
    if (apiPath === "/profiles/default/resolved" && req.method() === "GET") {
      return json(200, {
        stored: { id: "default", name: "Default", upstream_group: "g-cf", forward_zones: ["home-lan"] },
        effective: { id: "default", name: "Default", upstream_group: "g-cf", forward_zones: ["home-lan"] },
        inherited: {},
        revision: "rev-profile-default",
      });
    }
    if (apiPath === "/queues" && req.method() === "GET") {
      return json(200, []);
    }
    if (
      (apiPath === "/secrets" ||
        apiPath === "/trust-stores" ||
        apiPath === "/sqs-queues") &&
      req.method() === "GET"
    ) {
      return json(200, { items: [], next_cursor: null });
    }
    if (apiPath === "/forward-zones" && req.method() === "GET") {
      return json(200, {
        items: [{ id: "home-lan", zone: "home.arpa", group: "g-cf", fallback: "none" }],
        next_cursor: null,
      });
    }
    if (apiPath === "/instance/recovery" && req.method() === "GET") {
      return json(200, { dataset: "d-layout-1", current: null, recent: [] });
    }
    if (apiPath === "/references" && req.method() === "GET") {
      return json(200, { used_by: [], uses: [] });
    }
    if (apiPath === "/jobs" && req.method() === "GET") {
      return json(200, {
        snapshot_epoch: "ep-1",
        snapshot_seq: 1,
        light_depth: 0,
        light_dropped: 0,
        heavy_depth: 0,
        heavy_dropped: 0,
        heavy_completed: 0,
        heavy_failed: 0,
        heavy_running: null,
      });
    }
    if (apiPath === "/metrics" && req.method() === "GET") {
      return json(200, {
        step_s: 300,
        series: [],
        range: {
          from: url.searchParams.get("from") ?? "2026-11-23T01:00:00Z",
          to: url.searchParams.get("to") ?? "2026-11-24T01:00:00Z",
          step_s: 300,
          retained_from: null,
          clipped: false,
          complete: true,
          incomplete_reason: null,
        },
      });
    }
    if (apiPath === "/devices" && req.method() === "GET") {
      return json(200, { items: [], total: 0, complete: true, next_cursor: null });
    }
    if (apiPath === "/diagnostics/sources" && req.method() === "GET") {
      return json(200, [
        { id: "core", kind: "core", name: "Picket Core", online: true, available: true, last_seen: null, diag_log: null },
        { id: "gw-1", kind: "edge", name: "Workshop Gateway", online: true, available: true, last_seen: "2026-11-24T02:00:00Z", diag_log: null },
      ]);
    }
    if (apiPath === "/lookup-modules" && req.method() === "GET") {
      return json(200, []);
    }
    if (apiPath === "/upstreams" && req.method() === "GET") {
      return json(200, {
        items: [
          {
            id: "u-cf",
            name: "Cloudflare DoT",
            protocol: "dot",
            ip: "1.1.1.1",
            port: 853,
            operator: "cloudflare",
          },
        ],
        next_cursor: null,
      });
    }
    if (apiPath === "/upstream-presets" && req.method() === "GET") {
      return json(200, []);
    }
    if (apiPath === "/upstream-groups" && req.method() === "GET") {
      return json(200, {
        items: [
          {
            id: "g-cf",
            name: "Cloudflare",
            upstreams: ["u-cf"],
            strategy: "fastest",
            optimistic: true,
            exclude: [],
            members: [],
          },
        ],
        next_cursor: null,
      });
    }
    if (apiPath === "/upstream-group-presets" && req.method() === "GET") {
      return json(200, []);
    }
    if (apiPath === "/proxies" && req.method() === "GET") {
      return json(200, {
        items: [
          {
            id: "px-1",
            name: "Lab Proxy",
            protocol: "socks5",
            address: "192.0.2.10:1080",
            reachable_from: { core: true, edges: "all" },
          },
        ],
        next_cursor: null,
      });
    }
    if (apiPath === "/dnssec/queue" && req.method() === "GET") {
      return json(200, {
        depth: 0,
        crosscheck_depth: 0,
        crosscheck_paused: false,
        items: [],
      });
    }
    if (apiPath === "/dnssec/results" && req.method() === "GET") {
      return json(200, { items: [], next_cursor: null });
    }
    if (apiPath === "/diagnostics/core" && req.method() === "GET") {
      if (state.failDiagnostics) {
        return json(500, { error: { code: "internal", message: "diagnostics store unavailable" } });
      }
      return json(200, {
        items: [
          {
            id: "log-1",
            at: "2026-11-24T02:00:00Z",
            severity: "info",
            component: "web",
            text: "live admin endpoint ready",
          },
        ],
        next_cursor: null,
        gaps: [],
      });
    }
    return json(404, { error: { code: "not_found", message: "not found" } });
  });

  return state;
}

// ============================================================================
// Part A: Embedded live Core build (ui/dist) under Core's real CSP
// ============================================================================

test("live ui/dist excludes demo markers, preserves external assets and licences, and fits signed-out viewports under Core CSP", async (t) => {
  const distDir = path.resolve("dist");
  const indexHtml = await readFile(path.join(distDir, "index.html"), "utf8");
  assert.ok(await stat(path.join(distDir, "Inter-LICENSE.txt")), "Inter-LICENSE.txt missing from ui/dist");
  assert.doesNotMatch(indexHtml, /data:(font|application|text)\//i, "Assets must not be inlined as data URIs");

  const assetFiles = await readdir(path.join(distDir, "assets"));
  assert.ok(assetFiles.some((f) => f.endsWith(".js")), "External hashed JS asset missing");
  assert.ok(assetFiles.some((f) => f.endsWith(".css")), "External hashed CSS asset missing");
  assert.ok(assetFiles.some((f) => f.endsWith(".woff2")), "External hashed woff2 font asset missing");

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

  const page = await browser.newPage();
  t.after(() => page.close());
  page.setDefaultTimeout(10_000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  await installLiveCoreStub(page, { startSignedIn: false });

  for (const width of [1280, 390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    await page.goto(liveURL + "/");
    await page.getByRole("heading", { name: "Sign in to Picket" }).waitFor();
    assert.equal(await page.locator("#demo-notice").count(), 0);
    assert.equal(await page.locator(".demo").count(), 0);
    await page.evaluate(() => document.fonts.ready);
    assert.deepEqual(await layoutBoundsViolations(page), [], `Signed-out bounds at ${width}px`);
  }

  const icon = await page.locator('link[rel="icon"]').getAttribute("href");
  assert.match(icon, /^\/assets\/favicon-.+\.svg$/);
  const svg = await readFile(path.join(distDir, icon), "utf8");
  const paths = await page.locator(".signed-out section > svg path").evaluateAll((nodes) => nodes.map((n) => n.getAttribute("d")));
  assert.ok(paths.length > 0);
  for (const d of paths) assert.ok(svg.includes(`d="${d}"`), "Favicon must match the Picket shield");

  const expected401s = errors.filter((e) => /status of 401 \(Unauthorized\)/.test(e));
  assert.equal(expected401s.length, 3, `Unexpected 401 count: ${JSON.stringify(errors)}`);
  assert.deepEqual(errors.filter((e) => !/status of 401 \(Unauthorized\)/.test(e)), []);
});

test("live ui/dist verifies route parity across all 26 routes, prototype safety, real API traffic, and responsive bounds", async (t) => {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  t.after(() => page.close());
  page.setDefaultTimeout(10_000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  const live = await installLiveCoreStub(page, { startSignedIn: false });

  await page.goto(liveURL + "/");
  await page.getByRole("heading", { name: "Sign in to Picket" }).waitFor();
  await page.getByLabel("Password").fill("live-secret");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Overview", level: 1 }).waitFor();
  assert.ok(live.requests.includes("POST /session"), "expected real POST /session");
  assert.ok(live.requests.includes("GET /account"), "expected real GET /account");
  assert.ok(live.requests.includes("GET /identity"), "expected real GET /identity");
  assert.ok(live.sockets.length >= 1, "expected live /api/ui/v1/events WebSocket");

  // Verify every registered route renders with the right heading, no demo markers, and clean bounds.
  for (const [slug, heading] of ALL_PAGES) {
    const routePath = slug === "diagnostics" ? "/diagnostics/core" : `/${slug}`;
    await page.goto(liveURL + routePath);
    await page.getByRole("heading", { name: heading, level: 1 }).waitFor();
    assert.equal(await page.locator("#demo-notice").count(), 0);
    assert.equal(await page.locator(".demo").count(), 0);
    assert.equal(await page.locator(".unavailable-page").count(), 0, routePath);
    assert.deepEqual(await layoutBoundsViolations(page), [], `live ${routePath} at 1280px`);
    assert.deepEqual(await controlsWithoutPointer(page), [], `live pointer cursors on ${routePath}`);
  }

  // Verify Forward zones inspector, creation route, and profile forward-zone editor at desktop width.
  for (const [routePath, heading] of [
    ["/zones/home-lan", "Forward zones"],
    ["/new/zones", "Forward zones"],
    ["/profiles/default/settings", "Profiles"],
  ]) {
    await page.goto(liveURL + routePath);
    await page.getByRole("heading", { name: heading, level: 1 }).waitFor();
    await page.locator("aside.inspector").waitFor();
    assert.deepEqual(await layoutBoundsViolations(page), [], `live ${routePath} at 1280px`);
    assert.deepEqual(await controlsWithoutPointer(page), [], `live pointer cursors on ${routePath}`);
  }

  // Verify unknown and Object.prototype routes render Page not found or drop prototype tabs safely.
  for (const badRoute of ["/unknown-route", "/__proto__", "/constructor", "/toString"]) {
    await page.goto(liveURL + badRoute);
    await page.getByRole("heading", { name: "Page not found", level: 1 }).waitFor();
    assert.deepEqual(await layoutBoundsViolations(page), [], `live ${badRoute}`);
  }
  await page.goto(liveURL + "/alerts/1/__proto__");
  await page.getByRole("heading", { name: "Alerts", level: 1 }).waitFor();
  await page.locator("aside.inspector").waitFor();

  // Verify populated live screens fit phone (390px and 320px) without clipped controls or overflow.
  for (const width of [390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    for (const [routePath, heading] of [
      ["/overview", "Overview"],
      ["/health", "System status"],
      ["/queries", "Queries"],
      ["/alerts", "Alerts"],
      ["/clients", "Client Devices"],
      ["/unifi", "UniFi Devices"],
      ["/networks", "Networks"],
      ["/profiles", "Profiles"],
      ["/feeds", "Feeds"],
      ["/bundles", "Bundles"],
      ["/providers", "Feed providers"],
      ["/upstreams", "Upstreams"],
      ["/groups", "Upstream groups"],
      ["/zones", "Forward zones"],
      ["/proxies", "Proxies"],
      ["/lookups", "Lookup providers"],
      ["/browser", "Browser integration"],
      ["/ids", "IDS integration"],
      ["/diagnostics/core", "Diagnostics"],
      ["/settings", "Settings"],
      ["/admin", "Administration"],
    ]) {
      await page.goto(liveURL + routePath);
      await page.getByRole("heading", { name: heading, level: 1 }).waitFor();
      assert.deepEqual(await layoutBoundsViolations(page), [], `live ${routePath} at ${width}px`);
    }
    for (const [routePath, inspectorLabel] of [
      ["/zones/home-lan", "home.arpa"],
      ["/new/zones", "New forward zone"],
      ["/profiles/default/settings", "Default"],
    ]) {
      await page.goto(liveURL + routePath);
      await page.locator("aside.inspector").getByText(inspectorLabel, { exact: true }).first().waitFor();
      assert.deepEqual(await layoutBoundsViolations(page), [], `live ${routePath} at ${width}px`);
    }
  }

  assert.ok(live.requests.includes("GET /alerts"), "expected GET /alerts");
  assert.ok(live.requests.includes("GET /edges"), "expected GET /edges");
  assert.ok(live.requests.includes("GET /bundles"), "expected GET /bundles");
  assert.ok(live.requests.includes("GET /lookup-providers"), "expected GET /lookup-providers");
  assert.ok(live.requests.includes("GET /diagnostics/core"), "expected GET /diagnostics/core");
  assert.ok(live.requests.includes("GET /settings"), "expected GET /settings");
  const realErrors = errors.filter((e) => !/status of 401 \(Unauthorized\)/.test(e));
  assert.deepEqual(realErrors, []);
});

test("live ui/dist handles real Core writes, 422 inline errors, theme saves, WS event refresh, API error isolation, keyboard/touch, and logout", async (t) => {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  t.after(() => page.close());
  page.setDefaultTimeout(10_000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  const live = await installLiveCoreStub(page, { startSignedIn: true });

  // 1. Administration: Core 422 inline field error, then valid PUT /settings carrying X-Picket-Dataset.
  await page.goto(liveURL + "/admin");
  await page.getByRole("heading", { name: "Administration", level: 1 }).waitFor();
  const idleInput = page.getByRole("spinbutton", { name: "Idle timeout (minutes)" });
  await idleInput.waitFor();
  await idleInput.fill("800");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.locator(".field-error", { hasText: /must be at least web\.session_idle/i }).waitFor();

  await idleInput.fill("90");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.getByText("Changes saved").waitFor();
  assert.deepEqual(live.putDatasetHeaders, ["d-layout-1", "d-layout-1"]);

  // 2. Per-account theme toggle persists via PUT /api/ui/v1/account/preferences.
  await page.getByRole("button", { name: "Switch theme" }).click();
  await page.getByRole("menuitemradio", { name: "Light" }).click();
  await page.waitForFunction(() => document.documentElement.dataset.theme === "light");
  assert.equal(live.savedTheme, "light");
  assert.ok(live.requests.includes("PUT /account/preferences"));

  // 3. Live WebSocket alert frame updates /alerts without reload.
  await page.goto(liveURL + "/alerts");
  await page.getByText("Workshop gateway offline").waitFor();
  live.alerts.unshift({
    ...live.alerts[0],
    id: 2,
    dedupe_key: "edge_offline:gw-2",
    title: "Live WS pushed alert",
    details: { edge: "gw-2" },
    edge: "gw-2",
  });
  const activeWs = live.sockets.at(-1);
  assert.ok(activeWs, "expected active WebSocket connection");
  activeWs.send(
    JSON.stringify({
      type: "alert",
      data: {
        alerts: [{ id: 2, kind: "edge_offline", state: "open", count: 1, deleted: false }],
        alerts_truncated: false,
        changes: 1,
      },
    }),
  );
  await page.getByText("Live WS pushed alert").waitFor();

  // 4. Keyboard shortcuts: Ctrl+K live finder navigates to alert inspector, Escape dismisses it.
  await page.keyboard.press("Control+k");
  const finderInput = page.getByLabel("Search everywhere");
  await finderInput.fill("Live WS pushed");
  await page.locator(".finder .matches a", { hasText: "Live WS pushed alert" }).waitFor();
  await page.keyboard.press("Enter");
  await page.locator("aside.inspector").waitFor();
  await page.keyboard.press("Escape");
  await page.locator("aside.inspector").waitFor({ state: "detached" });

  // 5. Live API failure surfaces Retry with zero demo fallback, then recovers on Retry.
  live.failDiagnostics = true;
  await page.goto(liveURL + "/diagnostics/core");
  await page.getByText(/diagnostics store unavailable/i).waitFor();
  const bodyText = await page.evaluate(() => document.body.textContent ?? "");
  for (const marker of FORBIDDEN_DEMO_MARKERS) {
    assert.equal(bodyText.includes(marker), false, `Demo marker ${marker} appeared on live error`);
  }
  live.failDiagnostics = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await page.getByText("live admin endpoint ready").waitFor();

  // 6. Mobile drawer navigation and real DELETE /session logout.
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: /More/ }).click();
  await page.getByRole("dialog", { name: "Navigation" }).getByRole("link", { name: "Administration" }).click();
  await page.getByRole("heading", { name: "Administration", level: 1 }).waitFor();

  await page.getByRole("button", { name: "Account menu" }).click();
  await page.getByRole("menuitem", { name: "Log out" }).click();
  await page.getByRole("heading", { name: "Sign in to Picket" }).waitFor();
  assert.ok(live.requests.includes("DELETE /session"));

  const realErrors = errors.filter((e) => !/status of (401|422|500) \(/.test(e));
  assert.deepEqual(realErrors, []);
});

// ============================================================================
// Part B: Standalone Demo build (ui/dist-demo, mode: "demo") under Core CSP
// ============================================================================

test("the demo preview build selects the demo entry, serves external hashed assets under Core CSP, and makes no API or WebSocket requests", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  const errors = attachDemoErrorListeners(page);
  const assets = [];
  page.on("response", (response) => {
    const pathname = new URL(response.url()).pathname;
    if (pathname.startsWith("/assets/")) assets.push([pathname, response.status()]);
  });
  page.setDefaultTimeout(10_000);

  for (const width of [1280, 390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    await page.goto(demoURL + "#profiles/default/settings");
    await page.locator(".inspector").getByText("Profile settings", { exact: true }).first().waitFor();
    assert.equal(await page.locator(".demo").textContent(), "Demo");
    await page.evaluate(() => document.fonts.ready);
    const size = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.scrollHeight]);
    assert.deepEqual(size, [width, 800], `Demo preview overflow at width ${width}`);
  }

  assert.ok(assets.some(([p, s]) => p.endsWith(".js") && s === 200), "external JS asset loaded");
  assert.ok(assets.some(([p, s]) => p.endsWith(".css") && s === 200), "external CSS asset loaded");
  assert.ok(assets.some(([p, s]) => p.endsWith(".woff2") && s === 200), "external Inter font asset loaded");
  assert.deepEqual(errors, []);
});

test("all registered demo console destinations render cleanly with consistent titles, headings, and pointer cursors", async (t) => {
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  t.after(() => page.close());
  const errors = attachDemoErrorListeners(page);
  page.setDefaultTimeout(10_000);

  await page.goto(demoURL + "#overview");
  await page.locator("main.workspace h1").waitFor();

  for (const [slug, title] of ALL_PAGES) {
    await page.evaluate((hash) => {
      window.location.hash = hash;
    }, `#${slug}`);
    await page.waitForFunction((expected) => document.title === `${expected} · Picket`, title);
    await page.locator("main.workspace h1").waitFor();

    const metrics = await page.evaluate(() => {
      const h1 = document.querySelector("main.workspace h1");
      const style = getComputedStyle(h1);
      return {
        heading: h1.textContent.trim(),
        fontSize: style.fontSize,
        overflow: document.documentElement.scrollWidth - window.innerWidth,
      };
    });
    assert.equal(metrics.heading, title, slug);
    assert.equal(metrics.fontSize, "21px", slug);
    assert.ok(metrics.overflow <= 0, `${slug} overflowed horizontally by ${metrics.overflow}px`);
    assert.deepEqual(await controlsWithoutPointer(page), [], `controls without pointer cursor on #${slug}`);
  }
  assert.deepEqual(errors, []);
});

test("demo invalid links, prototype keys, missing record IDs, and unavailable setting targets degrade safely", async (t) => {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  t.after(() => page.close());
  const errors = attachDemoErrorListeners(page);
  page.setDefaultTimeout(10_000);

  for (const [badHash, expectedHash, expectedHeading, expectInspector] of [
    ["#no-such-page", "#clients", "Client Devices", false],
    ["#__proto__", "#clients", "Client Devices", false],
    ["#constructor", "#clients", "Client Devices", false],
    ["#toString", "#clients", "Client Devices", false],
    ["#profiles/no-such-profile", "#profiles/no-such-profile", "Profiles", false],
    ["#profiles/default/nonexistent-tab", "#profiles/default", "Profiles", true],
    ["#profiles/default/__proto__", "#profiles/default", "Profiles", true],
    ["#profiles/default/constructor", "#profiles/default", "Profiles", true],
    ["#feeds/no-such-feed/settings", "#feeds/no-such-feed/settings", "Feeds", false],
  ]) {
    // Reset to #overview first so same-heading routes always trigger a fresh route transition.
    await page.goto(demoURL + "#overview");
    await page.locator("main.workspace h1", { hasText: "Overview" }).waitFor();
    await page.goto(demoURL + badHash);
    await page.waitForFunction((expected) => location.hash === expected, expectedHash);
    await page.locator("main.workspace h1", { hasText: expectedHeading }).waitFor();
    await page.locator("aside.inspector").waitFor({ state: expectInspector ? "visible" : "detached" });
    if (expectInspector) {
      await page.locator('aside.inspector [role="tab"][aria-selected="true"]', { hasText: "Overview" }).waitFor();
    }
    assert.deepEqual(await layoutBoundsViolations(page), [], badHash);
  }

  // An unavailable deep-linked setting notifies via toast instead of throwing.
  await page.goto(demoURL + "#settings/retention/nonexistent-field");
  await page.getByRole("status").filter({ hasText: /unavailable/i }).waitFor();
  assert.deepEqual(errors, []);
});

for (const mode of ["live", "demo"]) {
  test(`${mode} keeps Manage collapsed across Back and Forward within Manage`, async (t) => {
    const page = await browser.newPage({ viewport: { width: 800, height: 800 } });
    t.after(() => page.close());
    page.setDefaultTimeout(10_000);
    if (mode === "live") await installLiveCoreStub(page, { startSignedIn: true });
    await page.goto(mode === "live" ? liveURL + "/providers" : demoURL + "#providers");
    const manage = page.getByRole("navigation", { name: "Manage" });
    await manage.getByRole("button", { name: "Collapse Manage" }).click();
    await manage.getByRole("link", { name: "Upstreams" }).click();
    const expand = manage.getByRole("button", { name: "Expand Manage" });
    const upstreams = page.getByRole("heading", { name: "Upstreams", level: 1 });
    await upstreams.waitFor();
    assert.ok(await expand.isVisible());
    await page.goBack();
    await page.getByRole("heading", { name: "Feed providers", level: 1 }).waitFor();
    assert.ok(await expand.isVisible());
    await page.goForward();
    await upstreams.waitFor();
    assert.ok(await expand.isVisible());
  });
}

test("demo navigation preserves retained time windows, list scroll position beside details, and reload state", async (t) => {
  const page = await browser.newPage({ viewport: { width: 1280, height: 700 } });
  t.after(() => page.close());
  const errors = attachDemoErrorListeners(page);
  page.setDefaultTimeout(10_000);

  // Retain selected 1h window from Overview into Queries and across reload.
  await page.goto(demoURL + "#overview");
  await page.getByRole("button", { name: "Time range" }).click();
  await page.getByRole("button", { name: "Last hour", exact: true }).click();
  await page.waitForFunction(() => location.hash.includes("from=") && location.hash.includes("to="));
  await page.locator("nav.sidebar a", { hasText: "Queries" }).click();
  await page.waitForFunction(() => location.hash.startsWith("#queries?"));
  assert.match(await page.getByRole("button", { name: "Time range" }).innerText(), /Last hour|1h/);

  const urlWithWindow = page.url();
  await page.reload();
  await page.locator("main.workspace h1", { hasText: "Queries" }).waitFor();
  assert.equal(page.url(), urlWithWindow);
  assert.match(await page.getByRole("button", { name: "Time range" }).innerText(), /Last hour|1h/);

  // Opening and closing a visible row's inspector preserves table scroll position.
  const frame = page.locator(".grid-scroll").first();
  await frame.waitFor();
  await frame.evaluate((el) => {
    el.scrollTop = Math.min(200, el.scrollHeight);
  });
  const scrollBefore = await frame.evaluate((el) => Math.round(el.scrollTop));
  assert.ok(scrollBefore > 0, "query list should be scrollable");
  const visibleRowIndex = await frame.evaluate((el) => {
    const view = el.getBoundingClientRect();
    const headHeight = el.querySelector("thead")?.getBoundingClientRect().height ?? 0;
    return [...el.querySelectorAll("tbody tr")].findIndex((row) => {
      const r = row.getBoundingClientRect();
      return r.top >= view.top + headHeight && r.bottom <= view.bottom;
    });
  });
  assert.ok(visibleRowIndex > 0, `expected a visible row below the fold, got ${visibleRowIndex}`);
  await page.locator("main.workspace tbody tr").nth(visibleRowIndex).locator("a").first().click();
  await page.locator("aside.inspector").waitFor();
  assert.equal(await frame.evaluate((el) => Math.round(el.scrollTop)), scrollBefore);
  await page.keyboard.press("Escape");
  await page.locator("aside.inspector").waitFor({ state: "detached" });
  assert.equal(await frame.evaluate((el) => Math.round(el.scrollTop)), scrollBefore);

  assert.deepEqual(errors, []);
});

test("demo feed search and provider filters update counts, Back/Forward preserves selection, and clearing restores all rows", async (t) => {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  t.after(() => page.close());
  const errors = attachDemoErrorListeners(page);
  page.setDefaultTimeout(10_000);

  await page.goto(demoURL + "#feeds");
  await page.locator("main.workspace h1", { hasText: "Feeds" }).waitFor();
  const rows = page.locator("main.workspace tbody tr");
  await rows.first().waitFor();
  const totalCount = await rows.count();
  assert.ok(totalCount >= 5, `expected seeded feeds, got ${totalCount}`);

  // Provider quick-filter narrows the list and excludes manual feeds.
  const providerQuick = page.getByRole("button", { name: /^Provider/ }).first();
  await providerQuick.click();
  await page.waitForFunction(() => new URLSearchParams(location.hash.split("?")[1]).getAll("quick").includes("Provider"));
  const providerCount = await rows.count();
  assert.ok(providerCount > 0 && providerCount < totalCount, `provider filter count ${providerCount} vs total ${totalCount}`);

  // Open text filter popover and verify IME pre-edit text is deferred until compositionend.
  await page.getByRole("button", { name: "Filter", exact: true }).click();
  const input = page.getByLabel("Search feeds");
  await input.focus();

  const ime = await page.context().newCDPSession(page);
  for (const text of ["に", "にほ"]) {
    await ime.send("Input.imeSetComposition", { text, selectionStart: text.length, selectionEnd: text.length });
  }
  await page.waitForTimeout(250);
  assert.equal(await input.inputValue(), "にほ");
  assert.equal(new URLSearchParams(new URL(page.url()).hash.split("?")[1]).has("q"), false);
  assert.equal(await rows.count(), providerCount);

  await ime.send("Input.insertText", { text: "日本" });
  assert.equal(await input.inputValue(), "日本");
  await page.waitForFunction(() => new URLSearchParams(location.hash.split("?")[1]).get("q") === "日本");

  // Search for hagezi, verify narrowed count, open inspector, and verify Back + Forward + reload preserve filter and selection.
  await input.fill("hagezi");
  await page.waitForFunction(() => new URLSearchParams(location.hash.split("?")[1]).get("q") === "hagezi");
  await page.keyboard.press("Escape");
  const filteredCount = await rows.count();
  assert.ok(filteredCount > 0 && filteredCount <= providerCount, `filtered count ${filteredCount} vs provider ${providerCount}`);

  await page.locator("main.workspace tbody tr a", { hasText: /HaGeZi/ }).first().click();
  await page.locator("aside.inspector").waitFor();
  const selectedHash = await page.evaluate(() => location.hash);

  await page.goBack();
  await page.locator("aside.inspector").waitFor({ state: "detached" });
  await page.waitForFunction(() => new URLSearchParams(location.hash.split("?")[1]).get("q") === "hagezi");
  assert.equal(await rows.count(), filteredCount);

  // Forward restores the previously opened feed inspector and selected row.
  await page.goForward();
  await page.locator("aside.inspector").waitFor();
  await page.waitForFunction((expected) => location.hash === expected, selectedHash);
  assert.equal(await page.locator('main.workspace tbody tr[aria-selected="true"]').count(), 1);

  await page.goBack();
  await page.locator("aside.inspector").waitFor({ state: "detached" });
  await page.reload();
  await page.locator("main.workspace h1", { hasText: "Feeds" }).waitFor();
  assert.equal(new URLSearchParams(new URL(page.url()).hash.split("?")[1]).get("q"), "hagezi");
  assert.equal(await rows.count(), filteredCount);

  // Clearing both text and provider filters restores the unfiltered state and full row count.
  await page.getByRole("button", { name: "Clear filter hagezi" }).click();
  await page.waitForFunction(() => !new URLSearchParams(location.hash.split("?")[1]).has("q"));
  await page.getByRole("button", { name: /^Provider/ }).first().click();
  await page.waitForFunction(() => new URLSearchParams(location.hash.split("?")[1]).get("quick") === "All");
  assert.equal(await rows.count(), totalCount);
  assert.deepEqual(errors, []);
});

test("Back abandons an active IME composition in demo and live search filters and restores the previous URL filter", async (t) => {
  // 1. Demo console: Back from a second history entry with the same q=manual and from an unfiltered #feeds view.
  const demoPage = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  t.after(() => demoPage.close());
  const demoErrors = attachDemoErrorListeners(demoPage);
  demoPage.setDefaultTimeout(10_000);

  await demoPage.goto(demoURL + "#feeds?q=manual");
  await demoPage.locator("main.workspace h1", { hasText: "Feeds" }).waitFor();
  // Push a second history entry on #feeds that keeps q=manual (e.g. a linked filtered view).
  await demoPage.goto(demoURL + "#feeds?q=manual&quick=Provider");
  await demoPage.waitForFunction(() => new URLSearchParams(location.hash.split("?")[1]).get("quick") === "Provider");

  await demoPage.getByRole("button", { name: "Filter", exact: true }).click();
  const demoInput = demoPage.getByLabel("Search feeds");
  await demoInput.focus();
  await demoInput.evaluate((el) => el.select());
  const demoIme = await demoPage.context().newCDPSession(demoPage);
  await demoIme.send("Input.imeSetComposition", { text: "に", selectionStart: 1, selectionEnd: 1 });
  assert.equal(await demoInput.inputValue(), "に");
  assert.equal(new URLSearchParams(new URL(demoPage.url()).hash.split("?")[1]).get("q"), "manual");

  await demoPage.goBack();
  await demoPage.waitForFunction(() => location.hash === "#feeds?q=manual");
  await demoIme.send("Input.insertText", { text: "日本" });
  assert.equal(await demoInput.inputValue(), "manual");
  assert.equal(new URL(demoPage.url()).hash, "#feeds?q=manual");

  await demoInput.fill("hagezi");
  await demoPage.waitForFunction(() => new URLSearchParams(location.hash.split("?")[1]).get("q") === "hagezi");

  // Navigating to unfiltered #feeds and going Back during IME composition restores q=hagezi cleanly.
  await demoPage.locator("nav.sidebar").getByRole("link", { name: "Feeds" }).click();
  await demoPage.waitForFunction(() => location.hash === "#feeds");
  await demoPage.getByRole("button", { name: "Filter", exact: true }).click();
  await demoInput.focus();
  await demoIme.send("Input.imeSetComposition", { text: "にほ", selectionStart: 2, selectionEnd: 2 });
  assert.equal(await demoInput.inputValue(), "にほ");
  assert.equal(new URL(demoPage.url()).hash, "#feeds");

  await demoPage.goBack();
  await demoPage.waitForFunction(() => location.hash === "#feeds?q=hagezi");
  await demoIme.send("Input.insertText", { text: "日本" });
  assert.equal(await demoInput.inputValue(), "hagezi");
  assert.equal(new URL(demoPage.url()).hash, "#feeds?q=hagezi");
  assert.deepEqual(demoErrors, []);

  // 2. Live console: Diagnostics search defers URL & API fetches until compositionend, and Back abandons pre-edit.
  const livePage = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  t.after(() => livePage.close());
  livePage.setDefaultTimeout(10_000);
  const liveErrors = [];
  livePage.on("pageerror", (error) => liveErrors.push(error.message));
  livePage.on("console", (message) => {
    if (message.type() === "error") liveErrors.push(message.text());
  });
  await installLiveCoreStub(livePage, { startSignedIn: true });

  await livePage.goto(liveURL + "/diagnostics/core?q=ready");
  await livePage.getByRole("heading", { name: "Diagnostics", level: 1 }).waitFor();
  await livePage.getByText("live admin endpoint ready").waitFor();

  // Navigate to unfiltered Diagnostics via the Manage nav link and wait for its unfiltered fetch to settle.
  const unfilteredResponse = livePage.waitForResponse((res) => {
    const u = new URL(res.url());
    return res.request().method() === "GET" && u.pathname === "/api/ui/v1/diagnostics/core" && !u.searchParams.has("q");
  });
  await livePage.locator("nav.manage-nav").getByRole("link", { name: "Diagnostics" }).click();
  await unfilteredResponse;
  await livePage.waitForFunction(() => location.pathname.startsWith("/diagnostics") && location.search === "");

  const imeDiagQueries = [];
  const trackDiagRequest = (req) => {
    if (req.method() !== "GET") return;
    const u = new URL(req.url());
    if (u.pathname === "/api/ui/v1/diagnostics/core") {
      imeDiagQueries.push(u.searchParams.get("q"));
    }
  };
  livePage.on("request", trackDiagRequest);

  const liveInput = livePage.getByLabel("Search logs");
  await liveInput.focus();
  const liveIme = await livePage.context().newCDPSession(livePage);
  for (const text of ["に", "にほ"]) {
    await liveIme.send("Input.imeSetComposition", { text, selectionStart: text.length, selectionEnd: text.length });
  }
  await livePage.waitForTimeout(250);
  livePage.off("request", trackDiagRequest);
  assert.equal(await liveInput.inputValue(), "にほ");
  assert.equal(new URL(livePage.url()).searchParams.has("q"), false);
  assert.deepEqual(
    imeDiagQueries,
    [],
    "mid-composition pre-edit must not trigger diagnostics API fetches",
  );

  await livePage.goBack();
  await livePage.waitForFunction(() => new URLSearchParams(location.search).get("q") === "ready");
  await liveIme.send("Input.insertText", { text: "日本" });
  assert.equal(await liveInput.inputValue(), "ready");
  assert.equal(new URL(livePage.url()).search, "?q=ready");

  // New composition on the restored live search commits once and updates URL + API fetch.
  await liveInput.focus();
  await liveInput.evaluate((el) => el.select());
  await liveIme.send("Input.imeSetComposition", { text: "とう", selectionStart: 2, selectionEnd: 2 });
  assert.equal(new URL(livePage.url()).search, "?q=ready");
  const commitFetch = livePage.waitForRequest(
    (req) =>
      req.method() === "GET" &&
      new URL(req.url()).pathname === "/api/ui/v1/diagnostics/core" &&
      new URL(req.url()).searchParams.get("q") === "東京",
  );
  await liveIme.send("Input.insertText", { text: "東京" });
  await commitFetch;
  await livePage.waitForFunction(() => new URLSearchParams(location.search).get("q") === "東京");
  assert.equal(await liveInput.inputValue(), "東京");
  assert.deepEqual(liveErrors, []);
});

test("demo global search (Ctrl+K) focuses linked settings, excludes manual feeds from download gates, and fits 320px", async (t) => {
  const page = await browser.newPage({ viewport: { width: 320, height: 700 } });
  t.after(() => page.close());
  const errors = attachDemoErrorListeners(page);
  page.setDefaultTimeout(10_000);

  await page.goto(demoURL + "#profiles");
  await page.locator("main.workspace h1", { hasText: "Profiles" }).waitFor();
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), "top bar fits 320px");

  await page.setViewportSize({ width: 1280, height: 800 });
  await page.keyboard.press("Control+k");
  const search = page.getByLabel("Search everywhere");
  await search.fill("long-term storage");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => location.hash === "#settings/retention/long-term-storage-days");
  await page.waitForFunction(() => document.activeElement?.getAttribute("aria-label") === "Long-term storage (days)");

  // Manual feeds have no download change limit and must be excluded from the chooser.
  await page.keyboard.press("Control+k");
  await search.fill("change limit");
  await page.locator(".matches button", { hasText: "Change limit" }).first().click();
  assert.equal(await page.locator(".matches a", { hasText: "Manual" }).count(), 0);
  await page.locator(".matches a", { hasText: "HaGeZi Pro" }).first().click();
  await page.waitForFunction(() => location.hash === "#feeds/hagezi-pro/settings/change-limit");
  await page.waitForFunction(() => document.activeElement?.getAttribute("aria-label") === "Change limit (%)");

  assert.deepEqual(errors, []);
});

test("demo theme switching applies Light, Dark, and Auto palettes and persists across reload", async (t) => {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  t.after(() => page.close());
  const errors = attachDemoErrorListeners(page);
  page.setDefaultTimeout(10_000);

  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto(demoURL + "#overview");
  assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), "dark");

  await page.getByRole("button", { name: "Switch theme" }).click();
  await page.getByRole("menuitemradio", { name: "Light" }).click();
  await page.waitForFunction(() => document.documentElement.dataset.theme === "light");
  assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--canvas").trim()), "#fff");

  await page.reload();
  await page.locator("main.workspace h1").waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), "light");

  await page.getByRole("button", { name: "Switch theme" }).click();
  await page.getByRole("menuitemradio", { name: "Auto" }).click();
  await page.waitForFunction(() => document.documentElement.dataset.theme === "dark");
  await page.emulateMedia({ colorScheme: "light" });
  await page.waitForFunction(() => document.documentElement.dataset.theme === "light");
  assert.deepEqual(errors, []);
});

test("demo phone layouts, mobile navigation, dense tables, and touch interactions fit narrow viewports", async (t) => {
  const page = await browser.newPage({ isMobile: true, hasTouch: true, viewport: { width: 320, height: 800 } });
  t.after(() => page.close());
  const errors = attachDemoErrorListeners(page);
  page.setDefaultTimeout(10_000);

  const phonePages = [
    ["overview", "Overview"],
    ["queries", "Queries"],
    ["alerts", "Alerts"],
    ["clients", "Client Devices"],
    ["unifi", "UniFi Devices"],
    ["networks", "Networks"],
    ["profiles", "Profiles"],
    ["feeds", "Feeds"],
    ["upstreams", "Upstreams"],
    ["settings", "Settings"],
  ];

  for (const width of [320, 390]) {
    await page.setViewportSize({ width, height: 800 });
    for (const [slug, title] of phonePages) {
      await page.goto(demoURL + "#" + slug);
      await page.locator("main.workspace h1", { hasText: title }).waitFor();
      assert.deepEqual(await layoutBoundsViolations(page), [], `#${slug} at ${width}px`);
    }
  }

  // Open mobile More menu and navigate to Profiles, then open an inspector Settings tab.
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(demoURL + "#overview");
  await page.locator("main.workspace h1", { hasText: "Overview" }).waitFor();
  await page.getByRole("button", { name: /More/ }).click();
  await page.getByRole("dialog", { name: "Navigation" }).waitFor();
  await page.getByRole("dialog", { name: "Navigation" }).getByRole("link", { name: "Profiles" }).click();
  await page.locator("main.workspace h1", { hasText: "Profiles" }).waitFor();
  await page.locator("main.workspace tbody tr a", { hasText: "Default" }).first().click();
  await page.locator("aside.inspector").waitFor();
  await page.locator("aside.inspector").getByRole("tab", { name: "Settings" }).click();
  assert.deepEqual(await layoutBoundsViolations(page), [], "inspector settings fit phone");

  // Touch interaction on Overview chart selects the tapped interval without zooming.
  await page.goto(demoURL + "#overview");
  await page.locator("main.workspace h1", { hasText: "Overview" }).waitFor();
  const chart = page.locator('[role="slider"][aria-valuemax]').first();
  await chart.waitFor();
  const box = await chart.boundingBox();
  const buckets = Number(await chart.getAttribute("aria-valuemax"));
  const target = Math.min(buckets - 1, 8);
  await page.touchscreen.tap(box.x + (box.width * (target + 0.5)) / buckets, box.y + 16);
  assert.equal(await chart.getAttribute("aria-valuenow"), String(target + 1));

  // Dense tables fit across tablet and small-desktop breakpoints without clipping containers or cells.
  const desktop = await browser.newPage({ viewport: { width: 640, height: 900 } });
  t.after(() => desktop.close());
  const desktopErrors = attachDemoErrorListeners(desktop);
  desktop.setDefaultTimeout(10_000);
  for (const [slug, title, width] of [
    ["upstreams", "Upstreams", 640],
    ["queries", "Queries", 768],
    ["clients", "Client Devices", 1024],
    ["feeds", "Feeds", 1024],
  ]) {
    await desktop.setViewportSize({ width, height: 900 });
    await desktop.goto(demoURL + "#" + slug);
    await desktop.locator("main.workspace h1", { hasText: title }).waitFor();
    await desktop.locator("main.workspace table").first().waitFor();
    assert.deepEqual(await layoutBoundsViolations(desktop), [], `#${slug} at ${width}px`);
  }
  assert.deepEqual(desktopErrors, []);
  assert.deepEqual(errors, []);
});

test("demo keyboard focus enters the inspector, cycles rows with arrows, and returns to the opener on Escape", async (t) => {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  t.after(() => page.close());
  const errors = attachDemoErrorListeners(page);
  page.setDefaultTimeout(10_000);

  await page.goto(demoURL + "#queries");
  const rows = page.locator("main.workspace tbody tr");
  await rows.nth(1).waitFor();

  const firstLink = rows.nth(0).locator("a").first();
  await firstLink.focus();
  await page.keyboard.press("Enter");
  await page.locator("aside.inspector").waitFor();
  await page.waitForFunction(() => document.activeElement?.getAttribute("aria-label") === "Close details");

  // ArrowDown moves selection to the second query row while keeping focus safe.
  await page.keyboard.press("ArrowDown");
  await page.waitForFunction(() => document.querySelectorAll("main.workspace tbody tr")[1]?.getAttribute("aria-selected") === "true");

  // Escape closes the inspector and restores focus to the selected row link.
  await page.keyboard.press("Escape");
  await page.locator("aside.inspector").waitFor({ state: "detached" });
  await page.waitForFunction(() => document.activeElement === document.querySelectorAll("main.workspace tbody tr")[1]?.querySelector("a"));
  assert.deepEqual(errors, []);
});

test("demo classic scrollbars and floating menus preserve background layout stability and scrollability", async (t) => {
  const classic = await chromium.launch({ ignoreDefaultArgs: ["--hide-scrollbars"] });
  t.after(() => classic.close());
  const page = await classic.newPage({ viewport: { width: 1150, height: 626 } });
  t.after(() => page.close());
  const errors = attachDemoErrorListeners(page);
  page.setDefaultTimeout(10_000);

  await page.goto(demoURL + "#settings");
  await page.locator("main.workspace h1", { hasText: "Settings" }).waitFor();
  const widthBefore = await page.evaluate(() => document.documentElement.clientWidth);

  // Locate a demonstrably scrollable container on Settings and verify wheel scrolling works.
  const scrollTarget = await page.evaluate(() => {
    const candidates = [...document.querySelectorAll("main.workspace, main.workspace *")];
    const scrollable = candidates.find((el) => {
      const oy = getComputedStyle(el).overflowY;
      return (oy === "auto" || oy === "scroll") && el.scrollHeight > el.clientHeight + 50;
    });
    if (!scrollable) return null;
    scrollable.setAttribute("data-test-scroller", "1");
    const r = scrollable.getBoundingClientRect();
    return { x: r.left + r.width / 2, y: r.top + r.height / 2, overflow: scrollable.scrollHeight - scrollable.clientHeight };
  });
  assert.ok(scrollTarget && scrollTarget.overflow > 240, "Settings must expose a container scrollable past two wheel steps");

  const scroller = page.locator('[data-test-scroller="1"]');
  await page.mouse.move(scrollTarget.x, scrollTarget.y);
  await page.mouse.wheel(0, 120);
  await page.waitForFunction(() => (document.querySelector('[data-test-scroller="1"]')?.scrollTop ?? 0) > 0);

  for (const [triggerName, popupSelector] of [
    ["Switch theme", ".theme-menu"],
    ["Account menu", ".account-menu"],
  ]) {
    const trigger = page.getByRole("button", { name: triggerName });
    const popup = page.locator(popupSelector);
    await stableBackground(page, async () => {
      await trigger.click();
      await popup.waitFor();
      assert.equal(await page.evaluate(() => document.documentElement.clientWidth), widthBefore);
      assert.deepEqual(await controlsWithoutPointer(page, popupSelector), [], `${triggerName} menu items show pointer`);
      await page.keyboard.press("Escape");
      await popup.waitFor({ state: "hidden" });
    });
  }

  // Wheel scrolling continues working after closing floating menus.
  const scrollAfterMenus = await scroller.evaluate((el) => el.scrollTop);
  await page.mouse.move(scrollTarget.x, scrollTarget.y);
  await page.mouse.wheel(0, 120);
  await page.waitForFunction((prev) => (document.querySelector('[data-test-scroller="1"]')?.scrollTop ?? 0) > prev, scrollAfterMenus);
  assert.deepEqual(errors, []);
});

test("extension update link survives sign-in and offers an Edge origin separately from the DNS URL", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  page.setDefaultTimeout(10_000);
  const edgeDns = { name: "resolver.home.arpa", doh_port: 443 };
  await installLiveCoreStub(page, { edgeDns });
  const destination = coreExtensionPage(liveURL);
  await page.goto(destination);
  await page.getByLabel("Password").fill("live-secret");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Browser integration", level: 1 }).waitFor();
  assert.equal(page.url(), destination);

  for (const port of [443, 9853, 9443]) {
    edgeDns.doh_port = port;
    await page.reload();
    const origin = port === 443 ? "https://resolver.home.arpa" : `https://resolver.home.arpa:${port}`;
    const apiUrl = await page.getByText(origin, { exact: true }).innerText();
    const doh = await page.getByText(origin + "/dns-query", { exact: true }).innerText();
    assert.deepEqual(parseEdgeUrl(apiUrl), { ok: true, url: origin });
    assert.equal(parseEdgeUrl(doh).ok, false);
  }

  edgeDns.name = "";
  await page.reload();
  await page.getByText(/Encrypted DNS is off/).waitFor();
  assert.equal(await page.locator(".extension-address").count(), 0);
  delete edgeDns.name;
  await page.reload();
  await page.getByText("Edge address unavailable").waitFor();
  assert.equal(await page.locator(".extension-address").count(), 0);
  await page.goto(liveURL + "/");
  await page.getByRole("heading", { name: "Overview", level: 1 }).waitFor();
});
