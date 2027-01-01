// Browser layout, CSP, demo isolation, route coverage, stubbed Core HTTP/WS integration, navigation,
// theme, responsive, keyboard, touch, and overlay checks against both the embedded live build
// (ui/dist) and the standalone demo build (ui/dist-old-demo) served with Core's Content-Security-Policy.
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
  "Full demo data",
  "Supplementary manual feed",
  "Log back in as Admin",
  "Family tablet",
  "garage-gateway",
  "EXAMPLEPARTNERKEY01",
  "Picket · Demo",
];

// The path of each page, in the demo too, and its title.
const ALL_PAGES = [
  ["overview", "Overview"],
  ["queries", "Queries"],
  ["alerts", "Alerts"],
  ["client-devices", "Client Devices"],
  ["unifi-devices", "UniFi Devices"],
  ["networks", "Networks"],
  ["profiles", "Profiles"],
  ["feeds", "Feeds"],
  ["bundles", "Bundles"],
  ["feed-providers", "Feed providers"],
  ["lookup-providers", "Lookup providers"],
  ["browser-integration", "Browser integration"],
  ["ids-integration", "IDS integration"],
  ["upstreams", "Upstreams"],
  ["upstream-groups", "Upstream groups"],
  ["forward-zones", "Forward zones"],
  ["trust-stores", "Trust stores"],
  ["lan-ca", "LAN CA"],
  ["status", "System status"],
  ["diagnostics", "Diagnostics"],
  ["settings", "Settings"],
  ["administration", "Administration"],
  ["backup", "Backup and recovery"],
  ["plugins", "Plugins"],
  ["proxies", "Proxies"],
  ["secrets", "Secrets"],
  ["sqs-queues", "SQS queues"],
];

const LIVE_PLUGIN = {
  module: "office_lists",
  kind: "download",
  version: "0.9.2",
  file_name: "office_lists-0.9.2",
  size: 7_340_032,
  uploaded_at: "2026-12-01T10:00:00Z",
  waiting: `the plugin "office_lists" can't run: its file is missing (version 0.9.2, office_lists-0.9.2)`,
  providers: [{ id: "gh-lists", name: "GitHub lists", enabled: true }],
};
/** Many providers with names as long as Core takes them. */
const BUSY_PLUGIN = {
  ...LIVE_PLUGIN,
  module: "partner_lists",
  waiting: null,
  providers: Array.from({ length: 100 }, (_, i) => ({ id: `partner-${i}`, name: `Partner ${i + 1} ${"threat-list-".repeat(5)}`, enabled: i > 0 })),
};

let liveServer;
let demoServer;
let liveURL;
let demoURL;
let browser;
const distDemo = path.resolve("dist-old-demo");

before(async () => {
  const source = await readFile("../apps/picket-core/src/web/protect.rs", "utf8");
  const policy = source.match(/pub const CSP: &str = "([^"]+)"/)?.[1];
  assert.ok(policy, "Core CSP unavailable");

  liveServer = await preview({
    preview: { host: "127.0.0.1", port: 0, headers: { "Content-Security-Policy": policy } },
  });
  liveURL = liveServer.resolvedUrls.local[0].replace(/\/$/, "");

  await build({ mode: "old-demo", logLevel: "silent" });
  demoServer = await preview({
    mode: "old-demo",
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

function attachPageErrorListeners(page) {
  const errors = [];
  page.on("pageerror", (error) => errors.push(`pageerror: ${error.message}`));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(`console: ${message.text()}`);
  });
  return errors;
}

function attachDemoErrorListeners(page) {
  const errors = attachPageErrorListeners(page);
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
 * table-cell/inspector text and control containment (catching overflows hidden by `.console { overflow: hidden }`
 * or `td { overflow: hidden }`).
 */
async function layoutBoundsViolations(page, { checkTableHorizontalFit = false } = {}) {
  // Wait two animation frames so ResizeObserver-driven responsive column folding settles before measuring.
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  return page.evaluate((enforceTableFit) => {
    const issues = [];
    const vw = window.innerWidth;
    const labelOf = (el) => (el.getAttribute("aria-label") ?? el.textContent ?? "").trim().slice(0, 40);
    const innerBounds = (el) => {
      const box = el.getBoundingClientRect();
      const css = getComputedStyle(el);
      return [
        box.left + parseFloat(css.paddingLeft) + parseFloat(css.borderLeftWidth),
        box.right - parseFloat(css.paddingRight) - parseFloat(css.borderRightWidth),
      ];
    };
    const outside = (rect, [left, right]) => rect.width > 1 && (rect.left < left - 0.5 || rect.right > right + 0.5);
    const textOverflows = (el, bounds) => {
      const range = document.createRange();
      range.selectNodeContents(el);
      return [...range.getClientRects()].some((r) => outside(r, bounds));
    };

    if (document.documentElement.scrollWidth > vw + 1) {
      issues.push(`document scrollWidth ${document.documentElement.scrollWidth} > ${vw}`);
    }
    for (const sel of ["header.top", "main.workspace", "aside.inspector", ".grid-scroll", ".mobile-nav"]) {
      for (const el of document.querySelectorAll(sel)) {
        if (!el.checkVisibility({ checkOpacity: true })) continue;
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        if (r.left < -1 || r.right > vw + 1) {
          issues.push(`${sel} extends outside viewport [${r.left.toFixed(1)}, ${r.right.toFixed(1)}] vs 0..${vw}`);
        }
        if (enforceTableFit && sel === ".grid-scroll" && el.scrollWidth > el.clientWidth + 1) {
          issues.push(`.grid-scroll overflows horizontally (${el.scrollWidth} > ${el.clientWidth})`);
        }
      }
    }

    // Check table cells: row links, controls, status badges, and timestamps must stay inside their
    // cell's content box, and status badges/timestamps/buttons must never clip their own text.
    const tableItems = document.querySelectorAll(
      ".grid-scroll td a, .grid-scroll td button, .grid-scroll td .state, .grid-scroll td time",
    );
    for (const el of tableItems) {
      if (!el.checkVisibility({ checkOpacity: true })) continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      const td = el.closest("td, th");
      if (!td) continue;
      const cell = innerBounds(td);
      const rects = [...el.getClientRects()];
      if (rects.some((rect) => outside(rect, cell))) {
        issues.push(`table element clipped by cell: ${labelOf(el)}`);
        continue;
      }
      const strictText = el.matches(".state, time, button");
      if (strictText) {
        const oy = getComputedStyle(el).overflowY;
        const clippedY = (oy === "hidden" || oy === "clip") && el.scrollHeight > el.clientHeight + 1;
        if (textOverflows(el, cell) || textOverflows(el, innerBounds(el)) || el.scrollWidth > el.clientWidth + 1 || clippedY) {
          issues.push(`table text clipped: ${labelOf(el)}`);
        }
      } else if (el.matches("a.row-link")) {
        if (el.scrollWidth > el.clientWidth + 1) {
          issues.push(`table link overflows cell: ${labelOf(el)}`);
        } else {
          const span = el.querySelector(":scope > span");
          if (span) {
            const visibleW = span.getBoundingClientRect().width;
            const minLegible = Math.min(span.scrollWidth, 64);
            if (visibleW + 1 < minLegible) {
              issues.push(`table link text crushed (${visibleW.toFixed(1)}px < ${minLegible.toFixed(1)}px): ${labelOf(el)}`);
            }
          }
        }
      }
    }

    // Check visible controls, status labels, timestamps, and inspector/drawer text outside tables.
    const controls = document.querySelectorAll(
      [
        "header.top button",
        "header.top a",
        "main.workspace button",
        "main.workspace .state",
        'main.workspace input:not([type="hidden"]):not(.sr):not([aria-hidden="true"])',
        "aside.inspector button",
        "aside.inspector a",
        'aside.inspector input:not([type="hidden"]):not(.sr):not([aria-hidden="true"])',
        "aside.inspector select",
        "aside.inspector .state",
        "aside.inspector time",
        "aside.inspector .check-history .row > span",
        "aside.inspector .check-history .under",
        "aside.inspector .facts dd",
        ".mobile-nav button",
        ".mobile-nav a",
      ].join(", "),
    );
    for (const el of controls) {
      if (el.closest(".grid-scroll")) continue;
      if (!el.checkVisibility({ checkOpacity: true })) continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      const host = el.closest("aside.inspector, .mobile-nav");
      const hostBounds = host ? [host.getBoundingClientRect().left, host.getBoundingClientRect().right] : [0, vw];
      if (r.left < hostBounds[0] - 1 || r.right > hostBounds[1] + 1) {
        issues.push(
          `control extends outside container: ${labelOf(el)} (${r.left.toFixed(1)}..${r.right.toFixed(1)} vs ${hostBounds[0].toFixed(1)}..${hostBounds[1].toFixed(1)})`,
        );
        continue;
      }
      const strictLabel = el.matches(".state, time, .check-history .row > span, .check-history .under, .facts dd");
      if (strictLabel) {
        const oy = getComputedStyle(el).overflowY;
        const clippedY = (oy === "hidden" || oy === "clip") && el.scrollHeight > el.clientHeight + 1;
        if (textOverflows(el, hostBounds) || textOverflows(el, innerBounds(el)) || el.scrollWidth > el.clientWidth + 1 || clippedY) {
          issues.push(`status or detail text clipped: ${labelOf(el)}`);
        }
      } else if (el.matches(".choice") && el.scrollWidth > el.clientWidth + 1) {
        issues.push(`choice control clipped: ${labelOf(el)}`);
      }
    }
    return issues;
  }, checkTableHorizontalFit);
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

function relativeIso(offsetMinutes) {
  return new Date(Date.now() + offsetMinutes * 60_000).toISOString();
}

const LIVE_QUERY_ID = "2026121913_gw-1_b1_42";

function buildDefaultLiveFixtures(populated) {
  const nowMinus8 = relativeIso(-8);
  const nowMinus10 = relativeIso(-10);
  const nowMinus12 = relativeIso(-12);
  const nowMinus13 = relativeIso(-13);
  const nowMinus23 = relativeIso(-23);
  const nowMinus32 = relativeIso(-32);
  const nowMinus45 = relativeIso(-45);
  const nowMinus90 = relativeIso(-90);
  const nowPlus50 = relativeIso(50);

  if (!populated) {
    return {
      alerts: [],
      edges: [],
      bundles: [],
      bundleStatuses: [],
      profiles: [],
      upstreams: [],
      upstreamGroups: [],
      forwardZones: [],
      proxies: [],
      lookupProviders: [],
      knownDevices: [],
      logs: [],
      logDetails: {},
      logTotals: {
        total: 0,
        by_decision: { allow: 0, block: 0, rewrite: 0, refused: 0, servfail: 0 },
        complete: true,
        over_time: [],
        step_s: 300,
        most: { names: [], blocked_names: [], devices: [], profiles: [] },
      },
      feeds: [],
      feedStatuses: [],
      feedSummaries: {},
      feedProviders: [],
      feedProviderStatuses: [],
      providerChecks: {},
      diagnostics: [],
      unifiStatus: { edges: [] },
      unifiDevices: [],
      unifiNetworks: [],
      unifiClients: [],
      unifiBindings: [],
      unifiWrites: [],
      seenDevices: [],
      tempAllows: [],
      allowGrants: [],
      deviceProtection: {},
      querySummary: {
        queries: 0,
        blocked: 0,
        decisions: [],
        devices: [],
        step_s: 300,
        temporary_allows: [],
        top: [],
        top_blocked: [],
      },
    };
  }

  const logRow = {
    id: LIVE_QUERY_ID,
    ts: nowMinus12,
    edge: "gw-1",
    boot: "b1",
    seq: 42,
    listener: "lan",
    proto: "udp",
    source_addr: "192.0.2.15",
    device: "aa:bb:cc:dd:ee:01",
    device_key: "mac:aa:bb:cc:dd:ee:01",
    mac: "aa:bb:cc:dd:ee:01",
    network: "lan",
    profile: "default",
    selected: "default",
    assignment: null,
    refusal: null,
    qname: "tracker.analytics.example",
    qtype: "A",
    rcode: "NXDOMAIN",
    decision: "block",
    reason: { kind: "bundle", bundle: "core-block", stage: "query" },
    answers: [],
    cname: [],
    targets: [],
    tc: false,
    do: true,
    truncated: false,
    answer_missing: false,
    incomplete: false,
    answer_id: null,
    wire_check: null,
    cold_check: null,
    cold_unchecked: [],
  };

  const feedStatus = {
    feed: "hagezi-adblock-pro",
    name: "HaGeZi Pro",
    enabled: true,
    manual: false,
    provider: "gh-lists",
    file: "pro.txt",
    busy: false,
    failures: 2,
    failures_24h: 2,
    failing_since: nowMinus45,
    checks_24h: 4,
    changes_7d: 1,
    last_change: nowMinus32,
    last_check: nowMinus10,
    last_download: nowMinus32,
    last_ok: nowMinus90,
    delay: { samples: 0 },
    hits_24h: { decisive: 12, also_matched: 3 },
    totals: { dns: 1200, ip: 0, browser: 0 },
    original_signatures: 0,
    active_by_kind: {
      dns_exact: 200,
      dns_subdomains: 1000,
      dns_pattern: 0,
      dns_regex: 0,
      dns_rewrite: 0,
      dns_exception: 0,
      ip_literal: 0,
      ip_range: 0,
      browser_network: 0,
      browser_cosmetic: 0,
      browser_other: 0,
    },
    applicable: {},
    pending_update: null,
  };

  const providerStatus = {
    provider: "gh-lists",
    name: "GitHub Lists",
    module: "github",
    enabled: true,
    checking: false,
    checks_24h: 6,
    failures_24h: 2,
    failing_since: nowMinus45,
    last_check: nowMinus10,
    last_ok: nowMinus90,
    next_check: nowPlus50,
    feeds: ["hagezi-adblock-pro"],
    lists_files: true,
    listing_incomplete: false,
    pending_review: 0,
    skipped: { provider_cap: 0, install_limit: 0, pending: 0 },
    trigger: "dynamic",
  };

  return {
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
        first_seen: nowMinus90,
        last_seen: nowMinus23,
        count: 1,
      },
    ],
    edges: [
      {
        id: "gw-1",
        name: "Workshop Gateway",
        status: {
          online: true,
          last_seen: nowMinus13,
          version: "0.2.0",
          config_version: 2,
          conditions: [],
          bundles: [],
        },
      },
    ],
    bundles: [
      { id: "core-block", name: "Core Blocklist", purpose: "block", feeds: [{ feed: "hagezi-adblock-pro" }] },
    ],
    bundleStatuses: [
      {
        bundle: "core-block",
        purpose: "block",
        status: "ok",
        building: false,
        attempt: 1,
        head: "abcdef0123456789abcdef0123456789",
        built_at: nowMinus32,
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
    ],
    profiles: [
      { id: "default", name: "Default", upstream_group: "g-cf", forward_zones: ["home-lan"] },
      { id: "work", name: "Work", upstream_group: "g-cf", forward_zones: ["home-lan"] },
      { id: "kids", name: "Kids", upstream_group: "g-cf", forward_zones: [] },
    ],
    upstreams: [
      {
        id: "u-cf",
        name: "Cloudflare DoT",
        protocol: "dot",
        ip: "1.1.1.1",
        port: 853,
        operator: "cloudflare",
      },
    ],
    upstreamGroups: [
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
    forwardZones: [{ id: "home-lan", zone: "home.arpa", group: "g-cf", fallback: "none" }],
    proxies: [
      {
        id: "px-1",
        name: "Lab Proxy",
        protocol: "socks5",
        address: "192.0.2.10:1080",
        reachable_from: { core: true, edges: "all" },
      },
    ],
    lookupProviders: [{ id: "lp-1", name: "DNSBL Check", module: "dns", category: "malware", enabled: true }],
    knownDevices: [
      { id: "dev-1", edge: "gw-1", mac: "aa:bb:cc:dd:ee:01", name: "Workstation", unifi_device: false },
      {
        id: "c-long",
        edge: "gw-1",
        mac: "02:00:00:00:00:11",
        name: "Engineering Architecture Workstation Primary Display",
        unifi_device: false,
      },
      {
        id: "c-named",
        edge: "gw-1",
        mac: "02:00:00:00:00:12",
        name: "Lab Bench Tablet",
        unifi_device: false,
      },
      {
        id: "ap-hall",
        edge: "gw-1",
        mac: "02:00:00:00:00:aa",
        name: "Hallway Wireless Access Point U6-Pro",
        unifi_device: true,
      },
    ],
    logs: [logRow],
    logDetails: {
      [LIVE_QUERY_ID]: {
        ...logRow,
        device_id: "dev-1",
        device_context: null,
        context: {
          profile_selection: { listener: "lan", reason: "default" },
          policy: { edge_config: "cfg-1", edge_config_recorded: "cfg-1", bundles: {} },
          since: { profile_changed: false, bundle_changed: [], complete: true },
        },
        response: { incomplete: false, approximate: false, records: [], decoded: null },
        answer: null,
        attribution: {
          state: "complete",
          self_check: "ok",
          self_check_reason: null,
          unavailable: [],
          comparisons: [],
          decisive: [1, "core-block"],
          matches: [
            {
              feed: "hagezi-adblock-pro",
              text: "||tracker.analytics.example^",
              line: 12,
              format: "adblock",
              role: "decisive",
            },
          ],
        },
        would_blocks: [],
        lookups: [],
        trace: null,
        async_waterfall: null,
      },
    },
    logTotals: {
      total: 42,
      by_decision: { allow: 30, block: 12, rewrite: 0, refused: 0, servfail: 0 },
      complete: true,
      over_time: [],
      step_s: 300,
      most: { names: [], blocked_names: [], devices: [], profiles: [] },
    },
    feeds: [
      {
        id: "hagezi-adblock-pro",
        name: "HaGeZi Pro",
        format: "adblock",
        category: "security",
        provider: "gh-lists",
        file: "pro.txt",
        enabled: true,
      },
    ],
    feedStatuses: [feedStatus],
    feedSummaries: {
      "hagezi-adblock-pro": [
        {
          feed_id: "hagezi-adblock-pro",
          day: nowMinus32.slice(0, 10),
          active_total: 1200,
          active_signatures: 0,
          added: 14,
          removed: 2,
          applied_runs: 1,
          held_runs: 0,
          rejected_runs: 0,
          parse_errors: 0,
          updated_at: nowMinus32,
        },
      ],
    },
    feedProviders: [
      {
        id: "gh-lists",
        name: "GitHub Lists",
        module: "github",
        enabled: true,
        trigger: { kind: "dynamic" },
        files: [{ match: "pro.txt" }],
      },
    ],
    feedProviderStatuses: [providerStatus],
    providerChecks: {
      "gh-lists": [
        {
          id: 99,
          t: nowMinus10,
          ok: false,
          cause: "trigger",
          duration_ms: 410,
          error: "HTTP 503 Service Unavailable from upstream mirror",
          archive_refusal: null,
        },
        {
          id: 98,
          t: nowMinus90,
          ok: true,
          cause: "trigger",
          duration_ms: 185,
          error: null,
          archive_refusal: null,
        },
      ],
    },
    diagnostics: [
      {
        id: "log-1",
        at: nowMinus8,
        severity: "info",
        component: "web",
        text: "live admin endpoint ready",
      },
    ],
    unifiStatus: {
      edges: [
        {
          edge: "gw-1",
          name: "Workshop Gateway",
          controller: {
            edge: "gw-1",
            generation: "g-1",
            updated_at: nowMinus90,
            url: "https://192.0.2.1",
            api_key_secret: "unifi-layout-key",
            api_key_set: true,
            refresh_s: 300,
            max_age_s: 86400,
          },
          ready: true,
          state: "active",
          assignment: "asg-layout-1",
          applied: "asg-layout-1",
          last_complete_read: {
            edge: "gw-1",
            read_id: "r-layout-1",
            complete: true,
            started_at: nowMinus10,
            observed_at: nowMinus8,
            received_at: nowMinus8,
            capabilities: { groups: true, tags: true, adoption: true, port_history: true, nat: true },
          },
          site: {
            id: "s-layout-1",
            name: "default",
            desc: "Workshop",
            freshness: "fresh",
            clients_left_out: 0,
            read_id: "r-layout-1",
            observed_at: nowMinus8,
          },
        },
      ],
    },
    unifiDevices: [
      {
        edge: "gw-1",
        generation: "g-1",
        id: "gw-dev-1",
        mac: "02:00:00:00:00:01",
        name: "Workshop Gateway",
        model: "UDM-Pro",
        type: "udm",
        adoption: "adopted",
        connected: true,
        is_gateway: true,
        last_seen: Math.floor(Date.now() / 1000) - 60,
        ips: ["192.0.2.1"],
        profiles: ["default"],
        allowed: [],
        effective: [],
        uplink: {},
      },
      {
        edge: "gw-1",
        generation: "g-1",
        id: "ap-hall",
        mac: "02:00:00:00:00:aa",
        name: "Hallway Wireless Access Point U6-Pro",
        model: "U6-Pro",
        type: "uap",
        adoption: "adopted",
        connected: true,
        is_gateway: false,
        last_seen: Math.floor(Date.now() / 1000) - 60,
        ips: ["192.0.2.2"],
        profiles: [],
        allowed: [],
        effective: [],
        uplink: {},
      },
    ],
    unifiNetworks: [
      {
        edge: "gw-1",
        generation: "g-1",
        id: "net-lan",
        name: "Main Workshop Office Network",
        purpose: "corporate",
        vlan: 10,
        subnets: ["192.0.2.1/24"],
        ipv6_pd: false,
        enabled: true,
        bindings: [
          {
            id: "b-layout-1",
            edge: "gw-1",
            object: "net-lan",
            profile: "default",
            additional: false,
            state: "active",
            name: "Main Workshop Office Network",
            name_at_bind: "Main Workshop Office Network",
            renamed: false,
            created_at: nowMinus90,
            updated_at: nowMinus90,
          },
        ],
      },
    ],
    unifiBindings: [
      {
        id: "b-layout-1",
        edge: "gw-1",
        object: "net-lan",
        profile: "default",
        additional: false,
        state: "active",
        name: "Main Workshop Office Network",
        name_at_bind: "Main Workshop Office Network",
        renamed: false,
        created_at: nowMinus90,
        updated_at: nowMinus90,
      },
    ],
    unifiClients: [
      {
        edge: "gw-1",
        generation: "g-1",
        id: "c-long",
        mac: "02:00:00:00:00:11",
        name: "Engineering Architecture Workstation Primary Display",
        hostname: "eng-arch-workstation-01.lan",
        ips: ["192.0.2.21"],
        network_id: "net-lan",
        wired: false,
        active: true,
        last_seen: Math.floor(Date.now() / 1000) - 90,
        profiles: ["work"],
        allowed: ["kids"],
        groups: [],
        uplink: { ap_mac: "02:00:00:00:00:aa", essid: "Workshop-Main-5GHz" },
        effective: [
          {
            edge: "gw-1",
            assignment: "asg-layout-1",
            ordinary: { profile: "work", selected: "group_profile", refusal: null },
            named: { profiles: ["work", "kids"], refusal: null },
          },
        ],
      },
      {
        edge: "gw-1",
        generation: "g-1",
        id: "c-named",
        mac: "02:00:00:00:00:12",
        name: "Lab Bench Tablet",
        hostname: "lab-tablet-02.lan",
        ips: ["192.0.2.22"],
        network_id: "net-lan",
        wired: true,
        active: true,
        last_seen: Math.floor(Date.now() / 1000) - 120,
        profiles: ["none"],
        allowed: ["work"],
        groups: [],
        uplink: { switch_mac: "02:00:00:00:00:01", port: 4, port_name: "Bench-Port-4" },
        effective: [
          {
            edge: "gw-1",
            assignment: "asg-layout-1",
            ordinary: { profile: null, selected: null, refusal: "client_none" },
            named: { profiles: ["work"], refusal: null },
          },
        ],
      },
    ],
    unifiWrites: [],
    seenDevices: [
      {
        id: "c-long",
        key: "02:00:00:00:00:11",
        mac: "02:00:00:00:00:11",
        macs: ["02:00:00:00:00:11"],
        edge: "gw-1",
        addresses: ["192.0.2.21"],
        queries: 38,
        blocked: 7,
        profiles: ["work"],
        last_seen: nowMinus8,
      },
      {
        id: "ap-hall",
        key: "02:00:00:00:00:aa",
        mac: "02:00:00:00:00:aa",
        macs: ["02:00:00:00:00:aa"],
        edge: "gw-1",
        addresses: ["192.0.2.2"],
        queries: 5,
        blocked: 0,
        profiles: ["default"],
        last_seen: nowMinus10,
      },
    ],
    tempAllows: [
      {
        allow_id: "ta-layout-1",
        edge: "gw-1",
        device: "02:00:00:00:00:11",
        device_id: "c-long",
        source_addr: "192.0.2.21",
        profile: "work",
        kind: "dns",
        target: "cdn.analytics.example",
        state: "active",
        via: "ui",
        created_at: nowMinus12,
        expires_at: nowPlus50,
      },
    ],
    allowGrants: [
      {
        id: "gr-layout-1",
        edge: "gw-1",
        device: "02:00:00:00:00:11",
        device_id: "c-long",
        kind: "dns",
        target: "docs.analytics.example",
        subdomains: false,
        profile: "work",
        ttl_s: 1800,
        state: "requested",
        requested_at: nowMinus8,
        expires_at: nowPlus50,
      },
    ],
    deviceProtection: {
      "c-long": {
        device: "02:00:00:00:00:11",
        complete: true,
        observed: [
          {
            profile: "work",
            selected: "group_profile",
            edge: "gw-1",
            listener: "lan-dns",
            queries: 38,
            last_seen: nowMinus12,
          },
        ],
        range: {
          from: relativeIso(-1440),
          to: relativeIso(0),
          step_s: 300,
          retained_from: null,
          clipped: false,
          complete: true,
          incomplete_reason: null,
        },
      },
    },
    querySummary: {
      queries: 38,
      blocked: 7,
      decisions: [],
      devices: [],
      step_s: 300,
      temporary_allows: [],
      top: [{ name: "docs.example", count: 24 }],
      top_blocked: [{ name: "tracker.analytics.example", count: 7 }],
    },
  };
}

const LOW_DISK_ALERT_KIND = {
  kind: "core_disk_low",
  title: "Core disk space low",
  description: "Free space dropped below the low-disk threshold.",
  area: "health",
  from_query_records: false,
  keeps_evidence: false,
  resolves: { how: "condition", condition: null, when: null },
  boundary: {
    kind: "alert_boundary",
    direction: "below",
    value: 20 * 1024 ** 3,
    unit: "bytes",
    source: "disk_size",
  },
  delay: {
    applicable: false,
    default_s: null,
    effective_s: null,
    overridden: false,
    min_s: null,
    max_s: null,
    measures: null,
  },
};

/** Installs realistic Core HTTP & WebSocket handlers on a Playwright page for testing live ui/dist. */
async function installLiveCoreStub(
  page,
  { startSignedIn = false, populated = true, fixtures = {}, edgeDns = { name: "dns.home.arpa" } } = {},
) {
  const data = { ...buildDefaultLiveFixtures(populated), ...fixtures };
  const state = {
    signedIn: startSignedIn,
    user: "admin",
    dataset: "d-layout-1",
    savedTheme: null,
    idle: "1h",
    settingsVersion: "v1",
    failDiagnostics: false,
    failUnifiWrites: false,
    failUnifiClients: false,
    unifiWritePosts: [],
    sockets: [],
    requests: [],
    putDatasetHeaders: [],
    alerts: data.alerts,
  };

  await page.routeWebSocket("**/api/ui/v1/events", (ws) => {
    state.sockets.push(ws);
    ws.send(JSON.stringify({ type: "hello", dataset: state.dataset, version: "0.2.0" }));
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
        user: state.user,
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
        user: state.user,
        provider: "local",
        created_at: "2026-11-24T01:00:00Z",
        expires_at: "2026-11-24T13:00:00Z",
        idle_timeout_s: 3600,
        id: "layout-session-1",
      });
    }
    if (apiPath === "/account" && req.method() === "GET") {
      return json(200, {
        user: state.user,
        provider: "local",
        initial_password: false,
        password_changed_at: "2026-11-24T01:00:00Z",
        theme: state.savedTheme,
        compact_rows: state.compactRows ?? false,
      });
    }
    if (apiPath === "/account/preferences" && req.method() === "PUT") {
      const body = req.postDataJSON();
      if ("theme" in body) state.savedTheme = body.theme;
      if ("compact_rows" in body) state.compactRows = body.compact_rows;
      return json(200, {
        user: state.user,
        provider: "local",
        initial_password: false,
        password_changed_at: "2026-11-24T01:00:00Z",
        theme: state.savedTheme,
        compact_rows: state.compactRows ?? false,
      });
    }
    if (apiPath === "/identity") {
      return json(200, {
        instance_id: "layout-inst-1",
        boot_id: "layout-boot-1",
        fingerprint: "SHA256:layouttest",
        dataset: state.dataset,
        version: "0.2.0",
        plain_http: false,
        lanca_zones: ["home.arpa"],
        services: { downloads: "", root: "", downloads_http: null, metrics: null, edge_api: null },
      });
    }
    if (apiPath === "/settings" && req.method() === "PUT") {
      state.putDatasetHeaders.push(req.headers()["x-picket-dataset"] ?? null);
      const body = req.postDataJSON();
      if (body?.web?.session_idle === "2h") {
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
          firewall: { grace_s: 120 },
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
    if (apiPath === "/attention" && req.method() === "GET") {
      const open = state.alerts.filter((a) => a.state !== "resolved");
      const rankOf = (s) => (s === "critical" ? 2 : s === "warning" ? 1 : 0);
      const byKind = {};
      const groups = new Map();
      for (const a of open) {
        if (a.kind) byKind[a.kind] = (byKind[a.kind] ?? 0) + 1;
        if (a.severity !== "warning" && a.severity !== "critical" && a.kind !== "feed_added") continue;
        const subject =
          a.kind === "feed_added" && a.feed_provider
            ? `provider:${a.feed_provider}`
            : (a.edge ?? a.feed ?? a.feed_provider ?? a.profile ?? a.upstream ?? a.lookup_provider ?? a.bundle ?? "");
        const key = `${a.kind}:${subject}`;
        const since = a.first_seen ?? a.last_seen ?? "";
        const existing = groups.get(key);
        if (!existing) {
          groups.set(key, { key, kind: a.kind, area: a.area, severity: a.severity, count: 1, since, alert: a });
        } else {
          existing.count += 1;
          if (since && (!existing.since || since < existing.since)) existing.since = since;
          if (rankOf(a.severity) > rankOf(existing.severity)) existing.severity = a.severity;
          if ((a.last_seen ?? "") > (existing.alert.last_seen ?? "")) existing.alert = a;
        }
      }
      return json(200, {
        alerts: [...groups.values()],
        waiting: {
          config_errors: 0,
          config_warnings: 0,
          edges_pending: 0,
          edges_pending_since: null,
          secrets_empty: 0,
          clock_synced: true,
        },
        watched: [],
        counts: {
          total: open.length,
          by_severity: {
            critical: open.filter((a) => a.severity === "critical").length,
            warning: open.filter((a) => a.severity === "warning").length,
            info: open.filter((a) => a.severity === "info").length,
          },
          by_area: {
            traffic: open.filter((a) => a.area === "traffic").length,
            lists: open.filter((a) => a.area === "lists").length,
            health: open.filter((a) => a.area === "health").length,
          },
          by_kind: byKind,
        },
        state: "ok",
      });
    }
    if (apiPath === "/config/issues" && req.method() === "GET") {
      return json(200, data.configIssues ?? []);
    }
    if (apiPath === "/alerts" && req.method() === "GET") {
      // As Core lists them: open first, then by severity, then the newest seen.
      const stateParam = url.searchParams.get("state");
      const rank = (a) => (a.state === "open" ? 0 : 3) + ["critical", "warning", "info"].indexOf(a.severity);
      const items = state.alerts
        .filter((a) => !stateParam || a.state === stateParam)
        .toSorted((a, b) => rank(a) - rank(b) || b.last_seen.localeCompare(a.last_seen) || b.id - a.id);
      return json(200, { items, next_cursor: null });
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
      if (data.alertKinds) return json(200, data.alertKinds);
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
      return json(200, { items: data.logs, next_cursor: null });
    }
    if (apiPath === "/logs/totals" && req.method() === "GET") {
      return json(200, {
        ...data.logTotals,
        from: url.searchParams.get("from") ?? relativeIso(-1440),
        to: url.searchParams.get("to") ?? relativeIso(0),
      });
    }
    if (apiPath.startsWith("/logs/") && req.method() === "GET") {
      const id = decodeURIComponent(apiPath.slice("/logs/".length));
      const detail = data.logDetails[id];
      if (!detail) return json(404, { error: { code: "not_found", message: "query record not found" } });
      return json(200, detail);
    }
    if (apiPath === "/unifi/known-devices" && req.method() === "GET") {
      return json(200, data.knownDevices);
    }
    if (apiPath === "/temp-allows" && req.method() === "GET") {
      const edgeFilter = url.searchParams.get("edge");
      const items = edgeFilter ? data.tempAllows.filter((a) => a.edge === edgeFilter) : data.tempAllows;
      return json(200, { items, next_cursor: null });
    }
    if (apiPath === "/allow-grants" && req.method() === "GET") {
      const edgeFilter = url.searchParams.get("edge");
      const items = edgeFilter ? data.allowGrants.filter((g) => g.edge === edgeFilter) : data.allowGrants;
      return json(200, { items, next_cursor: null });
    }
    if (apiPath === "/edges" && req.method() === "GET") {
      return json(200, { items: data.edges });
    }
    if (apiPath === "/edges/gw-1/status" && req.method() === "GET") {
      const edge = data.edges.find((e) => e.id === "gw-1");
      if (!edge) return json(404, { error: { code: "not_found", message: "edge not found" } });
      return json(200, { id: edge.id, ...edge.status });
    }
    if (apiPath === "/edges/gw-1/resolved" && req.method() === "GET") {
      const edge = data.edges.find((e) => e.id === "gw-1");
      if (!edge) return json(404, { error: { code: "not_found", message: "edge not found" } });
      return json(200, {
        stored: { id: "gw-1", name: "Workshop Gateway", key: "SHA256:test" },
        effective: { id: "gw-1", name: "Workshop Gateway", key: "SHA256:test", auto_update: true, firewall: { ack_wait_ms: 20 } },
        inherited: { auto_update: true, firewall: { ack_wait_ms: 20 } },
        revision: "rev-gw-1",
      });
    }
    if (apiPath === "/edge-drafts/resolve" && req.method() === "POST") {
      const inherited = { auto_update: true, firewall: { ack_wait_ms: 20 } };
      return json(200, { stored: {}, effective: inherited, inherited });
    }
    if (apiPath === "/edges/pending" && req.method() === "GET") {
      return json(200, { items: [], next_cursor: null });
    }
    if (apiPath === "/unifi/devices" && req.method() === "GET") {
      const edgeFilter = url.searchParams.get("edge");
      return json(200, edgeFilter ? data.unifiDevices.filter((d) => d.edge === edgeFilter) : data.unifiDevices);
    }
    if (apiPath === "/unifi/networks" && req.method() === "GET") {
      const edgeFilter = url.searchParams.get("edge");
      return json(200, edgeFilter ? data.unifiNetworks.filter((n) => n.edge === edgeFilter) : data.unifiNetworks);
    }
    if (apiPath === "/unifi/clients" && req.method() === "GET") {
      if (state.failUnifiClients) {
        return json(503, { error: { code: "unavailable", message: "controller client inventory unavailable" } });
      }
      const edgeFilter = url.searchParams.get("edge");
      return json(200, edgeFilter ? data.unifiClients.filter((c) => c.edge === edgeFilter) : data.unifiClients);
    }
    if (apiPath === "/unifi/bindings" && req.method() === "GET") {
      const edgeFilter = url.searchParams.get("edge");
      return json(200, edgeFilter ? data.unifiBindings.filter((b) => b.edge === edgeFilter) : data.unifiBindings);
    }
    if (apiPath === "/unifi/writes" && req.method() === "GET") {
      if (state.failUnifiWrites) {
        return json(503, { error: { code: "unavailable", message: "controller write history unavailable" } });
      }
      const edgeFilter = url.searchParams.get("edge");
      return json(200, edgeFilter ? data.unifiWrites.filter((w) => w.edge === edgeFilter) : data.unifiWrites);
    }
    if (apiPath === "/unifi/writes" && req.method() === "POST") {
      state.unifiWritePosts.push(req.postDataJSON());
      return json(202, {
        id: `w-layout-${state.unifiWritePosts.length}`,
        edge: "gw-1",
        generation: "g-1",
        op: req.postDataJSON()?.op ?? {},
        requested_at: relativeIso(0),
        state: "requested",
        error: null,
        created: null,
        reported_at: null,
        verified_read: null,
        verified_at: null,
        activation: [{ edge: "gw-1", active: false }],
      });
    }
    if (
      (apiPath === "/unifi/network-policies" ||
        apiPath === "/unifi/profile-usage" ||
        apiPath === "/unifi/controllers") &&
      req.method() === "GET"
    ) {
      return json(200, []);
    }
    if (apiPath === "/unifi/status" && req.method() === "GET") {
      return json(200, data.unifiStatus);
    }
    if (apiPath === "/bundles" && req.method() === "GET") {
      return json(200, { items: data.bundles, next_cursor: null });
    }
    if (apiPath === "/bundle-status" && req.method() === "GET") {
      return json(200, data.bundleStatuses);
    }
    if (apiPath === "/ignore-preview" && req.method() === "GET") {
      const target = "tracker.analytics.example";
      return json(200, {
        target, entry: target, subdomains: true, save_to: "manual-ignore", exists: false, reason: null,
        bundles: 1, rules: 2, feeds: 2, more: false, blocked_by: null,
      });
    }
    const explained = /^\/bundles\/([^/]+)\/explain$/.exec(apiPath);
    if (explained && req.method() === "GET") {
      return json(200, {
        bundle: explained[1],
        name: new URL(req.url()).searchParams.get("name"),
        outcome: "none",
        step: null,
        matches: [],
        partial: false,
        rewrite_order_unknown: false,
        block_cancelled_in: [],
        allow_cancelled_by: [],
        allow_leaves_answer: false,
        feed_runs: {},
        built: "same",
        represents: { kind: "current_feeds", head: null, built_at: null },
      });
    }
    if (apiPath === "/bundles/core-block/status" && req.method() === "GET") {
      const status = data.bundleStatuses.find((b) => b.bundle === "core-block");
      if (!status) return json(404, { error: { code: "not_found", message: "bundle not found" } });
      return json(200, {
        ...status,
        feed_runs: {},
        shards: [],
        ip_shards: [],
        edges: {},
        safety_checks: [],
      });
    }
    if (apiPath === "/feeds" && req.method() === "GET") {
      return json(200, { items: data.feeds, next_cursor: null });
    }
    if (apiPath === "/feed-status" && req.method() === "GET") {
      return json(200, { items: data.feedStatuses, next_cursor: null });
    }
    if (apiPath.startsWith("/feeds/") && apiPath.endsWith("/status") && req.method() === "GET") {
      const id = decodeURIComponent(apiPath.slice("/feeds/".length, -"/status".length));
      const status = data.feedStatuses.find((s) => s.feed === id);
      if (!status) return json(404, { error: { code: "not_found", message: "feed status not found" } });
      return json(200, status);
    }
    if (apiPath.startsWith("/feeds/") && apiPath.endsWith("/uses") && req.method() === "GET") {
      const bundles = ["core-block"];
      const profiles = ["default", "children", "guests", "home-office", "television"];
      return json(200, {
        blocks: profiles.map((profile) => ({ profile, bundles })),
        trials: [],
        allows: [],
        sent_to: [{ provider: "domain-reputation", profiles, bundles }],
        kept_from: [],
        ignored_in: [],
        other_bundles: ["reference-of-shared-infrastructure"],
      });
    }
    if (apiPath.startsWith("/feeds/") && apiPath.endsWith("/summaries") && req.method() === "GET") {
      const id = decodeURIComponent(apiPath.slice("/feeds/".length, -"/summaries".length));
      return json(200, data.feedSummaries[id] ?? []);
    }
    if (apiPath.startsWith("/feeds/") && apiPath.endsWith("/resolved") && req.method() === "GET") {
      const id = decodeURIComponent(apiPath.slice("/feeds/".length, -"/resolved".length));
      const feed = data.feeds.find((f) => f.id === id);
      if (!feed) return json(404, { error: { code: "not_found", message: "feed not found" } });
      return json(200, { stored: feed, effective: feed, inherited: {}, revision: `rev-feed-${id}` });
    }
    if (apiPath.startsWith("/feeds/") && (apiPath.endsWith("/runs") || apiPath.endsWith("/entries")) && req.method() === "GET") {
      return json(200, { items: [], next_cursor: null });
    }
    if (apiPath === "/feed-providers" && req.method() === "GET") {
      return json(200, { items: data.feedProviders, next_cursor: null });
    }
    if (apiPath === "/feed-provider-status" && req.method() === "GET") {
      return json(200, { items: data.feedProviderStatuses, next_cursor: null });
    }
    if (apiPath.startsWith("/feed-providers/") && apiPath.endsWith("/status") && req.method() === "GET") {
      const id = decodeURIComponent(apiPath.slice("/feed-providers/".length, -"/status".length));
      const status = data.feedProviderStatuses.find((s) => s.provider === id);
      if (!status) return json(404, { error: { code: "not_found", message: "provider status not found" } });
      return json(200, status);
    }
    if (apiPath.startsWith("/feed-providers/") && apiPath.endsWith("/checks") && req.method() === "GET") {
      const id = decodeURIComponent(apiPath.slice("/feed-providers/".length, -"/checks".length));
      return json(200, { items: data.providerChecks[id] ?? [], next_cursor: null });
    }
    if (apiPath.startsWith("/feed-providers/") && apiPath.endsWith("/listing") && req.method() === "GET") {
      return json(200, { items: [], total: 0, prefixes: [], next_cursor: null, listing: null });
    }
    if (apiPath.startsWith("/feed-providers/") && apiPath.endsWith("/skipped") && req.method() === "GET") {
      return json(200, { items: [], next_cursor: null, counts: { provider_cap: 0, install_limit: 0, pending: 0, cap: 50, limit: 100 } });
    }
    if (apiPath.startsWith("/feed-providers/") && apiPath.endsWith("/discoveries") && req.method() === "GET") {
      return json(200, {
        pending: [],
        skipped: { provider_cap: 0, install_limit: 0, pending: 0, cap: 50, limit: 100 },
        reviewed: 0,
      });
    }
    if (apiPath.startsWith("/feed-providers/") && apiPath.endsWith("/resolved") && req.method() === "GET") {
      const id = decodeURIComponent(apiPath.slice("/feed-providers/".length, -"/resolved".length));
      const provider = data.feedProviders.find((p) => p.id === id);
      if (!provider) return json(404, { error: { code: "not_found", message: "provider not found" } });
      return json(200, { stored: provider, effective: provider, inherited: {}, revision: `rev-provider-${id}` });
    }
    if (apiPath === "/secrets" && req.method() === "GET") {
      return json(200, { items: data.secrets ?? [], next_cursor: null });
    }
    if (apiPath === "/sqs-queues" || apiPath === "/sqs-queue-status") {
      return json(200, { items: [], next_cursor: null });
    }
    if (apiPath === "/feed-presets" || apiPath === "/feed-formats" || apiPath === "/download-modules" || apiPath === "/browser-lists" || apiPath === "/safety-findings") {
      return json(200, []);
    }
    if (apiPath === "/plugins") {
      return json(200, { max_size: 209_715_200, items: [LIVE_PLUGIN, BUSY_PLUGIN] });
    }
    if (apiPath === "/browser-extension") {
      return json(200, { items: [] });
    }
    if (apiPath === "/lookup-providers" && req.method() === "GET") {
      return json(200, { items: data.lookupProviders, next_cursor: null });
    }
    if (apiPath === "/lookup-provider-status" && req.method() === "GET") {
      return json(200, {
        items: data.lookupProviders.map((p) => ({
          provider: p.id,
          module: p.module ?? "dns",
          state: "active",
          retry_at: null,
          breaker: "closed",
          paused_until: null,
          calls: 0,
          errors: 0,
          error_rate: null,
          latency_ms: null,
          edge_calls: 0,
          edge_errors: 0,
          queue: 0,
          verdicts: 0,
          blocks: 0,
          last_self_test: null,
          open_alert_id: null,
          open_alert_count: 0,
          flush_state: "confirmed",
          core_active: true,
          online_edges: 0,
          offline_edges: 0,
          sync_attached: false,
        })),
        next_cursor: null,
      });
    }
    if (apiPath.startsWith("/profiles/") && apiPath.endsWith("/lookup-scopes") && req.method() === "GET") {
      const id = decodeURIComponent(apiPath.slice("/profiles/".length, -"/lookup-scopes".length));
      return json(200, { profile: id, items: [] });
    }
    if (apiPath === "/profiles" && req.method() === "GET") {
      return json(200, { items: data.profiles, next_cursor: null });
    }
    if (apiPath === "/profiles/default/resolved" && req.method() === "GET") {
      const profile = data.profiles.find((p) => p.id === "default");
      if (!profile) return json(404, { error: { code: "not_found", message: "profile not found" } });
      return json(200, {
        stored: profile,
        effective: profile,
        inherited: {},
        revision: "rev-profile-default",
      });
    }
    if (apiPath === "/profiles/default/reach" && req.method() === "GET") {
      return json(200, {
        profile: "default",
        devices: data.knownDevices.map((d) => ({
          device: d.mac,
          selected: "default",
          queries: 42,
          last_seen: relativeIso(-12),
        })),
        by_reason: data.knownDevices.length ? { default: data.knownDevices.length } : {},
        devices_total: data.knownDevices.length,
        complete: true,
        range: {
          from: url.searchParams.get("from") ?? relativeIso(-1440),
          to: url.searchParams.get("to") ?? relativeIso(0),
          step_s: 300,
          retained_from: null,
          clipped: false,
          complete: true,
          incomplete_reason: null,
        },
      });
    }
    if (apiPath === "/queues" && req.method() === "GET") {
      return json(200, []);
    }
    if (apiPath === "/trust-stores" && req.method() === "GET") {
      return json(200, { items: [], next_cursor: null });
    }
    if (apiPath === "/forward-zones" && req.method() === "GET") {
      return json(200, { items: data.forwardZones, next_cursor: null });
    }
    if (apiPath === "/instance/recovery" && req.method() === "GET") {
      return json(200, { dataset: "d-layout-1", current: null, recent: [] });
    }
    if (apiPath === "/references" && req.method() === "GET") {
      return json(200, { used_by: [], uses: [] });
    }
    if (apiPath === "/metrics" && req.method() === "GET") {
      if (typeof data.metrics === "function") {
        return json(200, data.metrics(url));
      }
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
      return json(200, {
        items: data.seenDevices,
        total: data.seenDevices.length,
        complete: true,
        next_cursor: null,
      });
    }
    if (apiPath.startsWith("/devices/") && apiPath.endsWith("/protection") && req.method() === "GET") {
      const id = decodeURIComponent(apiPath.slice("/devices/".length, -"/protection".length));
      const view = data.deviceProtection[id] ?? {
        device: id,
        complete: true,
        observed: [],
        range: {
          from: url.searchParams.get("from") ?? relativeIso(-1440),
          to: url.searchParams.get("to") ?? relativeIso(0),
          step_s: 300,
          retained_from: null,
          clipped: false,
          complete: true,
          incomplete_reason: null,
        },
      };
      return json(200, view);
    }
    if (apiPath === "/query-summary" && req.method() === "GET") {
      return json(200, {
        ...data.querySummary,
        range: {
          from: url.searchParams.get("from") ?? relativeIso(-1440),
          to: url.searchParams.get("to") ?? relativeIso(0),
          step_s: 300,
          retained_from: null,
          clipped: false,
          complete: true,
          incomplete_reason: null,
        },
      });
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
      return json(200, { items: data.upstreams, next_cursor: null });
    }
    if (apiPath === "/upstream-presets" && req.method() === "GET") {
      return json(200, []);
    }
    if (apiPath === "/upstream-groups" && req.method() === "GET") {
      return json(200, { items: data.upstreamGroups, next_cursor: null });
    }
    if (apiPath === "/upstream-group-presets" && req.method() === "GET") {
      return json(200, []);
    }
    if (apiPath === "/proxies" && req.method() === "GET") {
      return json(200, { items: data.proxies, next_cursor: null });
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
        items: data.diagnostics,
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
  const errors = attachPageErrorListeners(page);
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

test("live ui/dist checks 27 routes, unavailable pages, prototype safety, stubbed API traffic and desktop bounds", async (t) => {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  t.after(() => page.close());
  page.setDefaultTimeout(10_000);
  const errors = attachPageErrorListeners(page);
  const live = await installLiveCoreStub(page, { startSignedIn: false });

  await page.goto(liveURL + "/");
  await page.getByRole("heading", { name: "Sign in to Picket" }).waitFor();
  await page.getByLabel("Password").fill("live-secret");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Overview", level: 1 }).waitFor();
  assert.ok(live.requests.includes("POST /session"), "expected POST /session");
  assert.ok(live.requests.includes("GET /account"), "expected GET /account");
  assert.ok(live.requests.includes("GET /identity"), "expected GET /identity");
  assert.ok(live.sockets.length >= 1, "expected live /api/ui/v1/events WebSocket");

  // Verify every registered route renders with the right heading, no demo markers, and clean bounds.
  for (const [slug, heading] of ALL_PAGES) {
    const routePath = `/${slug}`;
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
    ["/forward-zones/home-lan", "Forward zones"],
    ["/forward-zones/new", "Forward zones"],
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

  assert.ok(live.requests.includes("GET /alerts"), "expected GET /alerts");
  assert.ok(live.requests.includes("GET /edges"), "expected GET /edges");
  assert.ok(live.requests.includes("GET /bundles"), "expected GET /bundles");
  assert.ok(live.requests.includes("GET /logs"), "expected GET /logs");
  assert.ok(live.requests.includes("GET /feeds"), "expected GET /feeds");
  assert.ok(live.requests.includes("GET /feed-providers"), "expected GET /feed-providers");
  assert.ok(live.requests.includes("GET /lookup-providers"), "expected GET /lookup-providers");
  assert.ok(live.requests.includes("GET /diagnostics/core"), "expected GET /diagnostics/core");
  assert.ok(live.requests.includes("GET /settings"), "expected GET /settings");
  const realErrors = errors.filter((e) => !/status of 401 \(Unauthorized\)/.test(e));
  assert.deepEqual(realErrors, []);
});

test("live alert evidence restores the implicit copy and Close copy through Back and Forward", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  page.setDefaultTimeout(5_000);
  const fixtures = buildDefaultLiveFixtures(true);
  const copy = (id) => ({ ...fixtures.logs[0], id, qname: id + ".example", lookups: [] });
  const originalId = "sample".repeat(15);
  const items = [{ ...copy("original"), id: originalId }, copy("second")];
  const live = await installLiveCoreStub(page, { startSignedIn: true, fixtures });
  Object.assign(live.alerts[0], { kind: "category_blocked", area: "traffic", count: 2 });
  await page.route("**/api/ui/v1/alerts/1/evidence**", (route) => {
    const id = new URL(route.request().url()).pathname.split("/").at(-1);
    if (id === "evidence") {
      return route.fulfill({ json: { items, total: items.length, answers: [], examples: [], counts: {}, incomplete: false, next_cursor: null } });
    }
    const item = items.find((row) => row.id === id);
    return item
      ? route.fulfill({ json: { item, answers: [] } })
      : route.fulfill({ status: 404, json: { error: { code: "not_found", message: "copy expired" } } });
  });

  const selected = (id) => page.getByRole("heading", { name: "Evidence copy · " + id, exact: true });
  const closed = () => page.getByRole("button", { name: "Close copy" }).waitFor({ state: "hidden" });
  await page.goto(liveURL + "/alerts/1/evidence");
  await selected(originalId).waitFor();
  for (const width of [320, 1280]) {
    await page.setViewportSize({ width, height: 800 });
    const fits = await selected(originalId).evaluate((heading) => {
      const header = heading.parentElement;
      const actions = header.querySelector("button").parentElement;
      return header.scrollWidth <= header.clientWidth + 1 &&
        actions.getBoundingClientRect().top >= heading.getBoundingClientRect().bottom;
    });
    assert.ok(fits, `Evidence ID and controls fit on separate lines at ${width}px`);
  }
  await page.getByRole("link", { name: /second.*example/ }).click();
  await selected("second").waitFor();
  await page.getByRole("button", { name: "Close copy" }).click();
  await closed();

  items.unshift(copy("newest"));
  live.sockets.at(-1).send(JSON.stringify({
    type: "alert",
    data: { alerts: [{ id: 1, kind: "category_blocked", state: "open", count: 3, deleted: false }], alerts_truncated: false, changes: 1 },
  }));
  await page.getByRole("link", { name: /newest.*example/ }).waitFor();
  await page.goBack();
  await selected("second").waitFor();
  await page.goBack();
  await selected(originalId).waitFor();
  await page.goForward();
  await selected("second").waitFor();
  await page.goForward();
  await closed();
  assert.equal(new URL(page.url()).pathname, "/alerts/1/evidence");
  await page.reload();
  await page.getByRole("link", { name: /newest.*example/ }).waitFor();
  await closed();

  await page.goBack();
  await selected("second").waitFor();
  await page.reload();
  await selected("second").waitFor();
  items.pop();
  await page.reload();
  await page.getByText("Evidence copy no longer retained").waitFor();
  await selected("second").waitFor();
  await page.getByRole("tab", { name: "Overview" }).click();
  await page.waitForURL(liveURL + "/alerts/1");
});

async function assertPopulatedLiveRow(page, { rowText, statusText, requireTime = false, contextLabel, timeout }) {
  const waitOpts = timeout ? { state: "visible", timeout } : { state: "visible" };
  const row = page.locator("main.workspace tbody tr", { hasText: rowText }).first();
  await row.waitFor(waitOpts);
  if (statusText) {
    await row.locator(".state", { hasText: statusText }).first().waitFor(waitOpts);
  }
  if (requireTime) {
    await row.locator("time").first().waitFor(waitOpts);
  }
  assert.deepEqual(
    await layoutBoundsViolations(page, { checkTableHorizontalFit: true }),
    [],
    contextLabel,
  );
  return row;
}

async function verifyLiveProviderPhoneFlow(page, width, { navigate = true, timeout } = {}) {
  const waitOpts = timeout ? { state: "visible", timeout } : { state: "visible" };
  if (navigate) {
    await page.goto(liveURL + "/feed-providers");
  }
  await page.getByRole("heading", { name: "Feed providers", level: 1 }).waitFor(waitOpts);
  const providerRow = await assertPopulatedLiveRow(page, {
    rowText: "GitHub Lists",
    statusText: "Failing",
    requireTime: true,
    contextLabel: `live /feed-providers at ${width}px`,
    timeout,
  });
  await providerRow.locator("a.row-link").tap();
  const inspector = page.locator("aside.inspector");
  await inspector.waitFor(waitOpts);
  await inspector.locator(".state", { hasText: "Failing" }).first().waitFor(waitOpts);
  const failedCheck = inspector.locator(".check-history li", { hasText: "Failed" }).first();
  await failedCheck.waitFor(waitOpts);
  await failedCheck.getByText("HTTP 503 Service Unavailable from upstream mirror").waitFor(waitOpts);
  await failedCheck.locator("time").first().waitFor(waitOpts);
  assert.deepEqual(await layoutBoundsViolations(page), [], `live /feed-providers/gh-lists at ${width}px`);

  // Tap the failed check timestamp trigger to verify the touch tooltip stays within the phone viewport.
  await failedCheck.locator("button.time-trigger").first().tap();
  const timeTooltip = page.getByRole("tooltip").first();
  await timeTooltip.waitFor(waitOpts);
  const tipBox = await timeTooltip.boundingBox();
  assert.ok(tipBox && tipBox.x >= -1 && tipBox.x + tipBox.width <= width + 1, `timestamp tooltip fits ${width}px`);
  await inspector.getByRole("button", { name: "Close details" }).tap();
  await inspector.waitFor({ state: "detached" });
}

async function verifyLiveFeedPhoneFlow(page, width, { timeout } = {}) {
  const waitOpts = timeout ? { state: "visible", timeout } : { state: "visible" };
  await page.goto(liveURL + "/feeds");
  await page.getByRole("heading", { name: "Feeds", level: 1 }).waitFor(waitOpts);
  const feedRow = await assertPopulatedLiveRow(page, {
    rowText: "HaGeZi Pro",
    statusText: "Checks failing",
    requireTime: true,
    contextLabel: `live /feeds at ${width}px`,
    timeout,
  });
  await feedRow.locator("a.row-link").tap();
  const inspector = page.locator("aside.inspector");
  await inspector.waitFor(waitOpts);
  await inspector.locator(".state", { hasText: "Checks failing" }).first().waitFor(waitOpts);
  await inspector.getByText("Exact domains", { exact: true }).waitFor(waitOpts);
  await inspector.locator("time").first().waitFor(waitOpts);
  assert.deepEqual(await layoutBoundsViolations(page), [], `live /feeds/hagezi-adblock-pro at ${width}px`);
  await inspector.getByRole("button", { name: "Close details" }).tap();
  await inspector.waitFor({ state: "detached" });
}

async function verifyLiveQueryPhoneFlow(page, width, { timeout } = {}) {
  const waitOpts = timeout ? { state: "visible", timeout } : { state: "visible" };
  await page.goto(liveURL + "/queries");
  await page.getByRole("heading", { name: "Queries", level: 1 }).waitFor(waitOpts);
  const queryRow = await assertPopulatedLiveRow(page, {
    rowText: "tracker.analytics.example",
    statusText: "Blocked",
    requireTime: true,
    contextLabel: `live /queries at ${width}px`,
    timeout,
  });
  await queryRow.locator("a.row-link").tap();
  const inspector = page.locator("aside.inspector");
  await inspector.waitFor(waitOpts);
  await inspector.locator(".state", { hasText: "Blocked" }).first().waitFor(waitOpts);
  await inspector.getByText("||tracker.analytics.example^").first().waitFor(waitOpts);
  assert.deepEqual(await layoutBoundsViolations(page), [], `live /queries/${LIVE_QUERY_ID} at ${width}px`);
  await inspector.getByRole("button", { name: "Close details" }).tap();
  await inspector.waitFor({ state: "detached" });
}

async function verifyLiveClientPhoneFlow(page, width, { live, timeout } = {}) {
  const waitOpts = timeout ? { state: "visible", timeout } : { state: "visible" };
  await page.goto(liveURL + "/client-devices");
  await page.getByRole("heading", { name: "Client Devices", level: 1 }).waitFor(waitOpts);
  const longRow = await assertPopulatedLiveRow(page, {
    rowText: "Engineering Architecture Workstation Primary Display",
    statusText: "Online",
    contextLabel: `live /clients at ${width}px`,
    timeout,
  });
  await page.locator("main.workspace tbody tr", { hasText: "Lab Bench Tablet" }).first().waitFor(waitOpts);
  assert.equal(
    await page.locator("main.workspace tbody tr", { hasText: "Hallway Wireless Access Point U6-Pro" }).count(),
    0,
    `UniFi AP must stay excluded from /clients at ${width}px`,
  );

  // Open long-labeled client via touch tap, check Overview, Activity, and Settings tabs.
  await longRow.locator("a.row-link").tap();
  const inspector = page.locator("aside.inspector");
  await inspector.waitFor(waitOpts);
  await inspector.getByText("eng-arch-workstation-01.lan").first().waitFor(waitOpts);
  assert.deepEqual(await layoutBoundsViolations(page), [], `live /clients/c-long overview at ${width}px`);

  await inspector.getByRole("tab", { name: "Activity" }).tap();
  await inspector.getByText("Profiles used").first().waitFor(waitOpts);
  assert.deepEqual(await layoutBoundsViolations(page), [], `live /clients/c-long activity at ${width}px`);

  await inspector.getByRole("tab", { name: "Settings" }).tap();
  const aliasInput = inspector.getByLabel("Client name");
  await aliasInput.waitFor(waitOpts);
  assert.equal(await aliasInput.inputValue(), "Engineering Architecture Workstation Primary Display");
  assert.deepEqual(await layoutBoundsViolations(page), [], `live /clients/c-long settings at ${width}px`);

  // Edit draft alias, cancel it, and verify no write is sent.
  await aliasInput.fill("Cancelled Phone Alias Draft");
  await inspector.getByRole("button", { name: "Cancel" }).tap();
  assert.equal(await aliasInput.inputValue(), "Engineering Architecture Workstation Primary Display");
  if (live) {
    assert.equal(live.unifiWritePosts.length, 0, `cancelling client alias edit must send no write at ${width}px`);
  }

  // Close inspector, open second client, close, and return to the original client.
  await inspector.getByRole("button", { name: "Close details" }).tap();
  await inspector.waitFor({ state: "detached" });

  const namedRow = page.locator("main.workspace tbody tr", { hasText: "Lab Bench Tablet" }).first();
  await namedRow.locator("a.row-link").tap();
  await inspector.waitFor(waitOpts);
  await inspector.getByText("lab-tablet-02.lan").first().waitFor(waitOpts);
  assert.deepEqual(await layoutBoundsViolations(page), [], `live /clients/c-named overview at ${width}px`);
  await inspector.getByRole("button", { name: "Close details" }).tap();
  await inspector.waitFor({ state: "detached" });

  await longRow.locator("a.row-link").tap();
  await inspector.waitFor(waitOpts);
  await inspector.getByText("eng-arch-workstation-01.lan").first().waitFor(waitOpts);
  assert.deepEqual(await layoutBoundsViolations(page), [], `live /clients/c-long return at ${width}px`);
  await inspector.getByRole("button", { name: "Close details" }).tap();
  await inspector.waitFor({ state: "detached" });
}

async function verifyPopulatedLivePhoneViewport(page, width, live) {
  const inspector = page.locator("aside.inspector");

  // 1. Overview renders populated alert before opening the mobile drawer via touch tap.
  await page.goto(liveURL + "/overview");
  await page.getByRole("heading", { name: "Overview", level: 1 }).waitFor();
  await page.getByText("Workshop gateway offline").first().waitFor({ state: "visible" });
  assert.deepEqual(await layoutBoundsViolations(page, { checkTableHorizontalFit: true }), [], `live /overview at ${width}px`);

  await page.getByRole("button", { name: /More/ }).tap();
  const drawer = page.getByRole("dialog", { name: "Navigation" });
  await drawer.waitFor({ state: "visible" });
  assert.deepEqual(await layoutBoundsViolations(page), [], `live mobile drawer open at ${width}px`);
  await drawer.getByRole("link", { name: "Feed providers" }).tap();
  await drawer.waitFor({ state: "hidden" });

  // 2–5. Populated Feed providers (with failed check & timestamp), Feeds, Queries, and Client Devices.
  await verifyLiveProviderPhoneFlow(page, width, { navigate: false });
  await verifyLiveFeedPhoneFlow(page, width);
  await verifyLiveQueryPhoneFlow(page, width);
  await verifyLiveClientPhoneFlow(page, width, { live });

  // 5. Remaining populated live tables and inspectors require concrete rendered data before measuring.
  for (const [routePath, heading, rowText, statusText, requireTime] of [
    ["/alerts", "Alerts", "Workshop gateway offline", "Open", true],
    ["/unifi-devices", "UniFi Devices", "Workshop Gateway", "Online", true],
    ["/bundles", "Bundles", "Core Blocklist", "Built", false],
    ["/upstreams", "Upstreams", "Cloudflare DoT", null, false],
    ["/upstream-groups", "Upstream groups", "Cloudflare", null, false],
    ["/proxies", "Proxies", "Lab Proxy", null, false],
    ["/plugins", "Plugins", "office_lists", "Waiting", false],
    ["/lookup-providers", "Lookup providers", "DNSBL Check", null, false],
    ["/diagnostics", "Diagnostics", "live admin endpoint ready", null, true],
  ]) {
    await page.goto(liveURL + routePath);
    await page.getByRole("heading", { name: heading, level: 1 }).waitFor();
    await assertPopulatedLiveRow(page, {
      rowText,
      statusText,
      requireTime,
      contextLabel: `live ${routePath} at ${width}px`,
    });
  }

  // Profiles and Forward zones: tap rows to open details and settings tabs.
  await page.goto(liveURL + "/profiles");
  await page.getByRole("heading", { name: "Profiles", level: 1 }).waitFor();
  const profileRow = await assertPopulatedLiveRow(page, {
    rowText: "Default",
    contextLabel: `live /profiles at ${width}px`,
  });
  await profileRow.locator("a.row-link").tap();
  await inspector.waitFor({ state: "visible" });
  await inspector.getByRole("tab", { name: "Settings" }).tap();
  await inspector.getByText("Default", { exact: true }).first().waitFor({ state: "visible" });
  assert.deepEqual(await layoutBoundsViolations(page), [], `live /profiles/default/settings at ${width}px`);
  await inspector.getByRole("button", { name: "Close details" }).tap();
  await inspector.waitFor({ state: "detached" });

  await page.goto(liveURL + "/forward-zones");
  await page.getByRole("heading", { name: "Forward zones", level: 1 }).waitFor();
  const zoneRow = await assertPopulatedLiveRow(page, {
    rowText: "home.arpa",
    contextLabel: `live /forward-zones at ${width}px`,
  });
  await zoneRow.locator("a.row-link").tap();
  await inspector.getByText("home.arpa", { exact: true }).first().waitFor({ state: "visible" });
  assert.deepEqual(await layoutBoundsViolations(page), [], `live /forward-zones/home-lan at ${width}px`);
  await inspector.getByRole("button", { name: "Close details" }).tap();
  await inspector.waitFor({ state: "detached" });

  await page.goto(liveURL + "/forward-zones/new");
  await inspector.getByText("New forward zone", { exact: true }).first().waitFor({ state: "visible" });
  assert.deepEqual(await layoutBoundsViolations(page), [], `live /forward-zones/new at ${width}px`);

  await page.goto(liveURL + "/status");
  await page.getByRole("heading", { name: "System status", level: 1 }).waitFor();
  await page.getByText("Background jobs").first().waitFor({ state: "visible" });
  await page.getByText("v0.2.0").first().waitFor({ state: "visible" });
  assert.deepEqual(await layoutBoundsViolations(page), [], `live /status at ${width}px`);

  await page.goto(liveURL + "/settings");
  await page.getByRole("heading", { name: "Settings", level: 1 }).waitFor();
  await page.getByText("DNSSEC audit").first().waitFor({ state: "visible" });
  assert.deepEqual(await layoutBoundsViolations(page), [], `live /settings at ${width}px`);

  await page.goto(liveURL + "/administration");
  await page.getByRole("heading", { name: "Administration", level: 1 }).waitFor();
  await page.getByRole("textbox", { name: "Idle timeout" }).waitFor({ state: "visible" });
  assert.deepEqual(await layoutBoundsViolations(page), [], `live /admin at ${width}px`);
}

test("a plugin with 100 providers names a few, says how many more, and shows all on demand", async (t) => {
  for (const width of [320, 390, 1366]) {
    const page = await browser.newPage({ viewport: { width, height: 844 } });
    t.after(() => page.close());
    await installLiveCoreStub(page, { startSignedIn: true });
    await page.goto(liveURL + "/plugins");
    const row = page.locator(".grid tbody tr").filter({ hasText: "partner_lists" });
    await row.waitFor();
    if (width > 1000) {
      const cell = await row.locator(".names-cell").boundingBox();
      const more = await row.getByText("+98 more").boundingBox();
      assert.ok(cell && more && more.x + more.width <= cell.x + cell.width + 1, "the number stays in the cell");
      const names = await row.locator(".names-cell > span").evaluateAll((all) => all.map((n) => n.getBoundingClientRect().width));
      assert.ok(names.length === 2 && names.every((w) => w >= 40), `two names can be seen: ${names}`);
    }
    assert.deepEqual(await layoutBoundsViolations(page, { checkTableHorizontalFit: true }), [], `the list at ${width}px`);
    await page.goto(liveURL + "/plugins/partner_lists/settings");
    await page.getByRole("button", { name: "Remove plugin" }).click();
    const dialog = page.getByRole("dialog", { name: "Remove partner_lists?" });
    await dialog.getByRole("button", { name: "+97 more" }).click();
    await dialog.getByText("Partner 100 threat-list").waitFor();
    assert.deepEqual(await layoutBoundsViolations(page), [], `the removal at ${width}px`);
    await dialog.getByRole("button", { name: "Remove", exact: true }).scrollIntoViewIfNeeded();
    assert.ok(await dialog.getByRole("button", { name: "Remove", exact: true }).isVisible());
  }
});

test("inspector controls stand out against both settings cards and the bare panel", async (t) => {
  const page = await browser.newPage({ viewport: { width: 320, height: 844 } });
  t.after(() => page.close());
  const live = await installLiveCoreStub(page, { startSignedIn: true });
  for (const theme of ["dark", "light"]) {
    live.savedTheme = theme;
    await page.goto(liveURL + "/bundles/core-block/settings");
    await page.locator(`html[data-theme="${theme}"]`).waitFor();
    const card = page.locator("section").filter({ has: page.getByRole("heading", { name: "Bundle settings" }) });
    await card.getByText("Pattern budget", { exact: true }).click();
    const background = await card.evaluate((el) => getComputedStyle(el).backgroundColor);
    const name = card.getByRole("textbox", { name: "Name" });
    const bounds = await name.boundingBox();
    assert.notEqual(await name.evaluate((el) => getComputedStyle(el).backgroundColor), background);
    for (const label of ["Memory cap (MiB)", "Pattern budget (MiB)"]) {
      const input = card.getByRole("spinbutton", { name: label });
      const box = await input.boundingBox();
      assert.equal(box.x, bounds.x);
      assert.equal(box.width, bounds.width);
      assert.notEqual(await input.evaluate((el) => getComputedStyle(el).backgroundColor), background);
    }
    await page.goto(liveURL + "/forward-zones/home-lan/settings");
    await page.locator(`html[data-theme="${theme}"]`).waitFor();
    const panel = page.locator("aside.inspector");
    const surface = await panel.evaluate((el) => getComputedStyle(el).backgroundColor);
    for (const label of ["DNS zone", "Upstream group"]) {
      const input = panel.getByLabel(label, { exact: true });
      assert.notEqual(await input.evaluate((el) => getComputedStyle(el).backgroundColor), surface);
    }
  }
});

test("live inspector tabs and scrolling match Query details", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  page.setDefaultTimeout(5_000);
  const fixtures = buildDefaultLiveFixtures(true);
  fixtures.secrets = [{ name: "sample", display_name: "Sample", source: "local", writable: true, has_value: true, edges: [] }];
  await installLiveCoreStub(page, { startSignedIn: true, fixtures });
  const store = { id: "roots", name: "Default roots", mozilla_roots: true, certificates: [] };
  const queue = { id: "updates", name: "Updates", queue_url: "https://queue.example/updates" };
  for (const [api, item] of [["trust-stores", store], ["sqs-queues", queue]]) {
    await page.route("**/api/ui/v1/" + api + "?*", (route) => route.fulfill({ json: { items: [item], next_cursor: null } }));
  }
  await page.route("**/api/ui/v1/sqs-queues/updates/status", (route) => route.fulfill({
    json: { queue: "updates", polled: true, subscribers: [], received: 0, matched: 0, unmatched: 0, unreadable: 0 },
  }));
  const inspector = page.locator("aside.inspector");
  for (const width of [320, 1280]) {
    await page.setViewportSize({ width, height: 380 });
    let reference;
    for (const path of [
      "/queries/" + LIVE_QUERY_ID, "/forward-zones/home-lan", "/proxies/px-1", "/trust-stores/roots", "/secrets/sample", "/sqs-queues/updates",
    ]) {
      await page.goto(liveURL + path);
      const panel = inspector.getByRole("tabpanel", { name: "Overview" });
      await panel.waitFor();
      await page.evaluate(() => document.fonts.ready);
      const geometry = await panel.evaluate((el) => {
        const tabs = el.closest(".detail-tabs").querySelector(".tabs");
        const parent = el.closest("aside").getBoundingClientRect();
        const tabBox = tabs.getBoundingClientRect();
        const style = getComputedStyle(el);
        const inset = el.getBoundingClientRect().left - parent.left + el.clientLeft + parseFloat(style.paddingLeft);
        el.scrollTop = el.scrollHeight;
        return {
          tabLeft: tabBox.left - parent.left, tabRight: parent.right - tabBox.right, inset,
          scroll: el.scrollTop > 0, fixed: tabs.getBoundingClientRect().top === tabBox.top,
          extraScroller: !!el.parentElement.closest(".tab-body"),
        };
      });
      reference ??= geometry;
      assert.ok(geometry.scroll && geometry.fixed && !geometry.extraScroller, path);
      assert.deepEqual(geometry, reference, path);
    }
  }
});

test("system switches have one clickable label and space for controls, explanations and reset", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  page.setDefaultTimeout(5_000);
  await installLiveCoreStub(page, { startSignedIn: true });
  await page.goto(liveURL + "/settings");
  const settings = page.locator(".system-settings");
  const toggle = (name) => settings.getByRole("switch", { name, exact: true });
  const clickLabel = async (name) => {
    const label = settings.getByText(name, { exact: true });
    const before = await toggle(name).getAttribute("aria-checked");
    assert.equal(await label.count(), 1, name);
    await label.click();
    assert.notEqual(await toggle(name).getAttribute("aria-checked"), before, name);
  };
  const audit = "Enable DNSSEC audit";
  const negative = "Check negative answers";
  const controls = ["Cross-check unsigned answers", negative, "Check sinkhole answers", "Enable metrics endpoint"];
  for (const name of controls) await clickLabel(name);
  await page.evaluate(() => document.fonts.ready);
  for (const width of [1280, 320]) {
    await page.setViewportSize({ width, height: 820 });
    for (const name of [...controls, audit]) {
      if (name === audit) await clickLabel(audit);
      const row = settings.getByRole("group", { name: name + " · Overridden" });
      const caption = await row.locator(".field-source").boundingBox();
      const control = await toggle(name).boundingBox();
      const reset = await row.getByRole("button", { name: "Reset " + name + " to default" }).boundingBox();
      const box = await row.boundingBox();
      assert.ok(caption.x + caption.width <= control.x, name);
      assert.ok(reset.x >= caption.x && reset.x + reset.width <= control.x, name);
      assert.ok(Math.abs(control.x + control.width - box.x - box.width) <= 1, `${name} ends with its row`);
    }
    const status = settings.getByText("Unavailable: the DNSSEC audit is off");
    const note = await status.boundingBox();
    const field = settings.getByRole("group", { name: negative + " · Overridden" });
    const title = await field.locator(".field-source").boundingBox();
    const reset = await field.locator(".reset-field").boundingBox();
    assert.ok(note.y >= title.y + title.height || note.x >= title.x + title.width);
    assert.ok(note.y >= reset.y + reset.height || note.x >= reset.x + reset.width);
    await settings.getByRole("button", { name: "Reset " + audit + " to default" }).click();
    await toggle(negative).waitFor();
  }
});

test("Safety checks keep descriptions, overrides and controls separate on desktop and phone", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  const bundles = [{ id: "warn-common", name: "Common warninglist", purpose: "reference", feeds: [] }];
  await installLiveCoreStub(page, { startSignedIn: true, fixtures: { bundles } });
  await page.goto(liveURL + "/settings/safety");
  const safety = page.locator("#settings-safety");
  await safety.getByRole("combobox", { name: "Privacy reference bundles" }).click();
  await page.getByRole("option", { name: "Common warninglist" }).click();
  await page.keyboard.press("Escape");
  await safety.getByRole("switch", { name: "Warn when a feed blocks a major site" }).click();
  await page.evaluate(() => document.fonts.ready);

  for (const width of [1620, 320]) {
    await page.setViewportSize({ width, height: 844 });
    assert.ok(await safety.locator("form").evaluate((el) => el.scrollWidth <= el.clientWidth));
    for (const label of ["Privacy", "Major sites"]) {
      const row = safety.getByRole("group", { name: label + " · Overridden" });
      const description = await row.locator(".field-description").boundingBox();
      const status = await row.getByText("Overridden").boundingBox();
      const control = await row.getByRole(label === "Privacy" ? "combobox" : "switch").boundingBox();
      const reset = await row.getByRole("button", { name: "Reset " + label + " to default" }).boundingBox();
      assert.equal(description.x, status.x);
      assert.ok(description.y + description.height <= status.y);
      assert.ok(control.x >= status.x + status.width || control.y >= status.y + status.height);
      assert.ok(reset.x + reset.width <= control.x || reset.y + reset.height <= control.y);
    }
  }
});

test("temporary allow limits span the inspector field below the switch and its status", async (t) => {
  const { profiles } = buildDefaultLiveFixtures(true);
  profiles[0].temporary_allows = { self_service: true, ips: false, max_duration: "1h" };
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  t.after(() => page.close());
  await installLiveCoreStub(page, { startSignedIn: true, fixtures: { profiles } });
  await page.goto(liveURL + "/profiles/default/settings");
  const field = page.getByRole("group", { name: "Temporary allows · Overridden" });
  const main = field.getByRole("switch", { name: "Temporary allows" });
  const longest = field.getByRole("combobox", { name: "Longest allow" });
  const addresses = field.getByRole("switch", { name: "Include IP addresses" });
  await longest.waitFor();
  await page.evaluate(() => document.fonts.ready);
  for (const width of [390, 320]) {
    await page.setViewportSize({ width, height: 844 });
    const bounds = await field.boundingBox();
    const choice = await longest.boundingBox();
    const toggle = await main.boundingBox();
    const second = await addresses.boundingBox();
    const reset = await field.getByRole("button", { name: "Reset Temporary allows to default" }).boundingBox();
    assert.ok(Math.abs(choice.width - bounds.width) <= 1);
    assert.ok(choice.y >= Math.max(toggle.y + toggle.height, reset.y + reset.height));
    assert.ok(second.y >= choice.y + choice.height);
    // Both switches end at the same edge.
    assert.ok(Math.abs(second.x + second.width - toggle.x - toggle.width) <= 1);
    assert.ok(reset.x + reset.width <= toggle.x);
    assert.ok(Math.abs(toggle.x + toggle.width - bounds.x - bounds.width) <= 1);
  }
});

test("live long profiles and populated network and secret names fit in both themes", async (t) => {
  const fixtures = buildDefaultLiveFixtures(true);
  const profiles = [
    ...fixtures.profiles,
    { ...fixtures.profiles[1], id: "research", name: "Work & Research Protection Profile" },
    { ...fixtures.profiles[2], id: "restricted", name: "Kids Restricted Hours" },
  ];
  const unifiNetworks = [
    ...fixtures.unifiNetworks,
    { ...fixtures.unifiNetworks[0], id: "net-west", name: "West Workshop Office Network", vlan: 20, bindings: [] },
  ];
  const secrets = ["East", "West"].map((site) => ({
    name: site.toLowerCase() + "-key",
    display_name: site + " Workshop Credential",
    source: "local",
    writable: true,
    has_value: true,
    edges: [],
    updated_at: relativeIso(-90),
  }));
  const failures = [];
  for (const width of [320, 390, 1280]) {
    const phone = width < 600;
    const page = await browser.newPage({ isMobile: phone, hasTouch: phone, viewport: { width, height: 844 } });
    t.after(() => page.close());
    page.setDefaultTimeout(5_000);
    const live = await installLiveCoreStub(page, { startSignedIn: true, fixtures: { profiles, unifiNetworks, secrets } });
    for (const theme of ["light", "dark"]) {
      live.savedTheme = theme;
      for (const [route, name, other, id] of [
        ["profiles", "Work & Research Protection Profile", "Kids Restricted Hours", "research"],
        ["networks", "West Workshop Office Network", "Main Workshop Office Network", "net-west"],
        ["secrets", "West Workshop Credential", "East Workshop Credential", "west-key"],
      ]) {
        await page.goto(liveURL + "/" + route);
        await page.locator(`html[data-theme="${theme}"]`).waitFor();
        const rows = page.locator("main.workspace tbody a.row-link");
        const link = rows.filter({ hasText: name });
        await link.waitFor();
        await rows.filter({ hasText: other }).waitFor();
        const issues = await layoutBoundsViolations(page, { checkTableHorizontalFit: true });
        failures.push(...issues.map((issue) => `${route} ${width}px ${theme}: ${issue}`));
        if (phone) {
          await link.tap();
          await page.waitForURL(liveURL + "/" + route + "/" + id);
          await page.locator("aside.inspector").getByText(name, { exact: false }).first().waitFor();
        }
      }
    }
  }
  assert.deepEqual(failures, []);
});

test("the mark of a disabled network stays in sight beside a name that is cut off", async (t) => {
  const fixtures = buildDefaultLiveFixtures(true);
  const name = "Workshop network with a long descriptive name for the upstairs annex";
  const unifiNetworks = [...fixtures.unifiNetworks, { ...fixtures.unifiNetworks[0], id: "net-annex", name, enabled: false }];
  for (const width of [1440, 1100, 390]) {
    const page = await browser.newPage({ viewport: { width, height: 844 } });
    t.after(() => page.close());
    page.setDefaultTimeout(10_000);
    await installLiveCoreStub(page, { startSignedIn: true, fixtures: { unifiNetworks } });
    await page.addInitScript(() => localStorage.setItem("picket.demo.data-set", "full"));
    for (const url of [liveURL + "/networks", demoURL + "#networks?q=VLAN"]) {
      await page.goto(url);
      const mark = page.locator("main.workspace tbody td:first-child .state").filter({ hasText: /^Disabled$/ }).first();
      await mark.waitFor();
      // The demo's disabled networks have short names.
      if (url.startsWith(demoURL)) await mark.locator("xpath=ancestor::td").locator(".name > span").last().evaluate((el, text) => { el.textContent = text; }, name);
      const cut = await mark.evaluate((el) => {
        const own = el.getBoundingClientRect();
        for (let box = el.parentElement; box; box = box.parentElement) {
          const { left, right } = box.getBoundingClientRect();
          if (getComputedStyle(box).overflowX !== "visible" && (own.left < left - 0.5 || own.right > right + 0.5)) return box.outerHTML.slice(0, 120);
        }
        return null;
      });
      assert.equal(cut, null, `${url} at ${width}px`);
      assert.deepEqual(await layoutBoundsViolations(page), [], `${url} at ${width}px`);
    }
  }
});

test("a search result keeps its name and its mark beside a long provider name on phones", async (t) => {
  const fixtures = buildDefaultLiveFixtures(true);
  const feedProviders = [{ ...fixtures.feedProviders[0], id: "community", name: "Community threat intelligence lists", enabled: false }];
  const feeds = [["Newly registered domains", true], ["Phishing campaigns of the last hours", true], ["Cryptominers", false]]
    .map(([name, enabled], i) => ({ ...fixtures.feeds[0], id: `feed-${i}`, name, enabled, provider: "community" }));
  for (const width of [390, 320]) {
    const page = await browser.newPage({ isMobile: true, hasTouch: true, viewport: { width, height: 844 } });
    t.after(() => page.close());
    page.setDefaultTimeout(10_000);
    await installLiveCoreStub(page, { startSignedIn: true, fixtures: { feeds, feedProviders } });
    await page.goto(liveURL + "/feeds");
    await page.getByRole("button", { name: "Search Picket" }).click();
    await page.getByLabel("Search everywhere").fill("community");
    const results = page.locator(".finder .matches a").filter({ hasText: /isabled/ });
    await results.nth(feeds.length).waitFor();
    const measured = await results.evaluateAll((rows) => rows.map((row) => {
      const panel = row.closest(".finder").getBoundingClientRect();
      const [name, detail] = [row.querySelector(":scope > span"), row.querySelector(":scope > small")];
      const inside = [name, detail, detail.querySelector(".state")].every((el) => {
        const { left, right } = el.getBoundingClientRect();
        return left >= panel.left && right <= panel.right && el.scrollWidth <= el.clientWidth + 1;
      });
      return { text: name.textContent, readable: name.getBoundingClientRect().width >= 64, inside };
    }));
    for (const { text, readable, inside } of measured) assert.deepEqual({ readable, inside }, { readable: true, inside: true }, `${text} at ${width}px`);
  }
});

test("long names are whole in link rows and on phones, and desktop rows keep one line with a title", async (t) => {
  const names = [
    "ET Open web client attacks (alerts)",
    "ET Open web server attacks (alerts)",
    "ET Open botnet command and control (alerts)",
    "ET Open botnet command and control by port (alerts)",
    "x".repeat(128),
  ];
  const base = buildDefaultLiveFixtures(true);
  const feeds = names.map((name, i) => ({ ...base.feeds[0], id: `feed-${i}`, name }));
  const bundles = [{ ...base.bundles[0], feeds: feeds.map((f) => ({ feed: f.id })) }];
  const cut = (texts) => texts.evaluateAll((els) => els
    .filter((el) => el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1)
    .map((el) => el.textContent));
  for (const width of [320, 1280]) {
    const phone = width < 600;
    const page = await browser.newPage({ isMobile: phone, hasTouch: phone, viewport: { width, height: 844 } });
    t.after(() => page.close());
    page.setDefaultTimeout(10_000);
    const upstreamGroups = names.map((name, i) => ({ ...base.upstreamGroups[0], id: `group-${i}`, name }));
    const forwardZones = names.map((_, i) => ({ ...base.forwardZones[0], id: `zone-${i}`, zone: `z${i}.home.arpa`, group: `group-${i}` }));
    await installLiveCoreStub(page, { startSignedIn: true, fixtures: { feeds, bundles, upstreamGroups, forwardZones } });

    await page.goto(liveURL + "/forward-zones");
    const groups = page.locator("main.workspace tbody td:nth-child(2)");
    await groups.filter({ hasText: names[0] }).waitFor();
    assert.deepEqual(await groups.evaluateAll((els) => els.map((el) => el.title).sort()), [...names].sort());
    if (phone) assert.deepEqual(await cut(groups), []);

    await page.goto(liveURL + "/feeds");
    const listed = page.locator("main.workspace a.row-link > span");
    await listed.nth(names.length - 1).waitFor();
    assert.deepEqual(await listed.evaluateAll((els) => els.map((el) => el.title).sort()), [...names].sort());
    if (phone) {
      assert.deepEqual(await cut(listed), []);
    } else {
      const heights = await page.locator("main.workspace tbody tr").evaluateAll((rows) => rows.map((row) => row.offsetHeight));
      assert.deepEqual(new Set(heights).size, 1, `rows of different heights: ${heights}`);
    }
    assert.deepEqual(await layoutBoundsViolations(page, { checkTableHorizontalFit: true }), []);

    await page.goto(liveURL + "/bundles/core-block/feeds");
    const members = page.locator("aside.inspector .member-name strong").filter({ hasText: /ET Open|xxx/ });
    await members.nth(names.length - 1).waitFor();
    assert.deepEqual(await cut(members), []);
    assert.deepEqual(await layoutBoundsViolations(page, { checkTableHorizontalFit: true }), []);
  }

  const demo = await browser.newPage({ isMobile: true, hasTouch: true, viewport: { width: 320, height: 844 } });
  t.after(() => demo.close());
  await demo.addInitScript(() => localStorage.setItem("picket.demo.data-set", "full"));
  for (const [list, name] of [
    ["networks", "td:first-child .name > span:last-child"],
    ["profiles", "td:first-child .profile"],
    ["forward-zones", "td:nth-child(2) > .record-name"],
  ]) {
    await demo.goto(demoURL + "#" + list);
    const listed = demo.locator("main.workspace tbody " + name);
    await listed.filter({ hasText: "long descriptive name" }).first().waitFor();
    assert.deepEqual(await cut(listed), [], list);
    assert.deepEqual(await layoutBoundsViolations(demo), [], list);
  }
});

test("Import PEM is in the keyboard path for standalone and nested trust stores", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  page.setDefaultTimeout(5_000);
  const live = await installLiveCoreStub(page, { startSignedIn: true });
  // Keep file chooser interception enabled between cancel and retry.
  const choosers = [];
  page.on("filechooser", (chooser) => choosers.push(chooser));
  for (const nested of [false, true]) {
    await page.goto(liveURL + (nested ? "/upstreams" : "/trust-stores"));
    await page.getByRole("link", { name: nested ? "New upstream" : "New trust store" }).click();
    const parent = page.getByRole("dialog", { name: "New upstream" });
    if (nested) {
      await parent.getByLabel("Name", { exact: true }).fill("Unsaved upstream");
      await parent.getByRole("combobox", { name: "Trust store" }).click();
      await page.getByRole("option", { name: /Create trust store/ }).click();
    }
    const pem = page.getByRole("textbox", { name: "Additional CA certificates (PEM) (optional)" });
    await pem.click();
    await page.keyboard.press("Shift+Tab");
    const upload = page.getByLabel("Import PEM");
    assert.ok(await upload.evaluate((el) => el === document.activeElement), "Shift+Tab must reach Import PEM");
    for (const text of ["", "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----"]) {
      const chooser = page.waitForEvent("filechooser");
      await page.keyboard.press("Enter");
      await (await chooser).setFiles(text ? [{ name: "fixture.pem", mimeType: "text/plain", buffer: Buffer.from(text) }] : []);
      if (text) await page.waitForFunction(() => document.querySelector("textarea[aria-label^='Additional CA']")?.value.includes("AQID"));
      assert.equal((await pem.inputValue()).trim(), text);
      assert.ok(await upload.evaluate((el) => el === document.activeElement));
    }
    await page.keyboard.press("Tab");
    assert.ok(await pem.evaluate((el) => el === document.activeElement));
    if (nested) {
      await page.getByRole("dialog", { name: "New trust store" }).getByRole("button", { name: "Cancel" }).click();
      assert.equal(await parent.getByLabel("Name", { exact: true }).inputValue(), "Unsaved upstream");
    }
  }
  assert.equal(choosers.length, 4);
  assert.ok(choosers.every((chooser) => !chooser.isMultiple()));
  assert.deepEqual(live.requests.filter((req) => /^(POST|PUT) \/(upstreams|trust-stores)/.test(req)), []);
});

test("startup, alert rows and inspector reserve space while requests are pending", async (t) => {
  for (const width of [1280, 320]) {
    const page = await browser.newPage({ viewport: { width, height: 820 }, reducedMotion: "reduce" });
    t.after(() => page.close());
    await installLiveCoreStub(page, { startSignedIn: true });
    const session = Promise.withResolvers();
    const list = Promise.withResolvers();
    const details = Promise.withResolvers();
    for (const [path, gate] of [["session", session], ["alerts", list], ["alerts/1", details]]) {
      await page.route((url) => url.pathname === `/api/ui/v1/${path}`, async (route) => {
        await gate.promise;
        await route.fallback();
      });
    }
    try {
      await page.goto(liveURL + "/alerts");
      const startup = page.locator(".startup");
      await startup.getByText("Checking your session with Picket Core…").waitFor();
      assert.equal(await page.locator("main.workspace, input, button, a").count(), 0);
      const frame = await startup.locator(".startup-body").boundingBox();
      assert.equal(await startup.evaluate((el) => el.scrollWidth), width);
      assert.equal(await startup.evaluate((el) => el.getAnimations({ subtree: true }).length), 0);
      session.resolve();

      const pendingRows = page.locator("main.workspace .loading-list");
      await pendingRows.waitFor();
      assert.deepEqual(await page.locator("main.workspace").boundingBox(), frame);
      const first = await pendingRows.locator(".loading-row").first().boundingBox();
      list.resolve();
      const row = page.locator(".grid.alerts tbody tr").first();
      await row.waitFor();
      assert.equal((await row.boundingBox()).y, first.y);

      await row.locator("a.row-link").click();
      const panel = page.locator("aside.inspector");
      await panel.locator(".loading-panel").waitFor();
      const bounds = await panel.boundingBox();
      details.resolve();
      await panel.getByText("Workshop gateway offline").first().waitFor();
      assert.deepEqual(await panel.boundingBox(), bounds);
      assert.equal(await panel.locator(".loading-panel").count(), 0);
    } finally {
      session.resolve();
      list.resolve();
      details.resolve();
    }
  }
});

test("System status and gateway Performance keep their place when metrics arrive", async (t) => {
  const MIB = 1024 * 1024;
  const GIB = 1024 * MIB;
  const core = {
    core_host_cpu_busy_ratio: 0.2, core_host_cpu_count: 4, core_cpu_ms: 60_000, core_host_mem_size: 4096 * MIB,
    core_host_mem_available: 2048 * MIB, core_rss: 256 * MIB, core_cgroup_mem_limit: 512 * MIB,
    core_disk_size: 100 * GIB, core_disk_free: 40 * GIB, core_disk_used: 15 * GIB,
  };
  const gateway = {
    cache_hits: 90, cache_misses: 10, "latency_us.p50": 4000, "latency_us.p99": 9000, host_cpu_busy_ratio: 0.2,
    host_cpu_count: 4, host_mem_size: 4096 * MIB, mem_available: 2048 * MIB, cgroup_mem_limit: 512 * MIB,
    "cpu_ms.edge": 30_000, "cpu_ms.helper": 3000, rss: 128 * MIB, "cgroup_mem.helper_rss": 16 * MIB,
  };
  const metrics = (url) => {
    const step_s = 300;
    const end = Math.floor(Date.parse(url.searchParams.get("to")) / (step_s * 1000)) * step_s;
    const edge = url.searchParams.get("edge") === "each" ? null : url.searchParams.get("edge");
    const line = ([name, value]) => ({
      name, labels: {}, edge, points: [[end - 2 * step_s, value], [end - step_s, value]],
    });
    return {
      step_s,
      series: Object.entries(edge ? gateway : core).map(line),
      range: {
        from: url.searchParams.get("from"), to: url.searchParams.get("to"), step_s,
        retained_from: null, clipped: false, complete: true, incomplete_reason: null,
      },
    };
  };
  for (const width of [1280, 430]) {
    const page = await browser.newPage({ viewport: { width, height: 1600 }, reducedMotion: "reduce" });
    t.after(() => page.close());
    await installLiveCoreStub(page, { startSignedIn: true, fixtures: { metrics, alertKinds: [LOW_DISK_ALERT_KIND] } });
    let arrival = Promise.withResolvers();
    await page.route("**/api/ui/v1/metrics?*", async (route) => {
      await arrival.promise;
      await route.fallback();
    });
    for (const [path, scope, slider, charts] of [
      ["/status", ".system-status details[open]", "Host Disk used", 3],
      ["/unifi-devices/gw-1/performance", "aside.inspector .tab-body:visible", "Router Memory", 4],
    ]) {
      arrival = Promise.withResolvers();
      const card = page.locator(scope);
      const boxes = () => card.locator(".facts > div, .resource-key, .edge-metric, .edge-metric .bars").evaluateAll(
        (els) => els.map((el) => {
          const { x, y, width: w, height } = el.getBoundingClientRect();
          return [x, y, w, height].map(Math.round);
        }),
      );
      try {
        await page.goto(liveURL + path);
        await card.getByText("Loading memory…").waitFor();
        await page.evaluate(() => document.fonts.ready);
        assert.equal(await card.locator(".chart-loading").count(), charts);
        // The legend says what is coming, and no reading is shown before there is one.
        assert.equal(await card.getByRole("button", { name: "Other" }).isDisabled(), true);
        assert.equal(await card.getByText(/^(0|—|None)$/).count(), 0);
        const pending = await boxes();
        arrival.resolve();
        await card.getByRole("slider", { name: slider }).waitFor();
        assert.equal(await card.locator(".placeholder").count(), 0);
        assert.deepEqual(await boxes(), pending, `${path} at ${width}px`);
      } finally {
        arrival.resolve();
      }
    }
  }
});

test("charts stop their grid where there is no data, and every gap explains itself to pointer, touch and keyboard", async (t) => {
  const step_s = 300;
  // 48 steps of record changes: none before the first reading, a gap of one step, and quiet steps around it.
  const count = 48;
  const end = Math.floor(Date.now() / (step_s * 1000)) * step_s;
  const start = end - count * step_s;
  const [firstReading, gap] = [20, 35];
  const metrics = (url) => ({
    step_s,
    series: [["core_disk_used", () => 4096], ["feed_records_added", (i) => (i === 40 ? 8 : 0)]].map(([name, value]) => ({
      name, labels: {}, edge: null,
      points: Array.from({ length: count }, (_, i) => [start + i * step_s, i < firstReading || i === gap ? null : value(i)]),
    })),
    range: {
      from: url.searchParams.get("from"), to: url.searchParams.get("to"), step_s,
      retained_from: null, clipped: false, complete: true, incomplete_reason: null,
    },
  });
  const iso = (step) => new Date((start + step * step_s) * 1000).toISOString();

  await Promise.all([[1280, "dark"], [390, "light"], [320, "dark"]].map(async ([width, colorScheme]) => {
    const at = `at ${width}px`;
    const page = await browser.newPage({ viewport: { width, height: 900 }, colorScheme, hasTouch: true, reducedMotion: "reduce" });
    t.after(() => page.close());
    await installLiveCoreStub(page, { startSignedIn: true, fixtures: { metrics } });
    await page.route("**/api/ui/v1/coverage", (route) => route.fulfill({
      json: { query_logs: {}, dnssec_results: {}, alerts: {}, metrics: { retained_from: iso(firstReading), retention_s: 604_800, sample_s: 30 } },
    }));
    await page.goto(`${liveURL}/overview?from=${iso(0)}&to=${iso(count)}`);
    const chart = page.locator(".record-changes").getByRole("slider");
    await chart.getByText("No data yet").waitFor();
    await chart.scrollIntoViewIfNeeded();
    assert.deepEqual(await layoutBoundsViolations(page), [], at);

    const look = (selector, index) => chart.locator(selector).nth(index).evaluate((el) => {
      const { borderTopColor, borderTopWidth, backgroundImage, backgroundSize } = getComputedStyle(el);
      return { frame: Number.parseFloat(borderTopWidth) > 0 && borderTopColor !== "rgba(0, 0, 0, 0)", backgroundImage, backgroundSize };
    });
    // A quiet step keeps the frame and the grid. The two parts without data have a dotted baseline alone.
    const quiet = await look(":scope > .bucket", 0);
    assert.equal(quiet.frame, true, at);
    assert.equal(quiet.backgroundSize, "100% 1px", at);
    assert.equal(await chart.locator(".missing").count(), 2, at);
    for (const index of [0, 1]) {
      const missing = await look(".missing", index);
      assert.equal(missing.frame, false, at);
      assert.equal(missing.backgroundSize, "4px 1px", at);
      assert.notEqual(missing.backgroundImage, "none", at);
    }
    // Each step is as wide as any other, and the label is inside its area.
    const widths = await chart.locator(".bucket").evaluateAll((els) => els.map((el) => el.getBoundingClientRect().width));
    assert.ok(Math.max(...widths) - Math.min(...widths) < 0.1, at);
    const [label, area] = [await chart.locator(".missing-label").boundingBox(), await chart.locator(".missing").first().boundingBox()];
    assert.ok(label.x >= area.x && label.x + label.width <= area.x + area.width, at);

    const box = await chart.boundingBox();
    const x = (step) => box.x + (box.width * (step + 0.5)) / count;
    const tip = chart.locator(".chart-tip");
    await page.mouse.move(x(gap), box.y + 20);
    await tip.getByText("Data unavailable").waitFor();
    await page.mouse.move(x(gap + 1), box.y + 20);
    await tip.getByText("Changes").waitFor();
    await page.touchscreen.tap(x(gap), box.y + 20);
    await tip.getByText("Data unavailable").waitFor();
    await page.touchscreen.tap(x(3), box.y + 20);
    await tip.getByText("No data yet").waitFor();
    await chart.press("Home");
    for (let i = 0; i < gap; i++) await chart.press("ArrowRight");
    await tip.getByText("Data unavailable").waitFor();
  }));
});

test("a lookup provider's two charts come before its actions and fit narrow screens", async (t) => {
  const profiles = ["Kids", `Guests ${"and-visitors-".repeat(6)}`].map((name, i) => ({
    id: `p-${i}`, name, dns_name: `p-${i}`, query_log: "blocked_and_problems",
    lookup_providers: [{ provider: "lp-1", timing: i ? "after_answer" : "before_answer" }],
  }));
  const at = Math.floor(Date.now() / 300_000) * 300 - 600;
  const series = [
    ["core_rss", {}, 1], ["lookup_calls", { provider: "lp-1" }, 12], ["lookup_call_ms.p50", { provider: "lp-1" }, 12.5],
    ["lookups.lp-1.call_ms.count", { provider: "lp-1" }, 1_200_000], ["lookups.lp-1.call_ms.p50", { provider: "lp-1" }, 1015.3],
  ].map(([name, labels, value]) => ({ name, labels, edge: null, points: [[at, value]], ...(name.endsWith(".p50") && { overall: value }) }));
  await Promise.all([[1280, "dark"], [390, "light"], [320, "dark"]].map(async ([width, colorScheme]) => {
    const page = await browser.newPage({ viewport: { width, height: 1400 }, colorScheme, reducedMotion: "reduce" });
    t.after(() => page.close());
    await installLiveCoreStub(page, { startSignedIn: true, fixtures: { profiles } });
    await page.route("**/api/ui/v1/metrics?*", (route) => {
      const query = new URL(route.request().url()).searchParams;
      return route.fulfill({ json: { step_s: 300, series, range: { from: query.get("from"), to: query.get("to"), step_s: 300, retained_from: null, clipped: false, complete: true, incomplete_reason: null } } });
    });
    await page.goto(`${liveURL}/lookup-providers/lp-1`);
    const cards = page.locator("aside.inspector section.section");
    const [checked, health] = ["Checked queries", "Provider health"].map((name) => cards.filter({ has: page.getByRole("heading", { name }) }));
    await checked.getByText("Allowed queries not logged").waitFor();
    await health.getByText("1,200,012").waitFor();
    await health.getByText("Gateways 1015.3 ms · Core 12.5 ms").waitFor();
    assert.deepEqual(await layoutBoundsViolations(page), [], `${width}px`);
    for (const card of [checked, health]) {
      const [ticks, facts] = [await card.locator(".ticks").boundingBox(), await card.locator(".facts").boundingBox()];
      assert.ok(facts.y - ticks.y - ticks.height >= 12, `${width}px`);
    }
    assert.ok((await checked.boundingBox()).y < (await health.boundingBox()).y, `${width}px`);
  }));
});

test("the DNSSEC outcome filter keeps its icons and full selection on narrow screens", async (t) => {
  const page = await browser.newPage({ viewport: { width: 320, height: 844 } });
  t.after(() => page.close());
  await installLiveCoreStub(page, { startSignedIn: true });
  const name = "validation".repeat(6) + ".example";
  await page.route("**/api/ui/v1/dnssec/results?*", (route) => route.fulfill({
    json: {
      items: [{ id: 1, name, qtype: "AAAA", outcome: "indeterminate", at: "2026-11-24T01:00:00Z", clients: [], edges: [], groups: [] }],
      next_cursor: null,
    },
  }));
  await page.goto(liveURL + "/status");
  await page.locator("summary", { hasText: "DNSSEC audit" }).click();
  const filter = page.getByRole("combobox", { name: "Filter DNSSEC outcomes" });
  await filter.getByText("All outcomes").waitFor();
  await filter.press("Enter");
  await page.getByRole("listbox").waitFor();
  await page.keyboard.press("End");
  const request = page.waitForRequest((r) => new URL(r.url()).searchParams.get("outcome") === "indeterminate");
  await page.keyboard.press("Enter");
  await request;
  const selected = filter.getByText("Indeterminate");
  await selected.waitFor();
  const table = page.getByRole("table", { name: "Recent DNSSEC results" });
  await table.getByText(name).waitFor();
  await page.evaluate(() => document.fonts.ready);
  for (const width of [320, 390, 1280]) {
    await page.setViewportSize({ width, height: 844 });
    const icon = await filter.locator(".lucide-funnel").boundingBox();
    const value = await selected.boundingBox();
    const arrow = await filter.locator(".lucide-chevron-down").boundingBox();
    assert.ok(icon.x + icon.width < value.x && value.x + value.width < arrow.x);
    assert.ok(await selected.evaluate((el) => el.scrollWidth <= el.clientWidth));
    const domain = await table.getByText(name).boundingBox();
    const outcome = await table.getByText("indeterminate", { exact: true }).boundingBox();
    if (width <= 390) assert.ok(outcome.y >= domain.y + domain.height);
    assert.ok(await table.locator("tbody td").evaluateAll((cells) => cells.every((el) => el.scrollWidth <= el.clientWidth)));
  }
});

test("live pages align cards, filters and tables to the same gutter as their headings", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  await installLiveCoreStub(page, { startSignedIn: true });
  const gutters = new Map();
  for (const [path, content] of [
    ["/overview", ".record-changes"],
    ["/queries", ".toolbar > .decisions"],
    ["/settings", "#settings-retention"],
    ["/browser-integration", ".browser-integration section"],
    ["/ids-integration", ".browser-integration section"],
  ]) {
    await page.goto(liveURL + path);
    const first = page.locator(content).first();
    await first.waitFor();
    for (const width of [1920, 390, 320]) {
      await page.setViewportSize({ width, height: 820 });
      const workspace = await page.locator("main.workspace").boundingBox();
      const title = await page.locator(".page-heading h1").boundingBox();
      const body = await first.boundingBox();
      const gutter = title.x - workspace.x;
      if (path === "/overview") gutters.set(width, gutter);
      assert.equal(gutter, gutters.get(width), path);
      assert.equal(body.x, title.x, path);
      if (path === "/queries") {
        const inset = await page.locator(".grid.queries th").first().evaluate((el) => parseFloat(getComputedStyle(el).paddingLeft));
        assert.equal(inset, gutter);
      } else {
        assert.equal(workspace.x + workspace.width - body.x - body.width, gutter, path);
      }
    }
  }
});

test("live Overview aligns card edges and spaces header links, including at tablet widths", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  const fixtures = buildDefaultLiveFixtures(true);
  fixtures.logTotals.most.devices = fixtures.seenDevices.map(({ id, key, queries }) => ({ id, key, count: queries }));
  fixtures.logTotals.most.profiles = [{ key: "work", count: 38 }];
  await installLiveCoreStub(page, { startSignedIn: true, fixtures });
  const retained = relativeIso(-600);
  await page.route("**/api/ui/v1/devices?*", (route) => route.fulfill({
    json: {
      items: fixtures.seenDevices.slice(0, 1), total: fixtures.seenDevices.length, complete: true,
      range: { clipped: true, from: retained, retained_from: retained, to: relativeIso(0), complete: true },
    },
  }));
  await page.goto(liveURL + "/overview");
  await page.getByRole("link", { name: "View in Queries" }).waitFor();
  await page.evaluate(() => document.fonts.ready);
  const cards = page.locator(".activity-cards .dash-card");
  await cards.first().getByRole("link", { name: /Engineering Architecture/ }).waitFor();
  await cards.last().locator(".profile").waitFor();
  const periods = cards.locator(".section-title time");
  await periods.nth(1).waitFor();
  assert.deepEqual(await periods.evaluateAll((els) => els.map((el) => el.dateTime)), [retained, retained]);
  assert.equal(await page.locator(".activity-cards").getByText(/Showing retained range|Rankings use retained/).count(), 0);
  assert.equal(await cards.first().locator(".linkrow").count(), 1);
  for (const width of [1920, 768, 399, 320]) {
    await page.setViewportSize({ width, height: 820 });
    const first = await page.locator(".record-changes").boundingBox();
    const devices = await cards.first().boundingBox();
    const profiles = await cards.last().boundingBox();
    assert.equal(devices.x, first.x);
    assert.equal(profiles.x + profiles.width, first.x + first.width);
    assert.equal(devices.width, profiles.width);
    if (width === 1920) assert.equal(devices.y, profiles.y);
    if (width <= 399) assert.ok(profiles.y > devices.y);
    assert.deepEqual(await layoutBoundsViolations(page), [], `Overview at ${width}px`);
    const actions = page.locator(".dash-card.wide .section-title");
    const range = await actions.locator("small").last().boundingBox();
    const link = await actions.getByRole("link").boundingBox();
    assert.ok(link.x >= range.x + range.width + 6 || link.y >= range.y + range.height);
    assert.equal(await cards.locator(".section-title a .lucide-arrow-up-right").count(), 2);
  }
  await page.setViewportSize({ width: 768, height: 820 });
  for (const path of ["/client-devices", "/profiles"]) {
    await page.goto(liveURL + path);
    await page.locator("tbody .row-link").first().waitFor();
    if (path === "/client-devices") {
      await page.locator(".live-pager").getByText(/active since /).waitFor();
      assert.equal(await page.getByText("Showing retained range").count(), 0);
    }
    assert.deepEqual(await layoutBoundsViolations(page, { checkTableHorizontalFit: true }), [], path);
    assert.equal(await page.locator("table.grid th, table.grid th button").evaluateAll((items) =>
      items.some((el) => el.clientWidth && el.scrollWidth > el.clientWidth + 1)), false);
  }
});

test("additional profile search keeps multiple choices on networks, clients and UniFi equipment", async (t) => {
  const page = await browser.newPage({ viewport: { width: 320, height: 820 }, hasTouch: true });
  t.after(() => page.close());
  page.setDefaultTimeout(5_000);
  const fixtures = buildDefaultLiveFixtures(true);
  fixtures.edges[0].gateway_id = "gw-dev-1";
  fixtures.profiles.push({ id: "visitors", name: "Guest devices", colour: "pink" });
  await installLiveCoreStub(page, { startSignedIn: true, fixtures });
  const inspector = page.locator("aside.inspector");
  for (const path of ["/networks/gw-1%3Anet-lan", "/client-devices/gw-1%7Cc-long", "/unifi-devices/gw-1", "/unifi-devices/dev%3Agw-1%3Aap-hall"]) {
    await page.goto(liveURL + path + "/settings");
    const picker = inspector.getByRole("combobox", { name: /^Additional / });
    await picker.tap();
    const search = page.getByLabel("Search profiles", { exact: true });
    await search.fill("guest");
    const guest = page.getByRole("option", { name: "Guest devices" });
    await guest.locator(".profile.pink").waitFor();
    await page.getByRole("option").nth(1).waitFor({ state: "hidden" });
    await guest.tap();
    await page.getByRole("option", { name: "Guest devices", selected: true }).waitFor();
    await page.getByRole("button", { name: "Done", exact: true }).tap();
    await picker.locator(".profile.pink").waitFor();
    await picker.tap();
    await page.getByRole("option", { name: "Guest devices", selected: true }).waitFor();
    if (path.startsWith("/client-devices")) {
      await page.getByRole("option", { name: "Kids", selected: true }).waitFor();
    }
    await page.keyboard.press("Escape");
    await search.waitFor({ state: "hidden" });
    assert.equal(await picker.locator(".profile.pink").innerText(), "Guest devices");
    await inspector.getByRole("button", { name: "Cancel", exact: true }).click();
  }
});

test("gateway activity reserves chart space, events wrap and settings keep units clear", async (t) => {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  t.after(() => page.close());
  const { edges } = buildDefaultLiveFixtures(true);
  const edge = edges[0];
  edge.gateway_id = "gw-dev-1";
  edge.status.alert_after_s = 90;
  edge.status.events = [{
    at: edge.status.last_seen,
    kind: "activation_completed",
    detail: { target_object: "a".repeat(64), previous_object: "b".repeat(64) },
  }];
  await installLiveCoreStub(page, { startSignedIn: true, fixtures: { edges } });
  const inspector = page.locator("aside.inspector");
  await page.goto(liveURL + "/unifi-devices/gw-1/activity");
  const chart = inspector.locator(".bars");
  await inspector.getByRole("slider", { name: /Gateway DNS activity/ }).waitFor();
  await page.evaluate(() => document.fonts.ready);
  const before = await chart.boundingBox();
  const gate = Promise.withResolvers();
  await page.route("**/api/ui/v1/logs/totals?*", async (route) => {
    await gate.promise;
    await route.fallback();
  });
  try {
    await inspector.getByRole("button", { name: "Client requests" }).click();
    await inspector.getByText("Loading client requests…").waitFor();
    assert.deepEqual(await chart.boundingBox(), before);
  } finally {
    gate.resolve();
  }
  await inspector.getByRole("slider", { name: /Client DNS requests/ }).waitFor();
  assert.deepEqual(await chart.boundingBox(), before);

  await page.goto(liveURL + "/unifi-devices/gw-1");
  await inspector.getByText("Operational details").click();
  const timing = inspector.getByText("Offline alert threshold");
  const events = inspector.getByText("Recent gateway events (1)");
  await events.click();
  const timingBox = await timing.boundingBox();
  assert.ok((await events.boundingBox()).y >= timingBox.y + timingBox.height + 6);
  await inspector.getByText(/Finished applying a version/).waitFor();
  const panel = inspector.locator(".tab-body:visible");
  assert.ok(await panel.evaluate((el) => el.scrollWidth <= el.clientWidth));

  await page.goto(liveURL + "/unifi-devices/gw-1/settings");
  const memory = inspector.locator("summary", { hasText: "Memory" });
  await memory.click();
  const name = inspector.getByLabel("Gateway name", { exact: true });
  assert.equal((await memory.boundingBox()).x, (await name.boundingBox()).x);
  const unit = inspector.locator('.unit-input[data-unit="MiB"]:visible').first();
  await unit.waitFor();
  assert.ok(await unit.evaluate((el) => {
    const input = el.querySelector("input");
    const textEnd = input.getBoundingClientRect().right - parseFloat(getComputedStyle(input).paddingRight);
    return textEnd + 4 <= el.querySelector("span").getBoundingClientRect().left;
  }));
});

test("Queries reserves space for the chart when rows arrive before totals", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  const { logTotals, logs } = buildDefaultLiveFixtures(true);
  logTotals.over_time = [{ labels: { decision: "allow" }, points: [[Date.parse(logs[0].ts) / 1000, 30]] }];
  await installLiveCoreStub(page, { startSignedIn: true, fixtures: { logTotals } });
  const gate = Promise.withResolvers();
  await page.route("**/api/ui/v1/logs/totals?*", async (route) => {
    await gate.promise;
    await route.fallback();
  });
  const chart = page.getByRole("region", { name: "Queries over time" });
  let height;
  try {
    await page.goto(liveURL + "/queries");
    await page.locator(".grid.queries tbody .row-link").first().waitFor();
    await chart.getByText("Loading query volume…").waitFor();
    await page.evaluate(() => document.fonts.ready);
    height = (await chart.boundingBox()).height;
  } finally {
    gate.resolve();
  }
  await chart.getByRole("slider").waitFor();
  assert.equal((await chart.boundingBox()).height, height);
});

const NEW_HEADER_LINKS = [
  ["unifi-devices", "New gateway"],
  ["profiles", "New profile"],
  ["forward-zones", "New forward zone"],
  ["proxies", "New proxy"],
  ["sqs-queues", "New SQS queue"],
  ["secrets", "New secret"],
  ["trust-stores", "New trust store"],
];

test("live New header links open creation routes by click, Enter and new tab, keep Back, and fit the toolbar", async (t) => {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  t.after(() => page.close());
  page.setDefaultTimeout(10_000);
  const errors = attachPageErrorListeners(page);
  await installLiveCoreStub(page, { startSignedIn: true });
  for (const [slug, name] of NEW_HEADER_LINKS) {
    const listURL = liveURL + "/" + slug;
    const createURL = listURL + "/new";
    for (const width of [1280, 320]) {
      await page.setViewportSize({ width, height: 800 });
      await page.goto(listURL);
      const newLink = link(page, name);
      await newLink.waitFor();
      assert.equal(liveURL + (await newLink.getAttribute("href")), createURL);
      const box = await newLink.evaluate((el) => {
        const css = getComputedStyle(el);
        return { height: el.getBoundingClientRect().height, minHeight: parseFloat(css.minHeight), cursor: css.cursor, underline: css.textDecorationLine };
      });
      // One line at control height, styled like the button it replaces.
      assert.deepEqual(box, { height: box.minHeight, minHeight: box.minHeight, cursor: "pointer", underline: "none" }, `${name} at ${width}px`);
      assert.deepEqual(await layoutBoundsViolations(page), [], `live /${slug} at ${width}px`);
    }

    // New tabs and windows are the browser's: the current page and its URL stay put.
    for (const click of [{ modifiers: ["ControlOrMeta"] }, { button: "middle" }]) {
      const opened = page.context().waitForEvent("page");
      await link(page, name).click(click);
      const tab = await opened;
      await tab.waitForURL(createURL);
      await tab.close();
      assert.equal(page.url(), listURL, `${name} ${JSON.stringify(click)}`);
      assert.equal(await page.locator("aside.inspector").count(), 0);
    }

    await link(page, name).focus();
    await page.keyboard.press("Enter");
    await page.waitForURL(createURL);
    await page.locator("aside.inspector").getByText(name).first().waitFor();
    await page.goBack();
    await page.waitForURL(listURL);
    await page.locator("aside.inspector").waitFor({ state: "detached" });
  }
  assert.deepEqual(errors, []);

  function link(p, label) {
    return p.locator("main.workspace").getByRole("link", { name: label, exact: true });
  }
});

// What each list has beside its title: the buttons that add a record, and what its filter opens on.
const LIST_CONTROLS = {
  "unifi-devices": [["New gateway"], []],
  networks: [[], ["State", "Profiles"]],
  profiles: [["New profile"], ["Groups", "Bundles"]],
  feeds: [["New feed", "Import feed"], ["Status", "Category"]],
  bundles: [["New bundle"], ["All purposes"]],
  "feed-providers": [["New provider"], ["All statuses"]],
  "lookup-providers": [["New lookup provider"], ["Status", "Category"]],
  upstreams: [["New upstream"], ["Protocol", "Source"]],
  "upstream-groups": [["New upstream group"], ["Strategy", "Route"]],
  "forward-zones": [["New forward zone"], ["Groups", "Profiles"]],
  "trust-stores": [["New trust store"], ["All statuses"]],
  proxies: [["New proxy"], ["All protocols"]],
  "sqs-queues": [["New SQS queue"], ["Status", "Route"]],
  secrets: [["New secret"], ["Source", "Status"]],
  plugins: [["Upload plugin"], ["Status", "Type"]],
};

async function checkListHeading(page, width, slug) {
  const [actions, filters] = LIST_CONTROLS[slug];
  const heading = page.locator(".page-heading");
  const filter = heading.getByRole("button", { name: "Filter", exact: true });
  assert.deepEqual(await layoutBoundsViolations(page), [], `${slug} at ${width}px`);
  const title = await heading.locator("h1").boundingBox();
  const box = await heading.boundingBox();
  // A long button goes below the title on a narrow screen, and starts where the title does.
  for (const name of actions) {
    const button = await heading.getByRole("link", { name, exact: true }).boundingBox();
    assert.ok(button.x > title.x + title.width || (width === 320 && button.x === title.x), `${slug}: ${name} at ${width}px`);
  }
  // The longest title, its button and the time picker leave no room for more.
  const twoLines = width === 320 || (width === 390 && slug === "lookup-providers");
  assert.ok(box.height <= (twoLines ? 110 : 80), `${slug}: heading of ${box.height}px at ${width}px`);
  if (!filters.length) return;
  // The Filter button shares the title's row, unless there are two, and its panel is on the screen.
  const button = await filter.boundingBox();
  const beside = Math.abs(button.y + button.height / 2 - title.y - title.height / 2) < 4;
  assert.ok(beside || (twoLines && box.height > 80), `${slug}: Filter beside the title at ${width}px`);
  const picker = heading.locator(".period");
  if (await picker.count()) {
    const period = await picker.boundingBox();
    assert.ok(Math.abs(button.y + button.height / 2 - period.y - period.height / 2) < 4, `${slug}: Filter beside the time at ${width}px`);
  }
  await filter.click();
  const panel = page.getByRole("dialog", { name: "Filter" });
  for (const name of filters) await panel.getByRole("button", { name, exact: true }).waitFor();
  assert.deepEqual(await layoutBoundsViolations(page), [], `${slug}: open filter at ${width}px`);
  await page.keyboard.press("Escape");
  await panel.waitFor({ state: "detached" });
}

test("live lists have their buttons and their filter beside the title", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  page.setDefaultTimeout(5_000);
  await installLiveCoreStub(page, { startSignedIn: true });
  for (const [slug, [actions, filters]] of Object.entries(LIST_CONTROLS)) {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto(liveURL + "/" + slug);
    const heading = page.locator(".page-heading");
    const filter = heading.getByRole("button", { name: "Filter", exact: true });
    for (const name of actions) await heading.getByRole("link", { name, exact: true }).waitFor();
    if (filters.length) await filter.waitFor();
    assert.equal(await filter.count(), filters.length ? 1 : 0, slug);
    assert.equal(await page.locator("main.workspace").getByRole("searchbox").count(), 0, slug);
    for (const width of [1280, 390, 320]) {
      await page.setViewportSize({ width, height: 800 });
      await checkListHeading(page, width, slug);
    }
  }
});

// A 1x1 PNG standing in for an image Core cached.
const CACHED_PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==",
  "base64",
);

test("live cached thumbnails fit primary gateway rows and inspector headers and load only from Core", async (t) => {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  t.after(() => page.close());
  page.setDefaultTimeout(10_000);
  const errors = attachPageErrorListeners(page);
  const base = buildDefaultLiveFixtures(true);
  const gatewayHash = "a".repeat(64);
  await installLiveCoreStub(page, {
    startSignedIn: true,
    fixtures: {
      edges: base.edges.map((e) => (e.id === "gw-1" ? { ...e, gateway_id: "gw-dev-1" } : e)),
      unifiDevices: base.unifiDevices.map((d) => (d.id === "gw-dev-1" ? { ...d, icon: gatewayHash } : d)),
    },
  });
  const icons = [];
  await page.route("**/api/ui/v1/unifi/icons/*", (route) => {
    icons.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: 200, contentType: "image/png", body: CACHED_PNG });
  });
  const foreign = [];
  page.on("request", (req) => {
    if (!req.url().startsWith(liveURL) && !req.url().startsWith("data:")) foreign.push(req.url());
  });
  const loaded = async (img) => {
    await img.waitFor();
    await page.waitForFunction((el) => el.complete && el.naturalWidth > 0, await img.elementHandle());
  };

  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto(liveURL + "/unifi-devices");
    const row = page.locator("main.workspace").getByRole("link", { name: "Workshop Gateway", exact: true });
    const rowArt = row.locator("img.device-art");
    await loaded(rowArt);
    assert.deepEqual(await layoutBoundsViolations(page), [], `live /unifi at ${width}px`);
    // The picture is as large as the lowest rows allow.
    assert.equal((await rowArt.boundingBox()).width, 28);

    await row.click();
    const gatewayArt = page.locator("aside.inspector .identity img.device-art");
    await loaded(gatewayArt);
    assert.equal(await gatewayArt.getAttribute("alt"), "");
    assert.deepEqual(await layoutBoundsViolations(page), [], `live /unifi/gw-1 at ${width}px`);
  }
  assert.deepEqual(
    [...new Set(icons)],
    ["/api/ui/v1/unifi/icons/" + gatewayHash],
  );
  assert.deepEqual(foreign, []);
  assert.deepEqual(errors, []);
});

test("live ui/dist populated phone layouts and touch controls fit 320px and 390px viewports", async (t) => {
  for (const width of [320, 390]) {
    const page = await browser.newPage({ isMobile: true, hasTouch: true, viewport: { width, height: 844 } });
    t.after(() => page.close());
    page.setDefaultTimeout(10_000);
    const errors = attachPageErrorListeners(page);
    const live = await installLiveCoreStub(page, { startSignedIn: true, populated: true });

    await verifyPopulatedLivePhoneViewport(page, width, live);

    assert.ok(live.requests.includes("GET /logs"), `expected GET /logs at ${width}px`);
    assert.ok(live.requests.includes(`GET /logs/${LIVE_QUERY_ID}`), `expected GET /logs/${LIVE_QUERY_ID} at ${width}px`);
    assert.ok(live.requests.includes("GET /feeds"), `expected GET /feeds at ${width}px`);
    assert.ok(live.requests.includes("GET /feed-status"), `expected GET /feed-status at ${width}px`);
    assert.ok(live.requests.includes("GET /feeds/hagezi-adblock-pro/status"), `expected GET /feeds/hagezi-adblock-pro/status at ${width}px`);
    assert.ok(live.requests.includes("GET /feed-providers"), `expected GET /feed-providers at ${width}px`);
    assert.ok(live.requests.includes("GET /feed-provider-status"), `expected GET /feed-provider-status at ${width}px`);
    assert.ok(live.requests.includes("GET /feed-providers/gh-lists/checks"), `expected GET /feed-providers/gh-lists/checks at ${width}px`);
    assert.ok(live.requests.includes("GET /unifi/clients"), `expected GET /unifi/clients at ${width}px`);
    assert.ok(live.requests.includes("GET /devices/c-long/protection"), `expected GET /devices/c-long/protection at ${width}px`);
    assert.deepEqual(errors, [], `unexpected errors at ${width}px`);
  }
});

test("live ui/dist populated Client Devices phone layouts block writes on failed reads and fit 320px and 390px", async (t) => {
  for (const width of [320, 390]) {
    const page = await browser.newPage({ isMobile: true, hasTouch: true, viewport: { width, height: 844 } });
    t.after(() => page.close());
    page.setDefaultTimeout(10_000);
    const errors = attachPageErrorListeners(page);
    const live = await installLiveCoreStub(page, {
      startSignedIn: true,
      populated: true,
      fixtures: {
        profiles: [
          { id: "default", name: "Default", upstream_group: "g-cf", forward_zones: ["home-lan"] },
          { id: "work", name: "Work & Research Protection Profile", upstream_group: "g-cf", forward_zones: ["home-lan"] },
          { id: "kids", name: "Kids Restricted Hours", upstream_group: "g-cf", forward_zones: [] },
        ],
      },
    });
    live.failUnifiWrites = true;

    await page.goto(liveURL + "/client-devices");
    await page.getByRole("heading", { name: "Client Devices", level: 1 }).waitFor({ state: "visible" });
    const longRow = await assertPopulatedLiveRow(page, {
      rowText: "Engineering Architecture Workstation Primary Display",
      statusText: "Online",
      contextLabel: `live /clients with writes error at ${width}px`,
    });
    await longRow.locator("a.row-link").tap();
    const inspector = page.locator("aside.inspector");
    await inspector.waitFor({ state: "visible" });
    await inspector.getByRole("tab", { name: "Settings" }).tap();
    await inspector.getByText("Could not read recent UniFi writes").first().waitFor({ state: "visible" });
    assert.equal(
      await inspector.getByLabel("Client name").isDisabled(),
      true,
      `alias edit must stay disabled while writes fail at ${width}px`,
    );
    assert.deepEqual(await layoutBoundsViolations(page), [], `live /clients settings writes-error at ${width}px`);

    // Switch to the second client while writes still fail; edits stay disabled and no wrong-client write occurs.
    await inspector.getByRole("button", { name: "Close details" }).tap();
    await inspector.waitFor({ state: "detached" });
    await page.locator("main.workspace tbody tr", { hasText: "Lab Bench Tablet" }).first().locator("a.row-link").tap();
    await inspector.waitFor({ state: "visible" });
    await inspector.getByRole("tab", { name: "Settings" }).tap();
    await inspector.getByText("Could not read recent UniFi writes").first().waitFor({ state: "visible" });
    assert.equal(
      await inspector.getByLabel("Client name").isDisabled(),
      true,
      `second client alias edit must stay disabled while writes fail at ${width}px`,
    );
    assert.equal(live.unifiWritePosts.length, 0, `failed writes read must never send POST /unifi/writes at ${width}px`);

    // Recover writes read via Retry and verify the control unlocks without sending any write.
    live.failUnifiWrites = false;
    await inspector.getByRole("button", { name: "Retry" }).first().tap();
    await page.waitForFunction(
      () => {
        const input = document.querySelector('aside.inspector input[aria-label="Client name"]');
        return Boolean(input && !input.hasAttribute("disabled"));
      },
      null,
      { timeout: 10_000 },
    );
    assert.equal(live.unifiWritePosts.length, 0, `recovery retry must send no write at ${width}px`);
    assert.deepEqual(await layoutBoundsViolations(page), [], `live /clients settings recovered at ${width}px`);

    const realErrors = errors.filter((e) => !/status of 503 \(/.test(e));
    assert.deepEqual(realErrors, [], `unexpected errors during writes failure at ${width}px`);
  }
});

test("live ui/dist empty states fit 320px and 390px phone viewports separately from populated checks", async (t) => {
  const emptyScreens = [
    ["/queries", "Queries", "No matching queries in this interval.", true],
    ["/feeds", "Feeds", "No feeds found.", true],
    ["/feed-providers", "Feed providers", "No feed providers configured.", true],
    ["/alerts", "Alerts", "No open alerts.", true],
    ["/client-devices", "Client Devices", "UniFi lists no client devices yet.", true],
    ["/networks", "Networks", "No UniFi networks reported yet. Connect a UniFi controller on a gateway.", true],
    ["/browser-integration", "Browser integration", "Build unavailable", false],
    ["/ids-integration", "IDS integration", "Suricata", false],
  ];

  for (const width of [320, 390]) {
    const page = await browser.newPage({ isMobile: true, hasTouch: true, viewport: { width, height: 844 } });
    t.after(() => page.close());
    page.setDefaultTimeout(10_000);
    const errors = attachPageErrorListeners(page);
    await installLiveCoreStub(page, { startSignedIn: true, populated: false });

    for (const [routePath, heading, emptyText, hasTable] of emptyScreens) {
      await page.goto(liveURL + routePath);
      await page.getByRole("heading", { name: heading, level: 1 }).waitFor();
      await page.getByText(emptyText).first().waitFor({ state: "visible" });
      if (hasTable) {
        assert.equal(await page.locator("main.workspace tbody tr").count(), 0, `${routePath} must stay empty at ${width}px`);
      }
      assert.deepEqual(
        await layoutBoundsViolations(page, { checkTableHorizontalFit: true }),
        [],
        `live empty ${routePath} at ${width}px`,
      );
    }
    assert.deepEqual(errors, [], `unexpected empty-state errors at ${width}px`);
  }
});

test("layoutBoundsViolations fails on clipped status labels and populated live checks fail when fixtures are missing", async (t) => {
  // 1. Clipping a status label (either by narrowing its table cell or constraining .state directly, where it can't wrap) must fail.
  const clipPage = await browser.newPage({ isMobile: true, hasTouch: true, viewport: { width: 320, height: 844 } });
  t.after(() => clipPage.close());
  clipPage.setDefaultTimeout(10_000);
  await installLiveCoreStub(clipPage, { startSignedIn: true, populated: true });
  await clipPage.goto(liveURL + "/feeds");
  await assertPopulatedLiveRow(clipPage, {
    rowText: "HaGeZi Pro",
    statusText: "Checks failing",
    requireTime: true,
    contextLabel: "baseline /feeds before clip check",
  });

  const cellClipStyle = await clipPage.addStyleTag({ content: ".grid.feeds .col-status { width: 24px !important; } .grid.feeds td .state { white-space: nowrap !important; }" });
  const cellClipViolations = await layoutBoundsViolations(clipPage, { checkTableHorizontalFit: true });
  assert.ok(
    cellClipViolations.some((v) => v.includes("Checks failing")),
    `expected cell-clipped status label violation, got ${JSON.stringify(cellClipViolations)}`,
  );
  await cellClipStyle.evaluate((el) => el.remove());

  const selfClipStyle = await clipPage.addStyleTag({
    content: ".grid.feeds td .state { max-width: 24px !important; white-space: nowrap !important; overflow: hidden !important; }",
  });
  const selfClipViolations = await layoutBoundsViolations(clipPage, { checkTableHorizontalFit: true });
  assert.ok(
    selfClipViolations.some((v) => v.includes("Checks failing")),
    `expected self-clipped status label violation, got ${JSON.stringify(selfClipViolations)}`,
  );
  await selfClipStyle.evaluate((el) => el.remove());

  // Also verify clipping a failed-check status label inside the provider inspector fails.
  await clipPage.goto(liveURL + "/feed-providers");
  const clipProviderRow = await assertPopulatedLiveRow(clipPage, {
    rowText: "GitHub Lists",
    statusText: "Failing",
    requireTime: true,
    contextLabel: "baseline /feed-providers before inspector clip check",
  });
  await clipProviderRow.locator("a.row-link").tap();
  await clipPage.locator("aside.inspector .check-history li", { hasText: "Failed" }).first().waitFor({ state: "visible" });
  const inspectorClipStyle = await clipPage.addStyleTag({
    content:
      "aside.inspector .check-history .row > span.red { display: inline-block !important; max-width: 18px !important; white-space: nowrap !important; overflow: hidden !important; }",
  });
  const inspectorClipViolations = await layoutBoundsViolations(clipPage);
  assert.ok(
    inspectorClipViolations.some((v) => v.includes("Failed")),
    `expected clipped inspector status label violation, got ${JSON.stringify(inspectorClipViolations)}`,
  );
  await inspectorClipStyle.evaluate((el) => el.remove());

  // 2. Removing query, feed, provider, or failed-check fixtures fails the exact same populated flow helpers.
  const emptyListsPage = await browser.newPage({ isMobile: true, hasTouch: true, viewport: { width: 320, height: 844 } });
  t.after(() => emptyListsPage.close());
  emptyListsPage.setDefaultTimeout(5_000);
  await installLiveCoreStub(emptyListsPage, {
    startSignedIn: true,
    populated: true,
    fixtures: {
      logs: [],
      feeds: [],
      feedStatuses: [],
      feedProviders: [],
      feedProviderStatuses: [],
      unifiClients: [],
      seenDevices: [],
    },
  });
  await assert.rejects(
    () => verifyLiveQueryPhoneFlow(emptyListsPage, 320, { timeout: 500 }),
    /Timeout/,
    "missing query fixture must fail verifyLiveQueryPhoneFlow",
  );
  await assert.rejects(
    () => verifyLiveFeedPhoneFlow(emptyListsPage, 320, { timeout: 500 }),
    /Timeout/,
    "missing feed fixture must fail verifyLiveFeedPhoneFlow",
  );
  await assert.rejects(
    () => verifyLiveProviderPhoneFlow(emptyListsPage, 320, { timeout: 500 }),
    /Timeout/,
    "missing provider fixture must fail verifyLiveProviderPhoneFlow",
  );
  await assert.rejects(
    () => verifyLiveClientPhoneFlow(emptyListsPage, 320, { timeout: 500 }),
    /Timeout/,
    "missing client fixture must fail verifyLiveClientPhoneFlow",
  );

  const missingCheckPage = await browser.newPage({ isMobile: true, hasTouch: true, viewport: { width: 320, height: 844 } });
  t.after(() => missingCheckPage.close());
  missingCheckPage.setDefaultTimeout(5_000);
  await installLiveCoreStub(missingCheckPage, {
    startSignedIn: true,
    populated: true,
    fixtures: { providerChecks: { "gh-lists": [] } },
  });
  await assert.rejects(
    () => verifyLiveProviderPhoneFlow(missingCheckPage, 320, { timeout: 500 }),
    /Timeout/,
    "missing failed-check fixture must fail verifyLiveProviderPhoneFlow",
  );
});

test("New provider guards dirty Escape and Close details, including after a failed child save", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  page.setDefaultTimeout(5_000);
  const live = await installLiveCoreStub(page, { startSignedIn: true });
  await page.goto(liveURL + "/feed-providers");
  const opener = page.getByRole("link", { name: "New provider" });
  const parent = page.getByRole("dialog", { name: "New feed provider" });
  const prompt = page.getByRole("alertdialog");
  const name = parent.getByLabel("Name", { exact: true });
  await opener.click();
  await name.press("Escape");
  await opener.and(page.locator(":focus")).waitFor();

  await opener.press("Enter");
  await name.fill("Keep this draft");
  await name.press("Escape");
  await prompt.getByRole("button", { name: "Keep editing" }).press("Enter");
  await name.and(page.locator(":focus")).waitFor();
  assert.equal(await name.inputValue(), "Keep this draft");

  const url = parent.getByLabel("Download URL");
  await url.fill("https://lists.example.invalid/feed.txt");
  await parent.getByRole("combobox", { name: "Credential secret (optional)" }).click();
  await page.getByRole("option", { name: "+ Create secret" }).click();
  const child = page.getByRole("dialog", { name: "New secret" });
  await child.getByLabel("Secret key", { exact: true }).fill("failed-secret");
  await child.getByLabel("Secret value", { exact: true }).fill("rejected-value");
  await page.route("**/secrets/failed-secret?*", (route) => {
    live.requests.push(route.request().method() + " /secrets/failed-secret");
    return route.fulfill({ status: 422, json: { error: { code: "invalid", message: "Refused secret" } } });
  });
  await child.getByRole("button", { name: "Create secret" }).click();
  await child.getByText("Could not create secret").waitFor();
  await child.getByRole("button", { name: "Cancel" }).click();
  await parent.getByRole("combobox", { name: "Credential secret (optional)" }).and(page.locator(":focus")).waitFor();
  assert.equal(await name.inputValue(), "Keep this draft");
  assert.equal(await url.inputValue(), "https://lists.example.invalid/feed.txt");

  const close = parent.getByRole("button", { name: "Close details" });
  await close.click();
  await prompt.getByRole("button", { name: "Keep editing" }).click();
  await close.and(page.locator(":focus")).waitFor();
  assert.equal(await name.inputValue(), "Keep this draft");
  await close.press("Enter");
  await prompt.getByRole("button", { name: "Discard changes" }).press("Enter");
  await opener.and(page.locator(":focus")).waitFor();
  await opener.click();
  assert.equal(await name.inputValue(), "");
  assert.equal(await url.inputValue(), "");
  await close.click();
  await parent.waitFor({ state: "detached" });
  assert.deepEqual(live.requests.filter((r) => /^(POST|PUT|DELETE) /.test(r)), ["PUT /secrets/failed-secret"]);
});

async function expireProviderSession(page, live) {
  await page.route(
    "**/session?activity=false",
    (route) => route.fulfill({ status: 401, json: { error: { code: "session_expired", message: "Session expired" } } }),
    { times: 1 },
  );
  await live.sockets.at(-1).close({ code: 4401 });
  await page.getByRole("heading", { name: "Session expired" }).waitFor();
  await page.locator(".action-panel").waitFor({ state: "detached" });
}

test("New provider reports a late save without closing the resumed draft", (t) => lateProviderSave(t, true));
test("New provider allows retry after a late refusal", (t) => lateProviderSave(t, false));

async function lateProviderSave(t, accepted) {
  const page = await browser.newPage();
  t.after(() => page.close());
  page.setDefaultTimeout(5_000);
  const live = await installLiveCoreStub(page, { startSignedIn: true });
  await page.goto(liveURL + "/feed-providers");
  await page.getByRole("link", { name: "New provider" }).click();
  const parent = page.getByRole("dialog", { name: "New feed provider" });
  const name = parent.getByLabel("Name", { exact: true });
  await name.fill("Pending draft");
  await parent.getByLabel("Download URL").fill("https://lists.example.invalid/pending.txt");
  const gate = Promise.withResolvers();
  let posts = 0;
  await page.route("**/feed-providers", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    posts++;
    await gate.promise;
    if (accepted) await route.fulfill({ status: 201, json: { warnings: [] } });
    else await route.fulfill({ status: 422, json: { error: { code: "invalid", message: "Save refused" } } });
  });
  const sent = page.waitForRequest((r) =>
    r.method() === "POST" && new URL(r.url()).pathname === "/api/ui/v1/feed-providers",
  );
  await parent.getByRole("button", { name: "Create provider" }).click();
  await sent;
  await expireProviderSession(page, live);
  await page.getByLabel("Password", { exact: true }).fill("test-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await parent.getByText("Checking the earlier save", { exact: true }).waitFor();
  const submit = parent.getByRole("button", { name: "Create provider" });
  assert.ok(await submit.isDisabled());
  await name.fill("Resumed draft");
  const refreshed = page.waitForResponse((r) =>
    r.request().method() === "GET" && new URL(r.url()).pathname === "/api/ui/v1/feed-providers",
  );
  gate.resolve();
  await refreshed;
  await parent.getByText(accepted ? "Provider already created" : "Provider save not confirmed", { exact: true }).waitFor();
  assert.equal(await submit.isDisabled(), accepted);
  await name.press("Escape");
  await page.getByRole("alertdialog").getByRole("button", { name: "Keep editing" }).click();
  assert.equal(await name.inputValue(), "Resumed draft");
  assert.equal(new URL(page.url()).pathname, "/feed-providers/new");
  assert.equal(posts, 1);
}

for (const boundary of ["account change", "dataset replacement", "explicit logout"]) {
  test(`New provider forgets the expired draft on ${boundary}`, async (t) => {
    const page = await browser.newPage();
    t.after(() => page.close());
    page.setDefaultTimeout(5_000);
    const live = await installLiveCoreStub(page, { startSignedIn: true });
    await page.goto(liveURL + "/feed-providers");
    const opener = page.getByRole("link", { name: "New provider" });
    const parent = page.getByRole("dialog", { name: "New feed provider" });
    const name = parent.getByLabel("Name", { exact: true });
    await opener.click();
    await name.fill("Private draft");
    await expireProviderSession(page, live);

    const signIn = async () => {
      await page.getByLabel("Password", { exact: true }).fill("test-password");
      await page.getByRole("button", { name: "Sign in" }).click();
    };
    if (boundary === "account change") {
      live.user = "other-admin";
      await signIn();
      // The address still opens the panel, with an empty form.
      await parent.waitFor();
    } else {
      // The shell can become active with a cached identity. No draft may appear yet.
      const gate = Promise.withResolvers();
      await page.route("**/identity", async (route) => {
        await gate.promise;
        await route.fallback();
      });
      await signIn();
      await page.getByRole("heading", { name: "Feed providers" }).waitFor();
      assert.equal(await parent.count(), 0);
      if (boundary === "dataset replacement") {
        live.dataset = "d-layout-2";
        gate.resolve();
        await page.getByText("Core data replaced").waitFor();
        assert.equal(await parent.count(), 0);
        return;
      }

      // Waiting for identity verification must not leave the hidden draft unguarded.
      await page.getByRole("link", { name: "Overview", exact: true }).click();
      await page.getByRole("alertdialog").getByRole("button", { name: "Keep editing" }).click();
      assert.equal(new URL(page.url()).pathname, "/feed-providers/new");
      await page.getByRole("button", { name: "Account menu" }).click();
      await page.getByRole("menuitem", { name: "Log out" }).click();
      await page.getByRole("alertdialog").getByRole("button", { name: "Discard changes" }).click();
      await page.getByRole("heading", { name: "Sign in to Picket" }).waitFor();
      assert.ok(live.requests.includes("DELETE /session"));
      gate.resolve();
      await signIn();
      await page.getByRole("button", { name: "Manage", exact: true }).click();
      await page.getByRole("link", { name: "Feed providers" }).click();
      await opener.click();
    }
    assert.equal(await name.inputValue(), "");
  });
}

test("live ui/dist handles stubbed Core writes, 422 inline errors, theme saves, WS event refresh, API error isolation, keyboard, and logout", async (t) => {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  t.after(() => page.close());
  page.setDefaultTimeout(10_000);
  const errors = attachPageErrorListeners(page);
  const live = await installLiveCoreStub(page, { startSignedIn: true });

  // 1. Administration: Core 422 inline field error, then valid PUT /settings carrying X-Picket-Dataset.
  await page.goto(liveURL + "/administration");
  await page.getByRole("heading", { name: "Administration", level: 1 }).waitFor();
  const idleInput = page.getByRole("textbox", { name: "Idle timeout" });
  await idleInput.waitFor();
  await idleInput.fill("2h");
  await page.getByRole("button", { name: "Apply Changes" }).click();
  await page.locator(".field-error", { hasText: /must be at least web\.session_idle/i }).waitFor();

  await idleInput.fill("90m");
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
  await page.goto(liveURL + "/diagnostics");
  await page.getByText(/diagnostics store unavailable/i).waitFor();
  const bodyText = await page.evaluate(() => document.body.textContent ?? "");
  for (const marker of FORBIDDEN_DEMO_MARKERS) {
    assert.equal(bodyText.includes(marker), false, `Demo marker ${marker} appeared on live error`);
  }
  live.failDiagnostics = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await page.getByText("live admin endpoint ready").waitFor();

  // 6. Real DELETE /session logout on the active signed-in session.
  await page.getByRole("button", { name: "Account menu" }).click();
  await page.getByRole("menuitem", { name: "Log out" }).click();
  await page.getByRole("heading", { name: "Sign in to Picket" }).waitFor();
  assert.ok(live.requests.includes("DELETE /session"));

  const realErrors = errors.filter((e) => !/status of (401|422|500) \(/.test(e));
  assert.deepEqual(realErrors, []);
});

// ============================================================================
// Part B: Standalone Demo build (ui/dist-old-demo, mode: "old-demo") under Core CSP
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
    ["#no-such-page", "#no-such-page", "Page not found", false],
    ["#__proto__", "#__proto__", "Page not found", false],
    ["#constructor", "#constructor", "Page not found", false],
    ["#toString", "#toString", "Page not found", false],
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

// The row opens from anywhere, and still its text can be selected.
for (const mode of ["live", "demo"]) {
  test(`${mode} lets the text of a list be selected, and opens a row by a plain click`, async (t) => {
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    t.after(() => context.close());
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    if (mode === "live") await installLiveCoreStub(page, { startSignedIn: true });
    await page.goto(mode === "live" ? liveURL + "/client-devices" : demoURL + "#profiles");
    const list = page.url();
    const row = page.locator("main.workspace .grid tbody tr").first();
    const name = row.locator("td:first-child a span").last();
    const selection = () => page.evaluate(() => window.getSelection().toString().trim());
    // The text itself, as a cell can be wider.
    const drag = async (cell) => {
      const box = await cell.evaluate((el) => {
        const range = document.createRange();
        range.selectNodeContents(el);
        const { x, y, width, height } = range.getBoundingClientRect();
        return { x, y: y + height / 2, end: x + width };
      });
      await page.mouse.move(box.x + 1, box.y);
      await page.mouse.down();
      await page.mouse.move(box.end - 1, box.y, { steps: 5 });
      await page.mouse.up();
    };
    for (const cell of [name, row.locator("td").last()]) {
      const text = (await cell.innerText()).trim();
      await drag(cell);
      assert.ok((await selection()).length >= text.length - 1, `${await selection()} of ${text}`);
      assert.equal(page.url(), list);
    }
    for (const how of [{ button: "middle" }, { modifiers: ["ControlOrMeta"] }]) {
      const [tab] = await Promise.all([context.waitForEvent("page"), row.locator("td").last().click(how)]);
      await tab.close();
      assert.equal(page.url(), list);
    }
    // Text that is selected already stops no click: not one on another page's link, nor one on a row.
    await drag(row.locator("td").last());
    await page.getByRole("link", { name: "Networks" }).first().click();
    await page.getByRole("heading", { name: "Networks", level: 1 }).waitFor();
    await page.goBack();
    // Nor does text selected in the search of the open Filter panel.
    if (mode === "live") {
      await page.getByRole("button", { name: "Filter", exact: true }).click();
      await page.getByRole("searchbox").first().fill("architecture");
      await page.getByRole("searchbox").first().selectText();
    }
    for (const cell of [row.locator("a").first(), row.locator("td").last()]) {
      await cell.click();
      await page.locator("aside.inspector").waitFor();
      await page.goBack();
      await page.locator("aside.inspector").waitFor({ state: "detached" });
    }
    await row.locator("a").first().press("Enter");
    await page.locator("aside.inspector").waitFor();
  });
}

for (const mode of ["live", "demo"]) {
  test(`${mode} keeps Manage collapsed across Back and Forward within Manage`, async (t) => {
    const page = await browser.newPage({ viewport: { width: 800, height: 800 } });
    t.after(() => page.close());
    page.setDefaultTimeout(10_000);
    if (mode === "live") await installLiveCoreStub(page, { startSignedIn: true });
    await page.goto(mode === "live" ? liveURL + "/feed-providers" : demoURL + "#feed-providers");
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
  const liveErrors = attachPageErrorListeners(livePage);
  await installLiveCoreStub(livePage, { startSignedIn: true });

  await livePage.goto(liveURL + "/diagnostics?q=ready");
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
  await page.waitForFunction(() => location.hash === "#feeds/hagezi-adblock-pro/settings/change-limit");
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
    ["client-devices", "Client Devices"],
    ["unifi-devices", "UniFi Devices"],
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
    ["client-devices", "Client Devices", 1024],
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

for (const app of ["live", "demo"]) {
  test(`${app} shortcuts resume after selection and stay suppressed under open overlays`, async (t) => {
    const page = await browser.newPage();
    t.after(() => page.close());
    page.setDefaultTimeout(10_000);
    if (app === "live") await installLiveCoreStub(page, { startSignedIn: true });
    await page.goto(app === "live" ? liveURL + "/upstreams" : demoURL + "#upstreams");
    const rows = page.locator("main.workspace tbody tr");
    await rows.first().locator("a").first().click();
    const inspector = page.locator("aside.inspector");

    // Dispatch outside the overlay to exercise the document-wide check. Finder
    // prevents the default action when it handles Ctrl+K.
    const ctrlKHandled = () => page.evaluate(() =>
      !document.body.dispatchEvent(new KeyboardEvent("keydown", { key: "k", ctrlKey: true, bubbles: true, cancelable: true })),
    );
    async function chooseHealthSource() {
      await inspector.getByLabel("Health source").click();
      await page.getByRole("listbox").waitFor();
      assert.equal(await ctrlKHandled(), false);
      await page.getByRole("option").nth(1).click();
      await page.locator(".floating[hidden]").waitFor({ state: "attached" });
    }
    await chooseHealthSource();

    // A hidden Select must not mask a second, open positioner.
    await page.getByRole("button", { name: "Switch theme" }).click();
    await page.locator(".theme-menu").waitFor();
    assert.equal(await ctrlKHandled(), false);
    await page.keyboard.press("Escape");
    await page.locator(".theme-menu").waitFor({ state: "hidden" });
    assert.ok(await inspector.isVisible());

    const finder = page.getByLabel("Search everywhere");
    for (const key of ["Control+k", "Meta+k", "/"]) {
      await page.keyboard.press(key);
      await finder.waitFor();
      assert.equal(await ctrlKHandled(), false);
      await page.keyboard.press("Escape");
      await finder.waitFor({ state: "hidden" });
      assert.ok(await inspector.isVisible());
    }

    if (app === "demo") {
      for (const [key, index] of [["ArrowDown", 1], ["ArrowUp", 0]]) {
        await inspector.getByRole("button", { name: "Close details" }).focus();
        await page.keyboard.press(key);
        await rows.nth(index).and(page.locator('[aria-selected="true"]')).waitFor();
        // Each row mounts a new inspector, so close its Select before the next shortcut.
        await chooseHealthSource();
      }
    }
    await page.keyboard.press("Escape");
    await inspector.waitFor({ state: "detached" });
  });
}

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
  // Extensions open the address of 1.0.5.
  await page.goto(coreExtensionPage(liveURL));
  await page.getByLabel("Password").fill("live-secret");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Browser integration", level: 1 }).waitFor();
  assert.equal(page.url(), liveURL + "/browser-integration");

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

test("live ui/dist renders both amber and blue chart threshold lines in both themes with keyboard measurement access", async (t) => {
  const MIB = 1024 * 1024;
  const GIB = 1024 * 1024 * 1024;
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  t.after(() => page.close());
  page.setDefaultTimeout(10_000);
  const errors = attachPageErrorListeners(page);

  await installLiveCoreStub(page, {
    startSignedIn: true,
    fixtures: {
      alertKinds: [LOW_DISK_ALERT_KIND],
      metrics: (url) => {
        const toMs = Date.parse(url.searchParams.get("to") ?? new Date().toISOString());
        const stepS = 300;
        const t1 = Math.floor(toMs / (stepS * 1000)) * stepS - stepS;
        const t0 = t1 - stepS;
        return {
          step_s: stepS,
          range: {
            from: new Date(t0 * 1000).toISOString(),
            to: new Date((t1 + stepS) * 1000).toISOString(),
            step_s: stepS,
            retained_from: null,
            clipped: false,
            complete: true,
            incomplete_reason: null,
          },
          series: [
            { name: "core_host_cpu_busy_ratio", labels: {}, edge: null, points: [[t0, 0.2], [t1, 0.25]] },
            { name: "core_host_cpu_count", labels: {}, edge: null, points: [[t0, 4], [t1, 4]] },
            { name: "core_cpu_ms", labels: {}, edge: null, points: [[t0, 60_000], [t1, 72_000]] },
            { name: "core_host_mem_size", labels: {}, edge: null, points: [[t0, 4096 * MIB], [t1, 4096 * MIB]] },
            { name: "core_host_mem_available", labels: {}, edge: null, points: [[t0, 2048 * MIB], [t1, 2048 * MIB]] },
            { name: "core_rss", labels: {}, edge: null, points: [[t0, 256 * MIB], [t1, 280 * MIB]] },
            { name: "core_cgroup_mem_limit", labels: {}, edge: null, points: [[t0, 512 * MIB], [t1, 512 * MIB]] },
            { name: "core_disk_size", labels: {}, edge: null, points: [[t0, 100 * GIB], [t1, 100 * GIB]] },
            { name: "core_disk_free", labels: {}, edge: null, points: [[t0, 40 * GIB], [t1, 38 * GIB]] },
            { name: "core_disk_used", labels: {}, edge: null, points: [[t0, 15 * GIB], [t1, 16 * GIB]] },
          ],
        };
      },
    },
  });

  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto(liveURL + "/status");
  await page.getByRole("heading", { name: "System status", level: 1 }).waitFor();

  const readThresholdStyle = (selector, tokenVar) =>
    page.evaluate(
      ({ sel, token }) => {
        const el = document.querySelector(sel);
        if (!el) return null;
        const probe = document.createElement("div");
        probe.style.color = `var(${token})`;
        document.body.appendChild(probe);
        const expectedColor = getComputedStyle(probe).color;
        probe.remove();
        const cs = getComputedStyle(el);
        return {
          style: cs.borderTopStyle,
          width: Number.parseFloat(cs.borderTopWidth),
          color: cs.borderTopColor,
          expectedColor,
        };
      },
      { sel: selector, token: tokenVar },
    );

  for (const theme of ["dark", "light"]) {
    if (theme === "light") {
      await page.getByRole("button", { name: "Switch theme" }).click();
      await page.getByRole("menuitemradio", { name: "Light" }).click();
      await page.waitForFunction(() => document.documentElement.dataset.theme === "light");
    }

    // 1. Default view shows amber low-disk threshold line with rendered dashed --gold border.
    await page.locator(".chart-threshold.amber").waitFor({ state: "visible" });
    const amber = await readThresholdStyle(".chart-threshold.amber", "--gold");
    assert.ok(amber, `amber threshold missing in ${theme} theme`);
    assert.equal(amber.style, "dashed", `amber border-top-style in ${theme} theme`);
    assert.ok(amber.width >= 1, `amber border-top-width (${amber.width}) in ${theme} theme`);
    assert.equal(amber.color, amber.expectedColor, `amber border colour must resolve --gold in ${theme} theme`);

    const readDescribedBy = async (locator) =>
      locator.evaluate((el) => {
        const id = el.getAttribute("aria-describedby");
        return id ? document.getElementById(id)?.textContent ?? "" : "";
      });

    // Keyboard access to Disk used chart measurements and active threshold description.
    const diskSlider = page.getByRole("slider", { name: "Host Disk used" });
    await diskSlider.focus();
    assert.match(await readDescribedBy(diskSlider), /Low-disk alert threshold/);
    const firstValue = await diskSlider.getAttribute("aria-valuetext");
    await page.keyboard.press("ArrowRight");
    const secondValue = await diskSlider.getAttribute("aria-valuetext");
    assert.notEqual(secondValue, firstValue, `ArrowRight must step disk measurement in ${theme} theme`);
    await page.locator(".chart-tip").waitFor({ state: "visible" });
    await page.keyboard.press("Escape");

    // 2. Isolate Picket Core via keyboard to show blue container memory limit line (--blue).
    const coreChip = page.getByRole("button", { name: "Picket Core" });
    await coreChip.focus();
    await page.keyboard.press("Enter");
    await page.locator(".chart-threshold.blue").waitFor({ state: "visible" });
    const blue = await readThresholdStyle(".chart-threshold.blue", "--blue");
    assert.ok(blue, `blue threshold missing in ${theme} theme`);
    assert.equal(blue.style, "dashed", `blue border-top-style in ${theme} theme`);
    assert.ok(blue.width >= 1, `blue border-top-width (${blue.width}) in ${theme} theme`);
    assert.equal(blue.color, blue.expectedColor, `blue border colour must resolve --blue in ${theme} theme`);
    assert.notEqual(blue.color, amber.color, `amber and blue threshold colours must stay distinct in ${theme} theme`);

    const memSlider = page.getByRole("slider", { name: "Picket Core Memory" });
    await memSlider.focus();
    assert.match(await readDescribedBy(memSlider), /Container memory limit/);
    await page.keyboard.press("Escape");

    // Reset filter back to all for the next theme pass.
    await coreChip.focus();
    await page.keyboard.press("Enter");
  }

  assert.deepEqual(errors, []);
});

test("live keyboard entry and close follow visible profile rows in both themes", async (t) => {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  t.after(() => page.close());
  page.setDefaultTimeout(5_000);
  const live = await installLiveCoreStub(page, { startSignedIn: true });
  const rows = page.locator("main.workspace a.row-link");
  const close = page.getByRole("button", { name: "Close details" });
  for (const theme of ["light", "dark"]) {
    live.savedTheme = theme;
    await page.goto(liveURL + "/profiles");
    await page.locator(`html[data-theme="${theme}"]`).waitFor();
    await rows.nth(2).waitFor();
    await rows.first().focus();
    await page.keyboard.press("Enter");
    await close.and(page.locator(":focus-visible")).waitFor();
    await page.keyboard.press("ArrowDown");
    await page.waitForURL(liveURL + "/profiles/kids");
    await close.and(page.locator(":focus-visible")).waitFor();
    await page.keyboard.press("ArrowUp");
    await page.waitForURL(liveURL + "/profiles/default");
    await page.keyboard.press("Escape");
    await page.waitForURL(liveURL + "/profiles");
    await rows.first().and(page.locator(":focus-visible")).waitFor();
    // The form for a new record has no row to go back to.
    await page.goto(liveURL + "/profiles/new");
    await close.focus();
    await page.keyboard.press("Escape");
    await page.waitForURL(liveURL + "/profiles");
    await page.getByRole("link", { name: "New profile" }).and(page.locator(":focus-visible")).waitFor();
    assert.equal(new URL(page.url()).pathname, "/profiles");
  }
});

test("provider Files keeps selections across pages and tabs after a failed save", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  page.setDefaultTimeout(5_000);
  await installLiveCoreStub(page, { startSignedIn: true });
  const files = Array.from({ length: 251 }, (_, i) => ({
    file: "region/eu/list-" + String(i).padStart(3, "0") + ".txt",
    selected: false, excluded: false, excluded_by: [], feed: null, no_feed: null,
    detected_format: "hosts", detect_outcome: "detected", detect_candidates: [], confirmed_format: null, previews: [],
  }));
  await page.route("**/feed-providers/gh-lists/listing*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    const matches = files.filter((f) => f.file.includes(params.get("q") ?? ""));
    const start = Number(params.get("cursor") ?? 0);
    const end = start + Number(params.get("limit") ?? 100);
    return route.fulfill({ json: {
      items: matches.slice(start, end), total: matches.length, prefixes: [], next_cursor: end < matches.length ? String(end) : null,
      listing: { files: files.length, whole: true },
    } });
  });
  const attempts = [];
  await page.route("**/feed-providers/gh-lists/files/apply*", (route) => {
    attempts.push(route.request().postDataJSON());
    return route.fulfill({ status: 503, json: { error: { code: "unavailable", message: "Test save refused" } } });
  });
  await page.goto(liveURL + "/feed-providers/gh-lists/files");
  const box = (file) => page.getByRole("checkbox", { name: "Select " + file, exact: true });
  const search = page.getByRole("searchbox", { name: "Search files" });
  await search.fill("list-0");
  await page.getByText("Page 1 of 2 · 50 shown").waitFor();
  await search.clear();
  await page.getByText("Page 1 of 6 · 50 shown").waitFor();
  await box(files[0].file).press("Space");
  await box(files[49].file).scrollIntoViewIfNeeded();
  const next = page.getByRole("button", { name: "Next files page" });
  for (let start = 50; start < files.length; start += 50) {
    await next.click();
    const first = box(files[start].file);
    await first.waitFor();
    assert.ok(await first.evaluate((el) => {
      const r = el.getBoundingClientRect();
      return document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2) === el;
    }), "the new page starts with a usable first row");
  }
  await page.getByText("Page 6 of 6 · 1 shown").waitFor();
  const last = box(files.at(-1).file);
  await last.press("Space");
  await page.getByRole("tab", { name: "Settings" }).click();
  await page.getByRole("tab", { name: "Files" }).click();
  assert.ok(await last.isChecked());
  await page.getByText("2 selected").waitFor();
  await page.getByRole("button", { name: "Add as feeds" }).click();
  await page.getByRole("button", { name: "Add 2 feeds" }).click();
  await page.getByText(/Test save refused/).first().waitFor();
  assert.equal(attempts.length, 1);
  assert.deepEqual(attempts[0].add.map((item) => item.file), [files[0].file, files.at(-1).file]);
  await page.getByRole("button", { name: "Cancel" }).click();
  assert.ok(await last.isChecked());
});

test("demo direct creation links focus the first form input", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  page.setDefaultTimeout(5_000);
  await page.goto(demoURL + "#profiles/new");
  await page.waitForFunction(() => document.querySelector("aside.inspector input")?.matches(":focus"));
  await page.keyboard.type("Work");
  assert.equal(await page.locator("aside.inspector input").first().inputValue(), "Work");
});

for (const app of ["live", "demo"]) {
  test(`${app} keyboard users can skip navigation without changing the route`, async (t) => {
    for (const width of [1280, 320]) {
      const page = await browser.newPage({ viewport: { width, height: 720 } });
      t.after(() => page.close());
      page.setDefaultTimeout(5_000);
      if (app === "live") await installLiveCoreStub(page, { startSignedIn: true });
      await page.goto(app === "live" ? liveURL + "/profiles?q=work" : demoURL + "#profiles?q=work");
      await page.locator("main.workspace h1").waitFor();
      const before = page.url();
      const entries = await page.evaluate(() => history.length);
      await page.keyboard.press("Tab");
      const skip = page.getByRole("button", { name: "Skip to content" });
      assert.ok(await skip.count(), "Skip to content is available");
      assert.ok(await skip.evaluate((el) => el === document.activeElement && el.getBoundingClientRect().top >= 0));
      await page.keyboard.press("Enter");
      assert.ok(await page.locator("main.workspace:focus").count());
      await page.keyboard.press("Tab");
      assert.ok(await page.locator("main.workspace :focus").count());
      assert.equal(page.url(), before);
      assert.equal(await page.evaluate(() => history.length), entries);
    }
  });

  test(`${app} Skip to content on a detail link reaches the visible pane`, async (t) => {
    for (const width of [1280, 320]) {
      const page = await browser.newPage({ viewport: { width, height: 720 } });
      t.after(() => page.close());
      page.setDefaultTimeout(5_000);
      if (app === "live") await installLiveCoreStub(page, { startSignedIn: true });
      const url = app === "live" ? liveURL + "/profiles/default/settings" : demoURL + "#profiles/default/settings";
      await page.goto(url);
      const panel = page.locator("aside.inspector");
      const name = panel.getByLabel("Profile name", { exact: true });
      if (app === "live") await name.waitFor();
      else await panel.getByText("Profile settings", { exact: true }).first().waitFor();
      await page.keyboard.press("Tab");
      const skip = page.getByRole("button", { name: "Skip to content" });
      assert.ok(await skip.evaluate((el) => el === document.activeElement), "first Tab reaches Skip to content");
      await page.keyboard.press("Enter");
      const pane = width === 320 ? panel : page.locator("main.workspace");
      assert.ok(await pane.evaluate((el) => el === document.activeElement), "skip focuses the visible pane");
      await page.keyboard.press("Tab");
      assert.ok(await page.locator("main.workspace :focus, aside.inspector :focus").count());
      if (app === "live" && width === 320) {
        await name.fill("Unsaved profile name");
        await skip.press("Enter");
        assert.ok(await panel.evaluate((el) => el === document.activeElement));
        assert.equal(await name.inputValue(), "Unsaved profile name");
      }
      assert.equal(page.url(), url);
    }
  });

  test(`${app} Finder keeps candidate keys in the search input`, async (t) => {
    const page = await browser.newPage();
    t.after(() => page.close());
    page.setDefaultTimeout(5_000);
    if (app === "live") await installLiveCoreStub(page, { startSignedIn: true });
    await page.goto(app === "live" ? liveURL + "/overview" : demoURL + "#overview");
    await page.getByRole("button", { name: "Search Picket" }).click();
    const input = page.getByLabel("Search everywhere");
    await input.fill("Profiles");
    const first = page.locator(".matches a, .matches button").first();
    await first.waitFor();
    const before = page.url();
    for (const key of ["Enter", "ArrowDown"]) {
      for (const ime of [{ isComposing: true }, { isComposing: false, keyCode: 229 }]) {
        const allowed = await input.evaluate((el, init) =>
          el.dispatchEvent(new KeyboardEvent("keydown", { ...init, bubbles: true, cancelable: true })), { key, ...ime });
        assert.ok(allowed);
        assert.ok(await input.evaluate((el) => el === document.activeElement));
        assert.equal(page.url(), before);
      }
    }
    await page.keyboard.press("ArrowDown");
    assert.ok(await first.evaluate((el) => el === document.activeElement));
    await page.keyboard.press("ArrowUp");
    await page.keyboard.press("Enter");
    await page.waitForURL(app === "live" ? liveURL + "/profiles" : demoURL + "#profiles");
  });
}

for (const app of ["live", "demo"]) {
  test(`${app} query filter ignores IME Enter even after compositionend`, async (t) => {
    const page = await browser.newPage();
    t.after(() => page.close());
    page.setDefaultTimeout(5_000);
    if (app === "live") {
      const fixtures = buildDefaultLiveFixtures(true);
      const profiles = Array.from({ length: 8 }, (_, i) => ({
        ...fixtures.profiles[1], id: `test-${i}`, name: `Profile ${i}`,
      }));
      await installLiveCoreStub(page, { startSignedIn: true, fixtures: { profiles } });
    }
    await page.goto(app === "live" ? liveURL + "/queries" : demoURL + "#queries");
    await page.getByRole("button", { name: "Filter", exact: true }).click();
    const facet = app === "live" ? "Profiles" : "Devices";
    await page.getByRole("group", { name: "Filter type" }).getByRole("button", { name: facet }).click();
    const input = page.locator(".filter-list input");
    await input.fill(app === "live" ? "Profile 7" : "Family laptop");
    const match = page.locator(".filter-results button");
    await match.waitFor();
    const before = page.url();
    const allowed = await input.evaluate((el) => {
      el.dispatchEvent(new CompositionEvent("compositionstart", { bubbles: true }));
      el.dispatchEvent(new CompositionEvent("compositionend", { bubbles: true }));
      return el.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", keyCode: 229, bubbles: true, cancelable: true }));
    });
    assert.ok(allowed);
    assert.equal(page.url(), before);
    assert.equal(await match.getAttribute("aria-pressed"), "false");
    await input.press("Enter");
    await page.waitForURL((url) => url.href !== before);
    assert.equal(await match.getAttribute("aria-pressed"), "true");
  });
}

test("touch sign-in restores the provider draft without restoring the nested secret", async (t) => {
  for (const width of [320, 390]) {
    const page = await browser.newPage({ isMobile: true, hasTouch: true, viewport: { width, height: 844 } });
    t.after(() => page.close());
    page.setDefaultTimeout(5_000);
    const live = await installLiveCoreStub(page, { startSignedIn: true });
    for (const theme of ["light", "dark"]) {
      live.savedTheme = theme;
      await page.goto(liveURL + "/feed-providers");
      await page.locator(`html[data-theme="${theme}"]`).waitFor();
      await page.getByRole("link", { name: "New provider" }).tap();
      const parent = page.getByRole("dialog", { name: "New feed provider" });
      const name = parent.getByLabel("Name", { exact: true });
      await name.fill("Keep this source");
      const startChild = async () => {
        await parent.getByRole("combobox", { name: "Credential secret (optional)" }).tap();
        await page.getByRole("option", { name: "+ Create secret" }).tap();
      };
      await startChild();
      const secret = page.getByLabel("Secret value", { exact: true });
      await secret.fill("discard-this-value");
      await expireProviderSession(page, live);
      await page.getByLabel("Password", { exact: true }).fill("test-password");
      await page.getByRole("button", { name: "Sign in" }).tap();
      await parent.getByText(/re-enter.*secret/i).waitFor();
      assert.equal(await name.inputValue(), "Keep this source");
      await startChild();
      assert.equal(await secret.inputValue(), "");
      await page.getByRole("dialog", { name: "New secret" }).getByRole("button", { name: "Cancel" }).tap();
      await parent.getByRole("button", { name: "Cancel" }).tap();
      await parent.waitFor({ state: "detached" });
    }
    assert.deepEqual(live.requests.filter((r) => /^(POST|PUT|DELETE) \/(feed-providers|secrets)/.test(r)), []);
  }
});

/**
 * Verifies a `.grid.records` table keeps row 1 unobstructed and hit-testable before scrolling
 * past the header, and keeps the column header visible, uncovered, and properly aligned while
 * scrolling through rows.
 */
async function assertRecordTableRow1Unobstructed(table, { expectTools, label }) {
  const before = await table.evaluate((tbl, hasTools) => {
    const scrollers = [tbl.closest(".grid-scroll"), tbl.closest(".tab-body"), tbl.closest(".panel-body")].filter(Boolean);
    const scroller = scrollers.find((el) => el.scrollHeight > el.clientHeight + 2) ?? scrollers[0] ?? null;
    if (scroller) {
      // Bring a lower-page table (such as Safety findings) into view without scrolling past its header.
      const scR = scroller.getBoundingClientRect();
      const tblR = tbl.getBoundingClientRect();
      if (tblR.top + 80 > scR.bottom) {
        const offsetInScroller = tblR.top - scR.top + scroller.scrollTop;
        scroller.scrollTop = Math.max(0, offsetInScroller - 60);
      }
    }
    const th = tbl.querySelector("thead th");
    const firstRow = tbl.querySelector("tbody tr");
    const firstTd = firstRow.querySelector("td");
    const target = firstRow.querySelector("input, button, a") ?? firstTd;
    const thR = th.getBoundingClientRect();
    const tdR = firstTd.getBoundingClientRect();
    const tR = target.getBoundingClientRect();
    const hitCell = document.elementFromPoint(tdR.left + Math.min(18, tdR.width / 2), tdR.top + tdR.height / 2);
    const hitTarget = document.elementFromPoint(tR.left + tR.width / 2, tR.top + tR.height / 2);
    const tools = hasTools ? tbl.closest(".feed-records")?.querySelector(":scope > .record-tools") : null;
    const toolsR = tools?.getBoundingClientRect() ?? null;
    return {
      thTopCss: getComputedStyle(th).top,
      overlapPx: thR.bottom - tdR.top,
      thBelowTools: toolsR ? thR.top - toolsR.bottom : null,
      hitCellInRow: Boolean(hitCell && firstRow.contains(hitCell)),
      hitCellInTh: Boolean(hitCell?.closest("th")),
      hitTargetInTarget: Boolean(hitTarget && (hitTarget === target || target.contains(hitTarget))),
      hitTargetInTh: Boolean(hitTarget?.closest("th")),
      canScroll: Boolean(scroller && scroller.scrollHeight > scroller.clientHeight + 2),
    };
  }, expectTools);

  assert.ok(before.overlapPx <= 0.5, `${label}: header overlaps row 1 by ${before.overlapPx.toFixed(1)}px (top=${before.thTopCss})`);
  assert.ok(!before.hitCellInTh && before.hitCellInRow, `${label}: row 1 cell hit test missed row (${JSON.stringify(before)})`);
  assert.ok(!before.hitTargetInTh && before.hitTargetInTarget, `${label}: row 1 control hit test intercepted (${JSON.stringify(before)})`);
  if (before.thBelowTools !== null) {
    assert.ok(before.thBelowTools >= -1, `${label}: header starts above .record-tools (${before.thBelowTools.toFixed(1)}px)`);
  }
  return before.canScroll;
}

async function assertRecordTableStickyOnScroll(table, { expectTools, label }) {
  const after = await table.evaluate((tbl, hasTools) => {
    const scrollers = [tbl.closest(".grid-scroll"), tbl.closest(".tab-body"), tbl.closest(".panel-body")].filter(Boolean);
    const scroller = scrollers.find((el) => el.scrollHeight > el.clientHeight + 2);
    const scR = scroller.getBoundingClientRect();
    const tblTopInScroller = tbl.getBoundingClientRect().top - scR.top + scroller.scrollTop;
    scroller.scrollTop = Math.min(scroller.scrollHeight - scroller.clientHeight, Math.max(240, tblTopInScroller + 240));

    const th = tbl.querySelector("thead th");
    const thR = th.getBoundingClientRect();
    const hitTh = document.elementFromPoint(thR.left + Math.min(24, thR.width / 2), thR.top + thR.height / 2);
    const tools = hasTools ? tbl.closest(".feed-records")?.querySelector(":scope > .record-tools") : null;
    const toolsR = tools?.getBoundingClientRect() ?? null;
    const visibleRow = [...tbl.querySelectorAll("tbody tr")].find((tr) => {
      const r = tr.getBoundingClientRect();
      return r.top >= thR.bottom + 2 && r.bottom <= scR.bottom - 2;
    });
    const visibleRowR = visibleRow?.getBoundingClientRect() ?? null;
    const hitVisibleRow = visibleRowR
      ? document.elementFromPoint(visibleRowR.left + Math.min(24, visibleRowR.width / 2), visibleRowR.top + visibleRowR.height / 2)
      : null;

    scroller.scrollTop = 0;
    return {
      scrollerCls: scroller.className,
      thTop: thR.top,
      thBottom: thR.bottom,
      scTop: scR.top,
      scBottom: scR.bottom,
      thHitInTh: Boolean(hitTh?.closest("th")),
      thHitTag: hitTh?.tagName ?? null,
      toolsTop: toolsR?.top ?? null,
      toolsBottom: toolsR?.bottom ?? null,
      visibleRowHitInRow: Boolean(visibleRow && hitVisibleRow && visibleRow.contains(hitVisibleRow)),
      visibleRowHitInTh: Boolean(hitVisibleRow?.closest("th")),
    };
  }, expectTools);

  assert.ok(
    after.thTop >= after.scTop - 1.5 && after.thBottom <= after.scBottom + 1.5,
    `${label}: sticky header scrolled out of ${after.scrollerCls} (th ${after.thTop.toFixed(1)}..${after.thBottom.toFixed(1)} vs ${after.scTop.toFixed(1)}..${after.scBottom.toFixed(1)})`,
  );
  assert.ok(after.thHitInTh, `${label}: sticky header covered while scrolling (hit=${after.thHitTag})`);
  if (expectTools) {
    assert.ok(after.toolsBottom !== null, `${label}: expected sticky .record-tools`);
    assert.ok(
      Math.abs(after.toolsTop - after.scTop) <= 1.5,
      `${label}: .record-tools did not stick to scroller top (${after.toolsTop} vs ${after.scTop})`,
    );
    assert.ok(
      after.thTop >= after.toolsBottom - 1.5 && after.thTop <= after.toolsBottom + 2,
      `${label}: header not aligned below .record-tools (thTop=${after.thTop}, toolsBottom=${after.toolsBottom})`,
    );
  } else {
    assert.ok(
      Math.abs(after.thTop - after.scTop) <= 1.5,
      `${label}: header without .record-tools should stick at scroller top (thTop=${after.thTop}, scTop=${after.scTop})`,
    );
  }
  assert.ok(after.visibleRowHitInRow && !after.visibleRowHitInTh, `${label}: row below sticky header was not hit-testable`);
}

async function assertRecordTableHeaderAndScroll(page, { tableName, expectTools, expectScroll = true, label }) {
  const table = page.getByRole("table", { name: tableName });
  await table.locator("tbody tr").first().waitFor();
  const canScroll = await assertRecordTableRow1Unobstructed(table, { expectTools, label });
  if (!expectScroll) return;
  assert.ok(canScroll, `${label}: expected scrollable ancestor with populated rows`);
  await assertRecordTableStickyOnScroll(table, { expectTools, label });
}

test("collapsed feed settings open from the card edges or keyboard", async (t) => {
  for (const width of [320, 1280]) {
    const touch = width === 320;
    const page = await browser.newPage({ viewport: { width, height: 840 }, hasTouch: touch });
    t.after(() => page.close());
    page.setDefaultTimeout(5_000);
    // Missing required thresholds open the group for validation before any interaction.
    const fixtures = buildDefaultLiveFixtures(true);
    fixtures.feeds[0].update_gates = {
      max_change_ratio: 0.5, min_change_allowance: 25, confirm_after: "1h",
      max_parse_error_ratio: 0.05, reject_drop_min_entries: 100,
    };
    await installLiveCoreStub(page, { startSignedIn: true, fixtures });
    await page.goto(liveURL + "/feeds/hagezi-adblock-pro/settings");
    const groups = ["Rule handling", "Update thresholds"].map((title) => {
      const card = page.locator("details").filter({ has: page.locator("summary", { hasText: title }) });
      return { title, card, summary: card.locator("summary") };
    });
    // Before the taps: Chromium drops a Space that is held while the tap before it still ends.
    for (const { title, card, summary } of groups) {
      await summary.waitFor();
      assert.ok(await card.evaluate((el) => !el.open), `${width}: ${title} starts collapsed`);
      await summary.press("Space");
      assert.ok(await card.evaluate((el) => el.open), `${width}: ${title} opens by keyboard`);
      await card.getByRole("group").first().click({ position: { x: 2, y: 2 } });
      assert.ok(await card.evaluate((el) => el.open), `${width}: ${title} stays open when clicking inside a field`);
      await summary.press("Enter");
      assert.ok(await card.evaluate((el) => !el.open), `${width}: ${title} closes by keyboard`);
    }
    for (const { title, card, summary } of groups) {
      const box = await card.boundingBox();
      for (const position of [{ x: 6, y: 6 }, { x: box.width - 6, y: box.height - 6 }]) {
        if (touch) await card.tap({ position });
        else await card.click({ position });
        assert.ok(await card.evaluate((el) => el.open), `${width}: ${title} opens from its padding`);
        await summary.press("Enter");
        assert.ok(await card.evaluate((el) => !el.open), `${width}: ${title} closes by keyboard`);
      }
    }
  }
});

async function openFeedHistory(page) {
  const run = {
    id: 52,
    kind: "import",
    status: "accepted",
    updated_at: "2026-04-09T12:34:56Z",
    added: { dns: 1 },
    removed: {},
    total: { dns: 1 },
    policy_dropped: {},
  };
  const fixtures = buildDefaultLiveFixtures(true);
  fixtures.feedStatuses[0].last_change = run.updated_at;
  await installLiveCoreStub(page, { startSignedIn: true, fixtures });
  await page.route("**/api/ui/v1/feeds/hagezi-adblock-pro/runs?*", (route) =>
    route.fulfill({ json: { items: [run], next_cursor: null } }),
  );
  await page.route("**/api/ui/v1/feeds/hagezi-adblock-pro/runs/52", (route) =>
    route.fulfill({ json: { run, policy_drops: [] } }),
  );
  await page.goto(liveURL + "/feeds/hagezi-adblock-pro/history");
}

test("timestamp hints let users select and copy either time without opening the row", async (t) => {
  const page = await browser.newPage({ timezoneId: "Asia/Kolkata", permissions: ["clipboard-read", "clipboard-write"] });
  t.after(() => page.close());
  await openFeedHistory(page);
  const hint = page.locator(".time-hint");
  async function copyLine(line, expected) {
    await hint.waitFor();
    const { x, y, width, height } = await hint.evaluate((el, index) => {
      const range = document.createRange();
      range.selectNodeContents(el);
      return [...range.getClientRects()].filter((rect) => rect.width)[index].toJSON();
    }, line);
    // Cross the gap from the trigger and drag through one line of text.
    await page.mouse.move(x + width / 2, y + height / 2, { steps: 10 });
    await page.mouse.move(x - 1, y + height / 2, { steps: 6 });
    await page.mouse.down();
    await page.mouse.move(x + width + 1, y + height / 2, { steps: 10 });
    await page.mouse.up();
    assert.equal(await page.evaluate(() => document.getSelection().toString()), expected);
    await page.keyboard.press("Control+c");
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), expected);
    await page.keyboard.press("Escape");
    await hint.waitFor({ state: "hidden" });
  }
  const trigger = page.locator(".check-history .time-trigger").first();
  await trigger.hover();
  await copyLine(0, "09 Apr 2026 18:04:56 UTC+05:30");
  await trigger.click();
  await copyLine(1, "09 Apr 2026 12:34:56 UTC");

  await page.goto(liveURL + "/feeds");
  await page.getByRole("table", { name: "Feeds" }).locator("time").first().hover();
  await copyLine(0, "09 Apr 2026 18:04:56 UTC+05:30");
  assert.equal(page.url(), liveURL + "/feeds");
});

test("live feed history keeps status and toggle fixed on expansion", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  await openFeedHistory(page);
  const toggle = page.getByRole("button", { name: "Details for run #52" });
  await toggle.waitFor();
  await page.evaluate(() => document.fonts.ready);
  const measure = () => toggle.evaluate((button) => {
    const row = button.closest(".row");
    const rect = (el) => {
      const { x, y, width, height } = el.getBoundingClientRect();
      return { x, y, width, height };
    };
    return { button: rect(button), status: rect(row.querySelector(".state")), time: rect(row.querySelector("time")) };
  });
  for (const width of [320, 399, 480, 1280]) {
    await page.setViewportSize({ width, height: 840 });
    const before = await measure();
    await toggle.click();
    await page.getByRole("region", { name: "Run #52 details" }).waitFor();
    const after = await measure();
    assert.deepEqual(after, before, `${width}: opening details moves the run summary`);
    const { time, status } = after;
    assert.ok(status.x >= time.x + time.width + 11 || status.y >= time.y + time.height + 6, `${width}: status too close to timestamp`);
    await toggle.press("Enter");
    await page.getByRole("region", { name: "Run #52 details" }).waitFor({ state: "detached" });
    assert.deepEqual(await measure(), before, `${width}: closing details moves the run summary`);
  }
});

async function installRecordTableFixtures(page) {
  const base = buildDefaultLiveFixtures(true);
  const now = relativeIso(-5);
  const manualFeed = {
    id: "manual-block",
    name: "Manual Block",
    format: "adblock",
    category: "security",
    enabled: true,
  };
  const manualStatus = {
    ...base.feedStatuses[0],
    feed: "manual-block",
    name: "Manual Block",
    manual: true,
    provider: null,
    file: null,
    totals: { dns: 40, ip: 0, browser: 0 },
    version: "v1",
  };
  const blockBundle = {
    ...base.bundles[0],
    feeds: [{ feed: "hagezi-adblock-pro" }, { feed: "manual-block" }],
  };
  const refBundle = {
    id: "ref-safe",
    name: "Safe Reference",
    purpose: "reference",
    feeds: [],
  };
  // An allow destination: a feed only an allow bundle takes.
  const allowFeed = { ...manualFeed, id: "manual-allow", name: "Manual Allow" };
  const allowBundle = {
    id: "allow-own",
    name: "Allow Own",
    purpose: "allow",
    feeds: [{ feed: "manual-allow" }],
  };
  const linkedFeed = {
    ...base.feeds[0],
    id: "regional-threat-data-compromised-hosts",
    name: "Compromised hosts",
    file: "rules/regional/network-protection/compromised-domains-and-hosts.txt",
  };
  const live = await installLiveCoreStub(page, {
    startSignedIn: true,
    fixtures: {
      feeds: [...base.feeds, manualFeed, allowFeed, linkedFeed],
      feedStatuses: [
        ...base.feedStatuses, manualStatus, { ...manualStatus, feed: "manual-allow", name: "Manual Allow" },
        { ...base.feedStatuses[0], feed: linkedFeed.id, name: linkedFeed.name, file: linkedFeed.file },
      ],
      bundles: [blockBundle, refBundle, allowBundle],
      profiles: [
        { ...base.profiles[0], block: ["core-block"], allow: ["allow-own"], trial_bundles: [] },
        ...base.profiles.slice(1),
      ],
    },
  });
  await page.route("**/api/ui/v1/feed-providers/gh-lists/listing*", (route) => {
    const items = Array.from({ length: 40 }, (_, i) => ({
      file: `dir/list-${String(i + 1).padStart(2, "0")}.txt`,
      selected: false,
      excluded: false,
      excluded_by: [],
      feed: i === 0 ? "hagezi-adblock-pro" : null,
      no_feed: null,
      detected_format: "hosts",
      detect_outcome: "detected",
      detect_candidates: [],
      previews: [],
      confirmed_format: null,
    }));
    items[1] = { ...items[1], file: linkedFeed.file, feed: linkedFeed.id };
    return route.fulfill({ json: { items, total: items.length, prefixes: [], next_cursor: null, listing: { files: items.length, whole: true } } });
  });
  await page.route("**/api/ui/v1/feeds/manual-block/entries*", (route) => {
    const items = Array.from({ length: 40 }, (_, i) => ({
      id: i + 1,
      key: `ad-${i + 1}.example`,
      raw: i === 1 ? `||${"a".repeat(62)}.${"b".repeat(62)}.example^` : `||ad-${i + 1}.example^`,
      rule_type: "dns",
      effect: "block",
      kind: "dns_subdomains",
      source: "manual",
      first_seen_at: now,
      last_seen_at: now,
      dropped_at: null,
      expires_at: null,
      permanent_allow_eligible: true,
      permanent_allow_name: `ad-${i + 1}.example`,
    }));
    return route.fulfill({ json: { items, next_cursor: null } });
  });
  await page.route("**/api/ui/v1/feeds/manual-*/file*", (route) => {
    const content = Array.from({ length: 40 }, (_, i) => `||line-${i + 1}.example^`).join("\n") + "\n";
    return route.fulfill({ json: { content, version: "v1" } });
  });
  await page.route("**/api/ui/v1/feeds/manual-block/export-size*", (route) =>
    route.fulfill({ json: { entries: 40, file_bytes: 1000, json_bytes: 2000, body_cap: 1048576 } }),
  );
  await page.route("**/api/ui/v1/bundles/core-block/status*", (route) =>
    route.fulfill({
      json: {
        ...base.bundleStatuses[0],
        feed_runs: {},
        shards: [],
        ip_shards: [],
        edges: {},
        safety_checks: [{ reference: "ref-safe", state: "checked", checked_at: now }],
      },
    }),
  );
  await page.route("**/api/ui/v1/bundles/core-block/safety-findings*", (route) => {
    const items = Array.from({ length: 30 }, (_, i) => ({
      id: i + 1,
      kind: "warn",
      value: `safe-${i + 1}.example`,
      raw: `||safe-${i + 1}.example^`,
      feed: "manual-block",
      bundle: "core-block",
      by_bundle: "ref-safe",
      by_feed: null,
    }));
    return route.fulfill({ json: { counts: { warn: 30, allow: 0, complete: true }, alerts: [], findings: { items, next_cursor: null } } });
  });
  return live;
}

test("provider file paths and feed links share the row width above status and format", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  await installRecordTableFixtures(page);
  await page.goto(liveURL + "/feed-providers/gh-lists/files");
  const table = page.getByRole("table", { name: "Provider files" });
  const row = table.getByRole("row", { name: /compromised-domains-and-hosts/ });
  const feed = row.getByRole("link", { name: "Compromised hosts" });
  assert.equal(await feed.getAttribute("href"), "/feeds/regional-threat-data-compromised-hosts");
  await page.evaluate(() => document.fonts.ready);
  for (const width of [320, 399, 1280]) {
    await page.setViewportSize({ width, height: 844 });
    const path = await row.locator("code").boundingBox();
    const link = await feed.boundingBox();
    const status = await row.getByText("Feed", { exact: true }).boundingBox();
    const format = await row.getByText(/detected/).boundingBox();
    assert.ok(link.width >= (await table.boundingBox()).width - 44, "only the checkbox and gutters use extra space");
    assert.ok(link.y >= path.y + path.height);
    assert.ok(Math.min(status.y, format.y) >= link.y + link.height);
    assert.ok(await row.evaluate((el) => [...el.cells].every((cell) => cell.scrollWidth <= cell.clientWidth)));
  }
});

test("live record tables keep row 1 interactive and headers sticky across themes, widths, and scrolling", async (t) => {
  const configs = [
    { name: "desktop-1280", viewport: { width: 1280, height: 800 }, touch: false },
    { name: "phone-320", viewport: { width: 320, height: 844 }, touch: true },
    { name: "phone-390", viewport: { width: 390, height: 844 }, touch: true },
    { name: "phone-399", viewport: { width: 399, height: 844 }, touch: true },
  ];

  for (const cfg of configs) {
    const page = await browser.newPage({
      isMobile: cfg.touch,
      hasTouch: cfg.touch,
      viewport: cfg.viewport,
    });
    t.after(() => page.close());
    page.setDefaultTimeout(5_000);
    const errors = attachPageErrorListeners(page);
    const live = await installRecordTableFixtures(page);
    const press = (locator) => (cfg.touch ? locator.tap() : locator.click());

    for (const theme of ["light", "dark"]) {
      live.savedTheme = theme;
      const tag = `${cfg.name}/${theme}`;

      // 1. Provider files: real pointer click/tap on row-1 checkbox.
      await page.goto(liveURL + "/feed-providers/gh-lists/files");
      await page.locator(`html[data-theme="${theme}"]`).waitFor();
      await assertRecordTableHeaderAndScroll(page, { tableName: "Provider files", expectTools: true, label: `${tag} Provider files` });
      const firstFileBox = page.getByRole("checkbox", { name: "Select dir/list-01.txt", exact: true });
      await press(firstFileBox);
      assert.equal(await firstFileBox.isChecked(), true, `${tag}: row-1 provider checkbox toggled by pointer`);

      const fileSearch = await page.getByRole("searchbox", { name: "Search files" }).boundingBox();
      const probe = await page.getByRole("button", { name: /Probe formats/ }).boundingBox();
      assert.ok(fileSearch.width >= 150, `${tag}: search uses its own row`);
      assert.ok(fileSearch.y + fileSearch.height < probe.y, `${tag}: probe stays below file search`);
      const actions = await page.getByRole("group", { name: "Selected files" }).boundingBox();
      const pager = await page.getByRole("button", { name: "Next files page" }).boundingBox();
      assert.ok(actions.y + actions.height <= pager.y, `${tag}: the actions stay in sight above the pager`);
      assert.ok(pager.y + pager.height <= cfg.viewport.height, `${tag}: the pager stays in sight`);

      // 2. Feed records: row 1 unobstructed and interactive button clickable.
      await page.goto(liveURL + "/feeds/manual-block/records");
      await assertRecordTableHeaderAndScroll(page, { tableName: "Feed records", expectTools: true, label: `${tag} Feed records` });
      const tools = page.locator(".feed-record-tools");
      const files = tools.getByRole("button", { name: "Import / export" });
      const search = await tools.getByRole("searchbox").boundingBox();
      const filter = await tools.getByLabel("Record type").boundingBox();
      const menu = await files.boundingBox();
      assert.ok(search.width >= (await tools.boundingBox()).width - 2, `${tag}: search uses its own row`);
      assert.ok(search.y + search.height <= filter.y && filter.x + filter.width <= (await tools.getByRole("button", { name: "Edit as text" }).boundingBox()).x, `${tag}: controls fit`);
      assert.ok(Math.abs(filter.y + filter.height / 2 - menu.y - menu.height / 2) < 2, `${tag}: Import / export aligned with type`);

      const rows = page.getByRole("table", { name: "Feed records" }).locator("tbody tr");
      const wrapped = await rows.nth(1).locator("code").evaluate((el) =>
        el.scrollWidth <= el.clientWidth + 1 && el.clientHeight > parseFloat(getComputedStyle(el).lineHeight),
      );
      assert.ok(wrapped, `${tag}: full rule wraps in place`);
      const toggle = rows.first().getByRole("button", { name: /ad-1.example/ });
      const allow = rows.first().getByRole("button", { name: /Allow permanently/ });
      assert.equal(await allow.count(), 0);
      await press(toggle);
      await press(allow);
      const allowDialog = page.locator(".action-panel");
      await allowDialog.waitFor();
      await press(allowDialog.getByRole("button", { name: "Close details" }));
      await allowDialog.waitFor({ state: "detached" });

      // 3. An opened rule has Edit and Remove within reach of a finger.
      await press(rows.first().getByRole("button", { name: "Edit", exact: true }));
      await page.getByRole("dialog", { name: "Edit rule" }).waitFor();
      await press(page.locator(".action-panel").getByRole("button", { name: "Close details" }));
      await page.locator(".action-panel").waitFor({ state: "detached" });
      await press(rows.first().getByRole("button", { name: "Remove", exact: true }));
      await page.getByRole("dialog", { name: "Remove this rule?" }).waitFor();
      await press(page.getByRole("button", { name: "Cancel" }));

      // 4. Safety findings are the same kind of list, and open in place.
      await page.goto(liveURL + "/bundles/core-block/safety");
      const findings = page.getByRole("table", { name: "Safety findings" });
      await findings.locator("tbody tr").first().waitFor();
      const entry = findings.getByRole("button").first();
      await press(entry);
      assert.equal(await entry.getAttribute("aria-expanded"), "true");
      const firstFindingLink = findings.locator("tbody tr").first().getByRole("link").first();
      await press(firstFindingLink);
      await page.waitForURL(liveURL + "/feeds/manual-block/records");
    }

    assert.deepEqual(errors, [], `${cfg.name} errors`);
  }
});

test("closing a feed editor returns focus to the button that opened it", async (t) => {
  const page = await browser.newPage({ viewport: { width: 320, height: 844 } });
  t.after(() => page.close());
  await installRecordTableFixtures(page);
  await page.goto(liveURL + "/feeds/manual-block/records");
  const opens = [
    [() => page.getByRole("button", { name: "Edit as text" }), "Manual feed rules"],
    [() => page.getByRole("button", { name: "Add", exact: true }), "New rules"],
    [() => page.getByRole("button", { name: "Import / export" }), "Import content", "Import"],
  ];
  for (const [opener, field, action] of opens) {
    await opener().press("Enter");
    if (action) await page.getByRole("button", { name: action, exact: true }).press("Enter");
    await page.getByLabel(field).waitFor();
    await page.keyboard.press("Escape");
    await page.waitForFunction((el) => document.activeElement === el, await opener().elementHandle());
    // Focus returns when the panel starts to close; the panel leaves the page a moment later.
    await page.getByLabel(field).waitFor({ state: "detached" });
    assert.ok(await opener().evaluate((el) => el === document.activeElement), "the focus stays on the button");
  }
});

test("feed relationships use aligned, navigable rows only on Overview", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  page.setDefaultTimeout(5_000);
  await installRecordTableFixtures(page);
  const heading = page.getByRole("heading", { name: "Related", exact: true });
  const related = page.locator("aside.inspector section").filter({ has: heading });
  await page.goto(liveURL + "/feeds/manual-block");
  await related.locator('a[href="/profiles/default"] .profile').waitFor();
  await related.locator('a[href="/lookup-providers/domain-reputation"]').waitFor();
  const bundle = related.locator('a[href="/bundles/core-block"]');
  await bundle.getByText("Core Blocklist", { exact: true }).waitFor();
  await page.evaluate(() => document.fonts.ready);
  for (const width of [320, 1280]) {
    await page.setViewportSize({ width, height: 844 });
    const rows = await related.getByRole("link").evaluateAll((links) => links.map((link) => {
      const label = link.querySelector(":scope > span");
      const meta = link.querySelector(":scope > small");
      const arrow = link.querySelector(".lucide-chevron-right").getBoundingClientRect();
      return {
        name: link.getAttribute("href"),
        left: label.getBoundingClientRect().left,
        right: arrow.right,
        separated: label.getBoundingClientRect().right < meta.getBoundingClientRect().left &&
          meta.getBoundingClientRect().right < arrow.left,
        fits: [link, label, meta].every((el) => el.scrollWidth <= el.clientWidth + 1),
      };
    }));
    assert.equal(new Set(rows.map((r) => r.name)).size, rows.length);
    for (const row of rows) {
      assert.equal(row.left, rows[0].left, row.name);
      assert.equal(row.right, rows[0].right, row.name);
      assert.ok(row.separated && row.fits, row.name);
    }
  }
  await bundle.click();
  await page.waitForURL(liveURL + "/bundles/core-block");

  await page.goto(liveURL + "/feeds/manual-block/settings");
  await page.getByRole("textbox", { name: "Name", exact: true }).waitFor();
  assert.equal(await heading.count(), 0);
  await page.getByRole("tab", { name: "Records" }).click();
  await page.getByRole("button", { name: "Edit as text" }).click();
  await page.getByLabel("Manual feed rules").waitFor();
  assert.equal(await heading.count(), 0);
});

test("demo record tables and independent scroll containers keep sticky headers aligned", async (t) => {
  for (const cfg of [
    { name: "desktop-1280", viewport: { width: 1280, height: 800 }, touch: false },
    { name: "phone-320", viewport: { width: 320, height: 844 }, touch: true },
  ]) {
    const page = await browser.newPage({
      isMobile: cfg.touch,
      hasTouch: cfg.touch,
      viewport: cfg.viewport,
    });
    t.after(() => page.close());
    page.setDefaultTimeout(5_000);
    const errors = attachDemoErrorListeners(page);
    const press = (locator) => (cfg.touch ? locator.tap() : locator.click());

    for (const theme of ["light", "dark"]) {
      await page.emulateMedia({ colorScheme: theme });
      const tag = `demo/${cfg.name}/${theme}`;

      await page.goto(demoURL + "#feeds/hagezi-adblock-light/records");
      await page.locator(`html[data-theme="${theme}"]`).waitFor();
      await assertRecordTableHeaderAndScroll(page, { tableName: "Feed records", expectTools: true, label: `${tag} Feed records` });

      await page.goto(demoURL + "#feeds/manual-block/records");
      await assertRecordTableHeaderAndScroll(page, {
        tableName: "Feed records",
        expectTools: true,
        expectScroll: false,
        label: `${tag} Manual records`,
      });
      const firstManualBox = page.getByRole("table", { name: "Feed records" }).locator('tbody input[type="checkbox"]').first();
      await press(firstManualBox);
      assert.equal(await firstManualBox.isChecked(), true, `${tag}: demo manual row-1 checkbox toggled`);
      await press(firstManualBox);

      await page.goto(demoURL + "#feed-providers/hagezi/files");
      await assertRecordTableHeaderAndScroll(page, { tableName: "Provider files", expectTools: true, label: `${tag} Provider files` });
      const firstProviderBox = page.getByRole("table", { name: "Provider files" }).locator('tbody input[type="checkbox"]').first();
      await press(firstProviderBox);
      assert.equal(await firstProviderBox.isChecked(), true, `${tag}: demo provider row-1 checkbox toggled`);
      await press(firstProviderBox);
    }

    assert.deepEqual(errors, [], `demo ${cfg.name} errors`);
  }

  // Verify standard workspace .grid-scroll tables and standalone .grid-scroll > .grid.records
  // outside .tab-body preserve top: 0 sticky headers with no row-1 overlap.
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  t.after(() => page.close());
  page.setDefaultTimeout(5_000);
  const base = buildDefaultLiveFixtures(true);
  const manyFeeds = Array.from({ length: 40 }, (_, i) => ({
    ...base.feeds[0],
    id: `feed-${i + 1}`,
    name: `Feed ${i + 1}`,
  }));
  await installLiveCoreStub(page, { startSignedIn: true, fixtures: { feeds: manyFeeds } });
  await page.goto(liveURL + "/feeds");
  const wsTable = page.getByRole("table", { name: "Feeds" });
  await wsTable.locator("tbody tr").first().waitFor();
  const wsCheck = await wsTable.evaluate((tbl) => {
    const scroller = tbl.closest(".grid-scroll");
    const th = tbl.querySelector("thead th");
    const td = tbl.querySelector("tbody td");
    const overlap = th.getBoundingClientRect().bottom - td.getBoundingClientRect().top;
    scroller.scrollTop = 240;
    const thAfter = th.getBoundingClientRect();
    const scAfter = scroller.getBoundingClientRect();
    return {
      thTopCss: getComputedStyle(th).top,
      overlap,
      stickyDelta: Math.abs(thAfter.top - scAfter.top),
    };
  });
  assert.equal(wsCheck.thTopCss, "0px", "workspace .grid-scroll header keeps top: 0");
  assert.ok(wsCheck.overlap <= 0.5, `workspace row 1 overlapped by ${wsCheck.overlap}px`);
  assert.ok(wsCheck.stickyDelta <= 1.5, `workspace sticky header delta ${wsCheck.stickyDelta}px`);

  // Standalone .grid-scroll > .grid.records outside .tab-body (different scroll container).
  const standalone = await page.evaluate(() => {
    const host = document.createElement("div");
    host.className = "grid-scroll";
    host.style.cssText = "position:fixed;left:20px;top:20px;width:360px;height:200px;z-index:99;background:var(--surface)";
    const tbl = document.createElement("table");
    tbl.className = "grid records";
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    const th = document.createElement("th");
    th.textContent = "Rule";
    hr.appendChild(th);
    thead.appendChild(hr);
    const tbody = document.createElement("tbody");
    for (let i = 0; i < 20; i += 1) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.textContent = `row-${i + 1}.example`;
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
    tbl.append(thead, tbody);
    host.appendChild(tbl);
    document.body.appendChild(host);
    const td0 = tbody.querySelector("td");
    const overlap = th.getBoundingClientRect().bottom - td0.getBoundingClientRect().top;
    const thTopCss = getComputedStyle(th).top;
    host.scrollTop = 160;
    const stickyDelta = Math.abs(th.getBoundingClientRect().top - host.getBoundingClientRect().top);
    host.remove();
    return { thTopCss, overlap, stickyDelta };
  });
  assert.equal(standalone.thTopCss, "0px", "standalone .grid-scroll > .grid.records keeps top: 0");
  assert.ok(standalone.overlap <= 0.5, `standalone row 1 overlapped by ${standalone.overlap}px`);
  assert.ok(standalone.stickyDelta <= 1.5, `standalone sticky header delta ${standalone.stickyDelta}px`);
});

test("live Queries Follow keeps the last verified window marked while the browser is offline and resumes without overlap", async (t) => {
  const context = await browser.newContext();
  t.after(() => context.close());
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  const live = await installLiveCoreStub(page, { startSignedIn: true });
  // Hold each list and totals response briefly to observe overlapping refreshes per endpoint.
  const inFlight = { "/logs": 0, "/logs/totals": 0 };
  const sent = { "/logs": [], "/logs/totals": [] };
  let overlaps = 0;
  const track = (endpoint) => async (route) => {
    const params = new URL(route.request().url()).searchParams;
    sent[endpoint].push({ from: params.get("from"), to: params.get("to"), decision: params.get("decision") });
    inFlight[endpoint] += 1;
    if (inFlight[endpoint] > 1) overlaps += 1;
    await new Promise((resolve) => setTimeout(resolve, 300));
    await route.fallback();
    inFlight[endpoint] -= 1;
  };
  await page.route("**/api/ui/v1/logs?*", track("/logs"));
  await page.route("**/api/ui/v1/logs/totals?*", track("/logs/totals"));
  const until = async (predicate, message) => {
    const deadline = Date.now() + 10_000;
    while (!predicate()) {
      assert.ok(Date.now() < deadline, message);
      await page.waitForTimeout(50);
    }
  };
  const idle = () => inFlight["/logs"] === 0 && inFlight["/logs/totals"] === 0;
  // The address names only the preset. Its exact times are in the history entry.
  const shownWindow = () => page.evaluate(() => {
    const { from, to } = history.state.picketWindow;
    return { from, to };
  });
  const sentFor = (endpoint, win) => sent[endpoint].filter((r) => r.from === win.from && r.to === win.to).length;

  await page.goto(liveURL + "/queries?window=1h");
  await page.getByText("tracker.analytics.example").first().waitFor();
  const chartTotal = page.locator(".chart-total");
  await chartTotal.filter({ hasText: "42" }).waitFor();
  await page.getByRole("switch", { name: "Follow" }).click();
  // Let a Follow tick settle so the verified window is one Follow produced.
  const beforeFollow = sent["/logs"].length;
  await until(() => sent["/logs"].length > beforeFollow, "expected a Follow refresh before going offline");
  await until(idle, "Follow refresh did not settle");
  const verified = await shownWindow();
  assert.equal(sentFor("/logs", verified), 1);
  assert.equal(sentFor("/logs/totals", verified), 1);
  const staleNotice = page.locator('[role="alert"]', { hasText: /offline/i });

  // Offline for three ticks: Follow stops at the last verified window and marks it.
  const beforeOffline = { logs: sent["/logs"].length, totals: sent["/logs/totals"].length };
  await context.setOffline(true);
  await staleNotice.waitFor();
  const offline = await shownWindow();
  await page.waitForTimeout(9_500);
  assert.equal(sent["/logs"].length, beforeOffline.logs, "no list request while offline");
  assert.equal(sent["/logs/totals"].length, beforeOffline.totals, "no totals request while offline");
  assert.deepEqual(await shownWindow(), offline, "Follow does not keep advancing the window while requests are paused");
  assert.ok(await staleNotice.isVisible(), "offline notice stays visible");
  const bounds = await staleNotice.locator("time").evaluateAll((els) => els.map((el) => el.getAttribute("datetime")));
  assert.deepEqual(bounds, [new Date(verified.from).toISOString(), new Date(verified.to).toISOString()]);
  await page.getByText("tracker.analytics.example").first().waitFor();
  await chartTotal.filter({ hasText: "42" }).waitFor();

  // Reconnect: the paused window is read once per endpoint, without overlap, and the notice clears.
  await context.setOffline(false);
  await staleNotice.waitFor({ state: "detached" });
  assert.equal(sentFor("/logs", offline), 1, "one list request resumes on reconnect");
  assert.equal(sentFor("/logs/totals", offline), 1, "one totals request resumes on reconnect");
  await chartTotal.filter({ hasText: "42" }).waitFor();
  const afterReconnect = sent["/logs"].length;
  await until(() => sent["/logs"].length > afterReconnect, "Follow ticks resume after reconnect");
  await until(idle, "Follow refresh did not settle after reconnect");

  // A scope change while offline drops the snapshot instead of reusing it for the new scope.
  await context.setOffline(true);
  await staleNotice.waitFor();
  await page.getByRole("button", { name: /\d+ blocked/i }).first().click();
  await staleNotice.waitFor({ state: "detached" });
  assert.equal(await page.locator(".log-gap", { hasText: "Showing last successful results" }).count(), 0);
  assert.equal(await page.getByText("tracker.analytics.example").count(), 0, "old rows are not reused for the new scope");
  await context.setOffline(false);
  await until(
    () => sent["/logs"].some((r) => r.decision === "block") && idle(),
    "blocked scope loads after reconnect",
  );
  assert.equal(overlaps, 0, "no overlapping list or totals requests");
  assert.ok(live.requests.includes("GET /logs"));
});
