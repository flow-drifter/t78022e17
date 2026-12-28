import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { qk } from "@/api/queries/keys";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function baseIdentity(overrides: Record<string, unknown> = {}) {
  return {
    instance_id: "inst-settings-1",
    version: "0.2.0",
    dataset: "ds-settings-1",
    boot_id: "boot-a",
    started_at: "2026-12-20T00:00:00Z",
    fingerprint: "SHA256:corefp1",
    lanca_fingerprint: "SHA256:rootfp1",
    lanca_zones: ["home.arpa"],
    plain_http: false,
    services: { downloads: "", root: "", downloads_http: null, metrics: null, edge_api: null },
    ...overrides,
  };
}

function makeSettings(overrides: Record<string, unknown> = {}) {
  return {
    version: "v1",
    stored: [] as string[],
    read_only: [] as string[],
    release_keys: [],
    crosscheck_paused: false,
    crosscheck_conflicts: [],
    lanca: {
      fingerprint: "SHA256:rootfp1",
      zones: ["home.arpa"],
      created_at: "2026-12-01T00:00:00Z",
      download: "/lanca/ca.crt",
      pem: "",
      clock_synced: true,
      listeners: [],
    },
    settings: {
      web: { port: 8443, tls: "managed", names: ["picket.home.arpa"], addresses: [], bind: null, session_idle: "1h", session_lifetime: "12h" },
      downloads: { port: 8444, bind: null, http_port: null, public_url: null },
      edge_api: { port: 7443, bind: null },
      edge_dns: { name: "dns.home.arpa", port: 5335, dot_port: 853, doh_port: 9853 },
      lanca: { zones: ["home.arpa"] },
      retention: { short_term: "3d", long_term: "60d", raw_downloads_previous: 2 },
      feeds: { max_download_mib: 256, max_per_provider: 50 },
      firewall: { grace_s: 120 },
      dnssec: { audit: { enabled: true }, group: "cloudflare", dedupe_window: "24h", max_per_minute: 120 },
      crosscheck: { enabled: false, group: null as string | null, negative: true, sinkhole: true, dedupe_window: "24h", max_per_minute: 60 },
      resolver: "system" as "system" | { group: string },
      metrics: { enabled: false, port: 9464, bind: null as string | null },
      safety_checks: { security: ["warn-common"], privacy: [] as string[], mixed: [] as string[] },
    },
    ...overrides,
  };
}

const REF_BUNDLES = [
  { id: "warn-common", name: "Common warninglist", purpose: "reference", feeds: [] },
  { id: "warn-privacy", name: "Privacy warninglist", purpose: "reference", feeds: [] },
];

const UPSTREAMS = [
  { id: "cf-doh", name: "Cloudflare DoT", protocol: "dot", ip: "1.1.1.1", port: 853, tls_host: "one.one.one.one", operator: "cloudflare", block_page_ips: [] },
  { id: "q9-doh", name: "Quad9 DoT", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9", block_page_ips: [] },
];

const GROUPS = [
  { id: "cloudflare", name: "Cloudflare", upstreams: ["cf-doh"], strategy: "fastest", optimistic: true, exclude: [], members: [] },
  { id: "quad9", name: "Quad9", upstreams: ["q9-doh"], strategy: "fastest", optimistic: true, exclude: [], members: [] },
  { id: "system", name: "System-named group", upstreams: ["q9-doh"], strategy: "fastest", optimistic: true, exclude: [], members: [] },
];

async function chooseOption(label: string, optionText: string) {
  const trigger = await screen.findByRole("combobox", { name: label });
  fireEvent.click(trigger);
  await screen.findByRole("listbox");
  const opt = await screen.findByRole("option", { name: new RegExp(optionText, "i") });
  fireEvent.pointerDown(opt);
  fireEvent.pointerUp(opt);
  fireEvent.click(opt);
  if (trigger.getAttribute("aria-expanded") === "true") fireEvent.keyDown(opt, { key: "Escape" });
  await waitFor(() => expect(screen.queryByRole("listbox")).not.toBeInTheDocument());
}

describe("Safety checks inheritance, overrides, unavailable reads, and sibling saves (#1317, #1326 checklist #5)", () => {
  it("patches only changed categories, supports explicit empty vs reset, updates Overrides only, and chains sibling saves in both orders", async () => {
    let state = makeSettings();
    const puts: { body: unknown; base: string | null }[] = [];

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/settings", pure: true, body: () => state },
      { method: "GET", path: "/bundles", pure: true, body: () => ({ items: REF_BUNDLES, next_cursor: null }) },
      { method: "GET", path: "/safety-findings", pure: true, body: () => [] },
      { method: "GET", path: "/dnssec/queue", pure: true, body: () => ({ items: [], depth: 0, crosscheck_depth: 0, crosscheck_items: [], crosscheck_paused: false, crosscheck_conflicts: [] }) },
      { method: "GET", path: "/dnssec/results", pure: true, body: () => ({ items: [], next_cursor: null }) },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: (c: Call) => {
          const base = c.query.get("base_version");
          puts.push({ body: c.body, base });
          if (base !== null && base !== state.version) {
            return reply(409, { error: { code: "settings_changed", message: "settings changed elsewhere" } });
          }
          const next = structuredClone(state);
          next.version = `v${puts.length + 1}`;
          const b = c.body as {
            retention?: { short_term?: string | null };
            safety_checks?: Partial<Record<"security" | "privacy" | "mixed", string[] | null>>;
          };
          if (b.retention?.short_term !== undefined) {
            next.settings.retention.short_term = b.retention.short_term ?? "3d";
            next.stored = b.retention.short_term === null
              ? next.stored.filter((k) => k !== "retention.short_term")
              : [...new Set([...next.stored, "retention.short_term"])];
          }
          for (const cat of ["security", "privacy", "mixed"] as const) {
            const v = b.safety_checks?.[cat];
            if (v === undefined) continue;
            const key = `safety_checks.${cat}`;
            if (v === null) {
              next.settings.safety_checks[cat] = cat === "security" ? ["warn-common"] : [];
              next.stored = next.stored.filter((k) => k !== key);
            } else {
              next.settings.safety_checks[cat] = v;
              next.stored = [...new Set([...next.stored, key])];
            }
          }
          state = next;
          return next;
        },
      },
    ]);

    renderLive("/settings");
    const safetySection = (await screen.findByRole("heading", { name: "Safety checks" })).closest("section")!;

    // 1. Unchecking warn-common on Security saves explicit empty [] without sending privacy/mixed.
    await chooseOption("Security reference bundles", "Common warninglist");
    fireEvent.click(within(safetySection).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Safety check settings saved")).toBeInTheDocument();
    expect(puts.at(-1)?.body).toEqual({ safety_checks: { security: [] } });
    expect(screen.getByRole("button", { name: "Overrides only (1)" })).toBeInTheDocument();

    // 2. Overrides only displays Security override and does NOT claim "All settings are using Core defaults".
    fireEvent.click(screen.getByRole("button", { name: "Overrides only (1)" }));
    expect(screen.queryByText("All settings are using Core defaults")).not.toBeInTheDocument();
    expect(within(safetySection).getByRole("combobox", { name: "Security reference bundles" })).toHaveTextContent("None");
    expect(within(safetySection).queryByRole("combobox", { name: "Privacy reference bundles" })).not.toBeInTheDocument();

    // Turn off Overrides only and exercise mixed changes: Reset Security (null) + enable Privacy.
    fireEvent.click(screen.getByRole("button", { name: "Showing overrides (1)" }));
    fireEvent.click(within(safetySection).getByRole("button", { name: "Reset Security to default" }));
    await chooseOption("Privacy reference bundles", "Privacy warninglist");
    fireEvent.click(within(safetySection).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Safety check settings saved")).toBeInTheDocument();
    expect(puts.at(-1)?.body).toEqual({
      safety_checks: { security: null, privacy: ["warn-privacy"] },
    });

    // 3. Edit Settings (retention.short_term) and Safety (mixed) together and save in both orders without self-conflict.
    const shortInput = screen.getByLabelText<HTMLInputElement>("Short-term storage");
    const settingsForm = shortInput.closest("form")!;
    fireEvent.change(shortInput, { target: { value: "5d" } });
    await chooseOption("Mixed reference bundles", "Common warninglist");

    // Save Settings first, then Safety.
    fireEvent.click(within(settingsForm).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(within(safetySection).getByRole("combobox", { name: "Mixed reference bundles" })).toHaveTextContent("Common warninglist");
    fireEvent.click(within(safetySection).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Safety check settings saved")).toBeInTheDocument();
    expect(screen.queryByText("Settings changed elsewhere")).not.toBeInTheDocument();

    // Reverse order: edit both again, save Safety first, then Settings.
    fireEvent.change(shortInput, { target: { value: "7d" } });
    await chooseOption("Mixed reference bundles", "Privacy warninglist");
    fireEvent.click(within(safetySection).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Safety check settings saved")).toBeInTheDocument();
    await waitFor(() => expect(puts.at(-1)?.body).toEqual({ safety_checks: { mixed: ["warn-common", "warn-privacy"] } }));
    expect(shortInput.value).toBe("7d");
    fireEvent.click(within(settingsForm).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(screen.queryByText("Settings changed elsewhere")).not.toBeInTheDocument();
  });

  it("keeps safety draft and version protected across failed background settings refresh, failed bundle/findings reads, and links from bundles/alerts", async () => {
    let failSettings = false;
    let failBundles = true;
    let failFindings = true;
    let serverVersion = "v1";

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      {
        method: "GET",
        path: "/settings",
        refuses: true,
        body: () =>
          failSettings
            ? reply(503, { error: { code: "unavailable", message: "settings refresh failed" } })
            : makeSettings({ version: serverVersion }),
      },
      {
        method: "GET",
        path: "/bundles",
        refuses: true,
        body: () =>
          failBundles
            ? reply(503, { error: { code: "unavailable", message: "bundles unavailable" } })
            : { items: REF_BUNDLES, next_cursor: null },
      },
      {
        method: "GET",
        path: "/safety-findings",
        refuses: true,
        body: () =>
          failFindings
            ? reply(503, { error: { code: "unavailable", message: "findings unavailable" } })
            : [
                {
                  bundle: "warn-common",
                  name: "Common warninglist",
                  feeds: [],
                  checked_feeds: ["f1"],
                  unassigned_feeds: [],
                  open_findings: 2,
                  incomplete: false,
                },
              ],
      },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: (c: Call) => {
          if (c.query.get("base_version") !== serverVersion) {
            return reply(409, { error: { code: "settings_changed", message: "settings changed elsewhere" } });
          }
          return makeSettings({ version: "v3" });
        },
      },
    ]);

    const { qc } = renderLive("/settings");
    const safetySection = (await screen.findByRole("heading", { name: "Safety checks" })).closest("section")!;

    // Failed bundle and findings reads show warnings + Retry rather than pretending to be empty.
    expect(await within(safetySection).findByText("Could not load reference bundles")).toBeInTheDocument();
    expect(within(safetySection).getByText("Could not load reference bundle findings")).toBeInTheDocument();

    // Retry loads reference bundles and findings cleanly.
    failBundles = false;
    failFindings = false;
    for (const btn of within(safetySection).getAllByRole("button", { name: "Retry" })) {
      fireEvent.click(btn);
    }
    const privacyBox = await within(safetySection).findByRole("combobox", { name: "Privacy reference bundles" });
    expect(await within(safetySection).findByText(/2 open · 1 feeds/)).toBeInTheDocument();

    // Stage an edit, then fail a background GET /settings refresh.
    await chooseOption("Privacy reference bundles", "Common warninglist");
    expect(privacyBox).toHaveTextContent("Common warninglist");
    failSettings = true;
    await act(async () => {
      await qc.refetchQueries({ queryKey: qk.settings, exact: true });
    });

    // Draft stays checked and protected by unsaved-draft navigation guard even while background refresh failed.
    expect(await within(safetySection).findByText("Could not refresh settings")).toBeInTheDocument();
    expect(privacyBox).toHaveTextContent("Common warninglist");
    expect(privacyBox).toHaveAttribute("data-edited", "true");
    fireEvent.click(screen.getByRole("link", { name: /^Overview/ }));
    expect(await screen.findByText("Discard unsaved changes?")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Keep editing" }));

    // Another writer changes settings; saving still sends original base_version=v1 and surfaces 409 conflict.
    serverVersion = "v2";
    failSettings = false;
    fireEvent.click(within(safetySection).getByRole("button", { name: "Apply Changes" }));
    expect(await within(safetySection).findByText("Settings changed elsewhere")).toBeInTheDocument();
  });

  it("opens /settings/safety from the bundle Safety settings link and from safety_check_incomplete alerts", async () => {
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/settings", pure: true, body: () => makeSettings() },
      {
        method: "GET",
        path: "/bundles",
        pure: true,
        body: () => ({
          items: [
            { id: "block-1", name: "Block list", purpose: "block", feeds: [] },
            ...REF_BUNDLES,
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/bundles/block-1/status",
        pure: true,
        body: () => ({
          bundle: "block-1",
          purpose: "block",
          status: "ok",
          building: false,
          attempt: 1,
          head: "abcdef1234567890",
          built_at: "2026-12-20T00:00:00Z",
          behind_feeds: [],
          open_alerts: 0,
          previous: null,
          feed_runs: {},
          shards: [],
          ip_shards: [],
          edges: {},
          compiled_totals: {
            dns_keys: 0,
            hot_keys: 0,
            cold_keys: 0,
            wildcard_patterns: 0,
            regex_patterns: 0,
            rich_rules: 0,
            ip_runs: 0,
            browser_rules: 0,
            suricata_signatures: 0,
          },
          safety_checks: [],
        }),
      },
      {
        method: "GET",
        path: "/bundles/block-1/safety-findings",
        pure: true,
        body: () => ({ counts: { warn: 0, allow: 0 }, alerts: [], findings: { items: [], next_cursor: null } }),
      },
      { method: "GET", path: "/safety-findings", pure: true, body: () => [] },
      {
        method: "GET",
        path: "/alerts",
        pure: true,
        body: () => ({
          items: [
            {
              id: 88,
              kind: "safety_check_incomplete",
              dedupe_key: "safety_check_incomplete:warn-common",
              title: "Safety check incomplete",
              type: "operational",
              area: "lists",
              severity: "warning",
              bundle: "warn-common",
              first_seen: "2026-12-20T00:00:00Z",
              last_seen: "2026-12-20T00:05:00Z",
              count: 1,
              state: "open",
              resolved_by_hand: false,
            },
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/alerts/88",
        pure: true,
        body: () => ({
          alert: {
            id: 88,
            kind: "safety_check_incomplete",
            dedupe_key: "safety_check_incomplete:warn-common",
            title: "Safety check incomplete",
            type: "operational",
            area: "lists",
            severity: "warning",
            bundle: "warn-common",
            first_seen: "2026-12-20T00:00:00Z",
            last_seen: "2026-12-20T00:05:00Z",
            count: 1,
            state: "open",
            resolved_by_hand: false,
          },
          history: [],
          evidence_total: 0,
        }),
      },
    ]);

    const { unmount } = renderLive("/bundles/block-1/safety");
    const bundleSafetyLink = await screen.findByRole("link", { name: /Safety settings/i });
    expect(bundleSafetyLink.getAttribute("href")).toBe("/settings/safety");
    fireEvent.click(bundleSafetyLink);
    expect(await screen.findByRole("heading", { name: "Safety checks" })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/settings/safety");
    unmount();

    renderLive("/alerts/88");
    const alertSafetyLink = await screen.findByRole("link", { name: /Safety checks settings/i });
    expect(alertSafetyLink.getAttribute("href")).toBe("/settings/safety");
  });
});

describe("Core duration validation (#1318), independent DNS checks (#1326 checklist #4), System DNS, and metrics bind (#1313, #1314)", () => {
  it("rejects non-Core durations locally and accepts whole days, compound durations, and exact boundaries", async () => {
    let state = makeSettings();
    const puts: unknown[] = [];

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/settings", pure: true, body: () => state },
      { method: "GET", path: "/bundles", pure: true, body: () => ({ items: [], next_cursor: null }) },
      { method: "GET", path: "/safety-findings", pure: true, body: () => [] },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          puts.push(c.body);
          const next = structuredClone(state);
          next.version = `v${puts.length + 1}`;
          const b = c.body as {
            retention?: { short_term?: string; long_term?: string };
            dnssec?: { dedupe_window?: string };
          };
          if (b.retention?.short_term) next.settings.retention.short_term = b.retention.short_term;
          if (b.retention?.long_term) next.settings.retention.long_term = b.retention.long_term;
          if (b.dnssec?.dedupe_window) next.settings.dnssec.dedupe_window = b.dnssec.dedupe_window;
          state = next;
          return next;
        },
      },
    ]);

    renderLive("/settings");
    const shortInput = await screen.findByLabelText<HTMLInputElement>("Short-term storage");
    const dedupeInput = screen.getByLabelText<HTMLInputElement>("Audit repeat interval");
    const form = shortInput.closest("form")!;

    for (const bad of ["1.5d", "3 d", "3600000ms", "0", "59m", "367d", "999999999999999999w"]) {
      fireEvent.change(shortInput, { target: { value: bad } });
      fireEvent.click(within(form).getByRole("button", { name: "Apply Changes" }));
      await waitFor(() => expect(within(form).getByRole("alert")).toBeInTheDocument());
    }
    fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
    expect(shortInput.value).toBe("3d");

    for (const bad of ["1.5d", "3 d", "3600000ms", "0", "59s", "30d1s", "999999999999999999w"]) {
      fireEvent.change(dedupeInput, { target: { value: bad } });
      fireEvent.click(within(form).getByRole("button", { name: "Apply Changes" }));
      await waitFor(() => expect(within(form).getByRole("alert")).toBeInTheDocument());
    }
    expect(puts).toHaveLength(0);

    // Valid whole-day shortcut, compound duration, and exact boundaries submit normalized Core values.
    fireEvent.change(shortInput, { target: { value: "5" } });
    fireEvent.change(screen.getByLabelText("Long-term storage"), { target: { value: "1h" } });
    fireEvent.change(dedupeInput, { target: { value: "1h30m" } });
    fireEvent.click(within(form).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(puts.at(-1)).toEqual({
      retention: { short_term: "5d", long_term: "1h" },
      dnssec: { dedupe_window: "1h30m" },
    });
    expect(shortInput.value).toBe("5d");
    expect(dedupeInput.value).toBe("1h30m");
  });

  it("sends each typed setting under its own path, null once it is reset, and shows what Core says of it beside it", async () => {
    const fields = [
      ["Short-term storage", "retention.short_term", "5d", "5d"],
      ["Long-term storage", "retention.long_term", "90d", "90d"],
      ["Maximum download (MiB)", "feeds.max_download_mib", "300", 300],
      ["Feeds per provider", "feeds.max_per_provider", "70", 70],
      ["Grace after DNS expiry (seconds)", "firewall.grace_s", "30", 30],
      ["Audit repeat interval", "dnssec.dedupe_window", "12h", "12h"],
      ["Checks per minute", "dnssec.max_per_minute", "80", 80],
      ["Cross-check repeat interval", "crosscheck.dedupe_window", "6h", "6h"],
      ["Cross-checks per minute", "crosscheck.max_per_minute", "40", 40],
      ["Metrics port", "metrics.port", "9500", 9500],
      ["Metrics bind address", "metrics.bind", "192.0.2.10", "192.0.2.10"],
    ] as const;
    const view = makeSettings({ stored: fields.map(([, path]) => path) });
    view.settings.crosscheck.enabled = true;
    view.settings.crosscheck.group = "quad9";
    view.settings.metrics.enabled = true;
    view.settings.metrics.bind = "192.0.2.9";
    const puts: unknown[] = [];
    let refuse = false;
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/settings", pure: true, body: () => view },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          puts.push(c.body);
          if (!refuse) return view;
          const issues = fields.map(([, id]) => ({ severity: "error", entity: "settings", id, field: null, code: "bad_setting", message: `Core refuses ${id}` }));
          return reply(422, { error: { code: "validation", message: "Refused", issues } });
        },
      },
    ]);
    const nested = (values: ReadonlyArray<readonly [string, unknown]>) => {
      const out: Record<string, Record<string, unknown>> = {};
      for (const [path, value] of values) {
        const [group = "", name = ""] = path.split(".");
        out[group] = { ...out[group], [name]: value };
      }
      return out;
    };

    renderLive("/settings");
    const first = await screen.findByLabelText("Short-term storage");
    const form = within(first.closest("form")!);
    const apply = () => fireEvent.click(form.getByRole("button", { name: "Apply Changes" }));
    // The answer to a save clears the edits: what is typed before it would be lost.
    const saved = async (count: number) => {
      await waitFor(() => expect(form.queryByRole("button", { name: "Apply Changes" })).not.toBeInTheDocument());
      expect(puts).toHaveLength(count);
    };

    for (const [label, , typed] of fields) fireEvent.change(screen.getByLabelText(label), { target: { value: typed } });
    apply();
    await saved(1);
    expect(puts[0]).toEqual(nested(fields.map(([, path, , sent]) => [path, sent])));

    for (const [label] of fields) fireEvent.click(screen.getByRole("button", { name: `Reset ${label} to default` }));
    apply();
    await saved(2);
    expect(puts[1]).toEqual(nested(fields.map(([, path]) => [path, null])));

    // Only the address may be left empty: it is sent as null, all addresses.
    for (const [label, path] of fields) {
      const input = await screen.findByLabelText<HTMLInputElement>(label);
      fireEvent.change(input, { target: { value: "" } });
      expect(input.validity.valueMissing, label).toBe(path !== "metrics.bind");
      if (path !== "metrics.bind") fireEvent.click(form.getByRole("button", { name: "Cancel" }));
    }
    apply();
    await saved(3);
    expect(puts[2]).toEqual({ metrics: { bind: null } });

    refuse = true;
    fireEvent.change(await screen.findByLabelText("Feeds per provider"), { target: { value: "71" } });
    apply();
    expect(await screen.findByText("Core refuses feeds.max_per_provider")).toBeInTheDocument();
    for (const [label, path] of fields) {
      expect(screen.getByLabelText(label).closest("fieldset")?.nextElementSibling?.textContent, label).toBe(`Core refuses ${path}`);
    }
  });

  it("manages all 6 independent DNS check options, distinguishes Off/Ready/Paused, preserves stored choices when disabled, and preserves explicit System DNS", async () => {
    let bootId = "boot-a";
    let metricsService: string | null = null;
    let state = makeSettings();
    let queuePaused = false;
    const puts: unknown[] = [];

    mockApi([
      {
        method: "GET",
        path: "/identity",
        pure: true,
        body: () =>
          baseIdentity({
            boot_id: bootId,
            services: { downloads: "", root: "", downloads_http: null, metrics: metricsService, edge_api: null },
          }),
      },
      { method: "GET", path: "/settings", pure: true, body: () => state },
      { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: UPSTREAMS, next_cursor: null }) },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: GROUPS, next_cursor: null }) },
      { method: "GET", path: "/proxies", pure: true, body: () => ({ items: [], next_cursor: null }) },
      { method: "GET", path: "/profiles", pure: true, body: () => ({ items: [{ id: "p-home", name: "Home", upstream_group: "cloudflare" }], next_cursor: null }) },
      { method: "GET", path: "/forward-zones", pure: true, body: () => ({ items: [], next_cursor: null }) },
      { method: "GET", path: "/bundles", pure: true, body: () => ({ items: [], next_cursor: null }) },
      { method: "GET", path: "/safety-findings", pure: true, body: () => [] },
      {
        method: "GET",
        path: "/dnssec/queue",
        pure: true,
        body: () => ({
          items: [],
          depth: 0,
          crosscheck_depth: 0,
          crosscheck_items: [],
          crosscheck_paused: queuePaused,
          crosscheck_conflicts: [],
        }),
      },
      { method: "GET", path: "/dnssec/results", pure: true, body: () => ({ items: [], next_cursor: null }) },
      {
        method: "PUT",
        path: "/settings",
        body: (c: Call) => {
          puts.push(c.body);
          const next = structuredClone(state);
          next.version = `v${puts.length + 1}`;
          const b = c.body as {
            crosscheck?: Partial<{
              enabled: boolean | null;
              group: string | null;
              negative: boolean | null;
              sinkhole: boolean | null;
              dedupe_window: string | null;
              max_per_minute: number | null;
            }>;
            resolver?: "system" | { group: string } | null;
            metrics?: Partial<{ enabled: boolean | null; port: number | null; bind: string | null }>;
          };
          if (b.crosscheck) {
            for (const [k, v] of Object.entries(b.crosscheck)) {
              const path = `crosscheck.${k}`;
              if (v === null) {
                next.stored = next.stored.filter((s) => s !== path);
                if (k === "enabled") next.settings.crosscheck.enabled = false;
                if (k === "group") next.settings.crosscheck.group = null;
                if (k === "negative") next.settings.crosscheck.negative = true;
                if (k === "sinkhole") next.settings.crosscheck.sinkhole = true;
                if (k === "dedupe_window") next.settings.crosscheck.dedupe_window = "24h";
                if (k === "max_per_minute") next.settings.crosscheck.max_per_minute = 60;
              } else {
                next.stored = [...new Set([...next.stored, path])];
                (next.settings.crosscheck as Record<string, unknown>)[k] = v;
              }
            }
          }
          if (b.resolver !== undefined) {
            if (b.resolver === null) {
              next.settings.resolver = "system";
              next.stored = next.stored.filter((s) => s !== "resolver");
            } else {
              next.settings.resolver = b.resolver;
              next.stored = [...new Set([...next.stored, "resolver"])];
            }
          }
          if (b.metrics) {
            for (const [k, v] of Object.entries(b.metrics)) {
              const path = `metrics.${k}`;
              if (v === null) {
                next.stored = next.stored.filter((s) => s !== path);
                if (k === "bind") next.settings.metrics.bind = null;
                if (k === "enabled") next.settings.metrics.enabled = false;
              } else {
                next.stored = [...new Set([...next.stored, path])];
                (next.settings.metrics as Record<string, unknown>)[k] = v;
              }
            }
          }
          state = next;
          return next;
        },
      },
    ]);

    const { qc } = renderLive("/settings");
    const activityCard = (await screen.findByRole("heading", { name: /DNSSEC audit activity/i })).closest("section")!;
    expect(within(activityCard).getByText("Off")).toBeInTheDocument();

    // Enable cross-check and configure all 5 sub-options.
    const ccToggle = screen.getByRole("switch", { name: "Cross-check unsigned answers" });
    fireEvent.click(ccToggle);
    await chooseOption("Independent upstream group", "Quad9");
    // Which answers are unsigned comes from the audit: without it the negative check can't run.
    const audit = screen.getByRole("switch", { name: "Enable DNSSEC audit" });
    fireEvent.click(audit);
    expect(screen.getByText("Unavailable: the DNSSEC audit is off")).toBeInTheDocument();
    expect(screen.queryByRole("switch", { name: "Check negative answers" })).not.toBeInTheDocument();
    fireEvent.click(audit);
    fireEvent.click(screen.getByRole("switch", { name: "Check negative answers" }));
    fireEvent.click(screen.getByRole("switch", { name: "Check sinkhole answers" }));
    fireEvent.change(screen.getByLabelText("Cross-check repeat interval"), { target: { value: "2h30m" } });
    fireEvent.change(screen.getByLabelText("Cross-checks per minute"), { target: { value: "90" } });

    const form = ccToggle.closest("form")!;
    fireEvent.click(within(form).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(puts.at(-1)).toEqual({
      crosscheck: {
        enabled: true,
        group: "quad9",
        negative: false,
        sinkhole: false,
        dedupe_window: "2h30m",
        max_per_minute: 90,
      },
    });
    expect(screen.getByRole("button", { name: "Overrides only (6)" })).toBeInTheDocument();
    expect(within(activityCard).getByText("Ready")).toBeInTheDocument();

    // When paused due to overlap, status shows Paused (overlap).
    queuePaused = true;
    state = { ...state, crosscheck_paused: true };
    await act(async () => {
      await qc.refetchQueries();
    });
    expect(await within(activityCard).findByText("Paused (overlap)")).toBeInTheDocument();

    // Disabling cross-check keeps all 5 stored choices and keeps them countable & resettable in Overrides only.
    queuePaused = false;
    state = { ...state, crosscheck_paused: false };
    fireEvent.click(screen.getByRole("switch", { name: "Cross-check unsigned answers" }));
    fireEvent.click(within(form).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(puts.at(-1)).toEqual({ crosscheck: { enabled: null } });
    expect(state.settings.crosscheck.group).toBe("quad9");
    expect(screen.getByRole("button", { name: "Overrides only (5)" })).toBeInTheDocument();
    expect(within(activityCard).getByText("Off")).toBeInTheDocument();

    // Overrides only exposes the stored disabled options for inspection and reset.
    fireEvent.click(screen.getByRole("button", { name: "Overrides only (5)" }));
    expect(screen.getByRole("button", { name: "Reset Independent upstream group to default" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reset Check negative answers to default" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Showing overrides (5)" }));

    // Explicit System DNS stays distinct from an upstream group named "system" and Reset sends null.
    await chooseOption("Resolve service hostnames", "System-named group");
    fireEvent.click(within(form).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(puts.at(-1)).toEqual({ resolver: { group: "system" } });

    await chooseOption("Resolve service hostnames", "^System DNS$");
    fireEvent.click(within(form).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(puts.at(-1)).toEqual({ resolver: "system" });

    fireEvent.click(screen.getByRole("button", { name: "Reset Resolve service hostnames to default" }));
    fireEvent.click(within(form).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Changes saved")).toBeInTheDocument();
    expect(puts.at(-1)).toEqual({ resolver: null });

    // Metrics bind validation + persistent restart guidance clearing after restart.
    const metricsBind = screen.getByLabelText<HTMLInputElement>("Metrics bind address");
    fireEvent.change(metricsBind, { target: { value: "fe80::1" } });
    fireEvent.click(within(form).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(/link-local/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("switch", { name: "Enable metrics endpoint" }));
    fireEvent.change(metricsBind, { target: { value: "192.0.2.20" } });
    fireEvent.click(within(form).getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Restart Core to apply metrics changes")).toBeInTheDocument();
    expect(puts.at(-1)).toEqual({ metrics: { enabled: true, bind: "192.0.2.20" } });

    bootId = "boot-b";
    metricsService = "http://192.0.2.20:9464/metrics";
    await act(async () => {
      await qc.invalidateQueries();
    });
    await waitFor(() => expect(screen.queryByText("Restart Core to apply metrics changes")).not.toBeInTheDocument());
  });
});
