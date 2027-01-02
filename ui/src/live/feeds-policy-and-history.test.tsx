import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { qk } from "@/api/queries/keys";
import type { FeedDef, FeedStatus, ResolvedView, RunDetail, RunRow } from "@/api/types";
import { parseCoreDuration } from "@/lib/duration";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { saveEnded } from "@/test/save-bar";
import { queryTime } from "@/shared/routes";
import { clickFeedTransfer, openFeedText, openFeedTransfer } from "@/test/feed-files";
import { LiveApp } from "./app";
import {
  RESET_FIELD,
  applyFeedSettingsDraft,
  isFeedSettingsDirty,
  resolveFeedLayers,
  validateFeedSettings,
} from "./feed-settings";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function emptyMatchKinds() {
  return {
    dns_exact: 0,
    dns_subdomains: 0,
    dns_pattern: 0,
    dns_regex: 0,
    dns_rewrite: 0,
    dns_exception: 0,
    ip_literal: 0,
    ip_range: 0,
    browser_network: 0,
    browser_cosmetic: 0,
    browser_other: 0,
  };
}

function baseFeedStatus(overrides: Partial<FeedStatus> & { feed: string; name: string }): FeedStatus {
  return {
    enabled: true,
    manual: false,
    provider: "gh-lists",
    file: "lists/plain.txt",
    busy: false,
    failures: 0,
    failures_24h: 0,
    checks_24h: 4,
    changes_7d: 2,
    delay: { sample: { exact: 0, interval_only: 0 }, window_s: 604_800 },
    hits_24h: { decisive: 10, also_matched: 2 },
    totals: { dns: 100, ip: 0, browser: 0 },
    original_signatures: 0,
    nothing_for_dns: false,
    includes: { files: 0, names: [] },
    active_by_kind: { ...emptyMatchKinds(), dns_exact: 100 },
    applicable: {},
    last_change: "2026-12-19T08:00:00Z",
    last_check: "2026-12-19T12:00:00Z",
    last_download: "2026-12-19T08:00:00Z",
    next_check: "2026-12-19T13:00:00Z",
    ...overrides,
  };
}

function baseRunRow(overrides: Partial<RunRow> & { id: number; feed_id: string }): RunRow {
  return {
    kind: "download",
    status: "accepted",
    added: { dns: 10, ip: 0, browser: 0 },
    removed: { dns: 2, ip: 0, browser: 0 },
    total: { dns: 100, ip: 0, browser: 0 },
    policy_dropped: {},
    updated_at: "2026-12-19T08:00:00Z",
    downloaded_at: "2026-12-19T08:00:05Z",
    confirmed_at: "2026-12-19T08:00:10Z",
    ...overrides,
  };
}

const CORE_UPDATE_GATE_DEFAULTS = {
  min_entries: 1,
  max_entries: null,
  max_change_ratio: 0.5,
  min_change_allowance: 100,
  confirm_after: "1h",
  max_parse_error_ratio: 0.01,
  reject_drop_ratio: 0.99,
  reject_drop_min_entries: 100,
} as const;

const CORE_MODE_DEFAULTS = {
  dns: { mode: "replace" as const },
  ip: { mode: "replace" as const },
  browser: { mode: "drop" as const },
  suricata: { mode: "replace" as const },
} as const;

function makeResolvedView(stored: FeedDef, effective: FeedDef): ResolvedView {
  const isManual = !stored.provider;
  const inherited: FeedDef = {
    format: stored.format,
    format_options: {
      strict_hostnames: false,
      ...(stored.format === "plain" ? { domains_as: "exact" } : {}),
    },
    update_gates: { ...CORE_UPDATE_GATE_DEFAULTS },
    modes: {
      dns: { ...CORE_MODE_DEFAULTS.dns },
      ip: { ...CORE_MODE_DEFAULTS.ip },
      browser: isManual ? { mode: "replace" } : { ...CORE_MODE_DEFAULTS.browser },
      suricata: { ...CORE_MODE_DEFAULTS.suricata },
    },
    rule_policy: isManual
      ? { redirects: "keep", client_rules: "keep", browser_changes: "keep" }
      : { redirects: "drop", client_rules: "drop", browser_changes: "keep" },
  };
  return {
    chain: [{ layer: "defaults" }, { layer: "feed", id: stored.id ?? null }],
    stored,
    inherited,
    effective,
    provenance: {},
  };
}

describe("Core duration parser, feed validation, and stored-intent patch (#1070)", () => {
  it("matches Core DurationStr::parse rules and rejects decimals, ms, spaces, and uppercase units", () => {
    expect(parseCoreDuration("0")).toBe(0);
    expect(parseCoreDuration("0s")).toBe(0);
    expect(parseCoreDuration("30s")).toBe(30);
    expect(parseCoreDuration("3600")).toBe(3600);
    expect(parseCoreDuration("1h30m")).toBe(5400);
    expect(parseCoreDuration("7d")).toBe(7 * 86_400);
    expect(parseCoreDuration("1w")).toBe(7 * 86_400);
    expect(parseCoreDuration("366d")).toBe(366 * 86_400);

    expect(parseCoreDuration("")).toBeNull();
    expect(parseCoreDuration("1.5h")).toBeNull();
    expect(parseCoreDuration("500ms")).toBeNull();
    expect(parseCoreDuration("1h 30m")).toBeNull();
    expect(parseCoreDuration("1H")).toBeNull();
    expect(parseCoreDuration("-5s")).toBeNull();
  });

  it("validates Core bounds, treats equivalent durations as clean, and applies minimal stored-intent patches", () => {
    const stored: FeedDef = {
      id: "plain-custom",
      name: "Plain Custom",
      format: "plain",
      provider: "gh-lists",
      file: "plain.txt",
      format_options: { domains_as: "subdomains", strict_hostnames: true },
      update_gates: {
        max_change_ratio: 0.25,
        confirm_after: "2h",
        min_entries: null,
        reject_drop_ratio: null,
      },
      modes: { dns: { mode: "aggregate", expire_after: "14d" } },
      rule_policy: { redirects: "keep" },
    };
    const effective: FeedDef = {
      ...stored,
      update_gates: { ...CORE_UPDATE_GATE_DEFAULTS, ...stored.update_gates },
      modes: {
        dns: { mode: "aggregate", expire_after: "14d" },
        ip: { mode: "replace" },
        browser: { mode: "drop" },
        suricata: { mode: "replace" },
      },
    };
    const layers = resolveFeedLayers(makeResolvedView(stored, effective));

    const badErrors = validateFeedSettings(
      layers,
      {
        gates: {
          confirm_after: "8d",
          reject_drop_ratio: "0",
          min_entries: "200",
          max_entries: "100",
          max_parse_error_ratio: "101",
        },
        modes: { dns: { mode: "aggregate", expire_after: "30m" } },
      },
      { format: "plain", isManual: false },
    );
    expect(badErrors["update_gates.confirm_after"]).toBeTruthy();
    expect(badErrors["update_gates.reject_drop_ratio"]).toBeTruthy();
    expect(badErrors["update_gates.max_entries"]).toBeTruthy();
    expect(badErrors["update_gates.max_parse_error_ratio"]).toBeTruthy();
    expect(badErrors["modes.dns"]).toBeTruthy();

    // Malformed partial numeric input ("1e") fails validation rather than disabling nullable gates.
    const partialErrors = validateFeedSettings(
      layers,
      { gates: { min_entries: "1e", reject_drop_ratio: "1e2" } },
      { format: "plain", isManual: false },
    );
    expect(partialErrors["update_gates.min_entries"]).toBeTruthy();
    expect(partialErrors["update_gates.reject_drop_ratio"]).toBeTruthy();

    // Equivalent durations (120m === 2h, 2w === 14d) do not mark the form dirty.
    expect(
      isFeedSettingsDirty(
        effective,
        layers,
        {
          gates: { confirm_after: "120m" },
          modes: { dns: { mode: "aggregate", expire_after: "2w" } },
        },
        { format: "plain", isManual: false },
      ),
    ).toBe(false);

    // Editing only confirm_after preserves every other non-default override and rule_policy.
    const patched = applyFeedSettingsDraft(
      stored,
      { gates: { confirm_after: "4h" } },
      { format: "plain", isManual: false },
    );
    expect(patched).toEqual({
      ...stored,
      update_gates: {
        max_change_ratio: 0.25,
        confirm_after: "4h",
        min_entries: null,
        reject_drop_ratio: null,
      },
    });

    // Resetting domains_as and switching DNS from aggregate to replace drops domains_as and expire_after cleanly.
    const resetAndReplaced = applyFeedSettingsDraft(
      stored,
      {
        domainsAs: RESET_FIELD,
        gates: { reject_drop_ratio: RESET_FIELD },
        modes: { dns: { mode: "replace", expire_after: "14d" } },
      },
      { format: "plain", isManual: false },
    );
    expect(resetAndReplaced.format_options).toEqual({ strict_hostnames: true });
    expect(resetAndReplaced.update_gates).toEqual({
      max_change_ratio: 0.25,
      confirm_after: "2h",
      min_entries: null,
    });
    expect(resetAndReplaced.modes).toEqual({ dns: { mode: "replace" } });

    // Manual feed never writes provider-only gates even if provided.
    const manualStored: FeedDef = { id: "man-1", name: "Manual", format: "plain" };
    const manualPatched = applyFeedSettingsDraft(
      manualStored,
      { gates: { max_parse_error_ratio: "5", confirm_after: "3h", max_change_ratio: "10" } },
      { format: "plain", isManual: true },
    );
    expect(manualPatched.update_gates).toEqual({ max_parse_error_ratio: 0.05 });
  });
});

describe("live feed settings, run details/samples, manual reload alignment, and skipped provider files (#1070)", () => {
  it("saves from a non-default starting policy preserving unchanged options, supports reset, and shows Core 422 errors", async () => {
    let stored: FeedDef = {
      id: "plain-policy",
      name: "Plain Policy",
      format: "plain",
      category: "security",
      provider: "gh-lists",
      file: "lists/plain.txt",
      enabled: true,
      format_options: { domains_as: "subdomains", strict_hostnames: true },
      update_gates: {
        max_change_ratio: 0.25,
        confirm_after: "2h",
        min_entries: null,
        reject_drop_ratio: null,
      },
      modes: { dns: { mode: "aggregate", expire_after: "14d" } },
      rule_policy: { redirects: "keep" },
    };
    const buildEffective = (s: FeedDef): FeedDef => ({
      ...s,
      format_options: {
        strict_hostnames: s.format_options?.strict_hostnames ?? false,
        domains_as: s.format_options?.domains_as ?? "exact",
      },
      update_gates: { ...CORE_UPDATE_GATE_DEFAULTS, ...s.update_gates },
      modes: {
        dns: s.modes?.dns ?? { ...CORE_MODE_DEFAULTS.dns },
        ip: s.modes?.ip ?? { ...CORE_MODE_DEFAULTS.ip },
        browser: s.modes?.browser ?? { ...CORE_MODE_DEFAULTS.browser },
        suricata: s.modes?.suricata ?? { ...CORE_MODE_DEFAULTS.suricata },
      },
    });

    let failNextPut = false;
    const api = mockApi([
      {
        method: "GET",
        path: "/feeds",
        pure: true,
        body: () => ({ items: [buildEffective(stored)], next_cursor: null }),
      },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feeds/plain-policy/status",
        body: baseFeedStatus({
          feed: "plain-policy",
          name: "Plain Policy",
          applicable: {
            "format_options.domains_as": { applies: true },
            "modes.dns": { applies: true },
            "modes.ip": { applies: true },
            "modes.browser": { applies: false, reason: "A plain list holds no browser rules" },
            "modes.suricata": { applies: false, reason: "A plain list holds no Suricata signatures" },
          },
        }),
      },
      {
        method: "GET",
        path: "/feeds/plain-policy/resolved",
        pure: true,
        body: () => makeResolvedView(stored, buildEffective(stored)),
      },
      { method: "GET", path: "/feeds/plain-policy/summaries", body: [] },
      { method: "GET", path: "/feeds/plain-policy/entries", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "PUT",
        path: "/feeds/plain-policy",
        refuses: true,
        body: (call: Call) => {
          if (failNextPut) {
            failNextPut = false;
            return reply(422, {
              error: {
                code: "validation_failed",
                message: "validation failed",
                issues: [
                  {
                    severity: "error",
                    entity: "feed",
                    id: "plain-policy",
                    field: "update_gates.confirm_after",
                    code: "range",
                    message: "confirm_after must be ≤ 7d",
                  },
                ],
              },
            });
          }
          stored = call.body as FeedDef;
          return buildEffective(stored);
        },
      },
    ]);

    renderLive("/feeds/plain-policy/settings");

    // Non-default starting policy values are displayed.
    const changeLimit = await screen.findByLabelText<HTMLInputElement>("Change limit (%)");
    const confirmAfter = screen.getByLabelText<HTMLInputElement>("Confirmation delay");
    const dropRatio = screen.getByLabelText<HTMLInputElement>("Large drop (%)");
    const minEntries = screen.getByLabelText<HTMLInputElement>("Fewest entries");
    const dnsExpiry = screen.getByLabelText<HTMLInputElement>("Expire missing DNS rules after");

    expect(changeLimit.value).toBe("25");
    expect(confirmAfter.value).toBe("2h");
    expect(dropRatio.value).toBe("");
    expect(minEntries.value).toBe("");
    expect(dnsExpiry.value).toBe("14d");
    expect(screen.getByRole("switch", { name: "Strict hostnames" })).toHaveAttribute("aria-checked", "true");
    expect(screen.queryByRole("combobox", { name: "Browser rules" })).not.toBeInTheDocument();

    // Of the other thresholds, only those set on this feed are there.
    for (const name of ["Changes always allowed", "Unreadable lines (%)", "Large drop applies from", "Most entries"]) {
      expect(screen.queryByLabelText(name)).not.toBeInTheDocument();
    }

    // Client validation blocks invalid values (including malformed "1e" in Fewest entries) before sending PUT.
    fireEvent.change(minEntries, { target: { value: "1e" } });
    expect(await screen.findByText(/whole number of 0 or more/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Apply Changes" })).toBeDisabled();
    fireEvent.change(minEntries, { target: { value: "" } });

    fireEvent.change(dropRatio, { target: { value: "0" } });
    expect(await screen.findByText(/percentage above 0 and up to 100/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Apply Changes" })).toBeDisabled();

    // Restore blank (disabled) and change only confirm_after -> 4h.
    fireEvent.change(dropRatio, { target: { value: "" } });
    fireEvent.change(confirmAfter, { target: { value: "4h" } });
    expect(screen.getByRole("button", { name: "Apply Changes" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    await waitFor(() => {
      const put = api.calls.find((c) => c.method === "PUT" && c.path === "/feeds/plain-policy");
      expect(put).toBeDefined();
      expect(put?.body).toEqual({
        id: "plain-policy",
        name: "Plain Policy",
        format: "plain",
        category: "security",
        provider: "gh-lists",
        file: "lists/plain.txt",
        enabled: true,
        format_options: { domains_as: "subdomains", strict_hostnames: true },
        update_gates: {
          max_change_ratio: 0.25,
          confirm_after: "4h",
          min_entries: null,
          reject_drop_ratio: null,
        },
        modes: { dns: { mode: "aggregate", expire_after: "14d" } },
        rule_policy: { redirects: "keep" },
      });
    });

    await saveEnded();
    // Resetting Domain matching and Large drop removes those keys without touching strict_hostnames or rule_policy.
    fireEvent.click(await screen.findByRole("button", { name: "Reset Domain matching to default" }));
    fireEvent.click(screen.getByRole("button", { name: "Reset Large drop (%) to default" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    await waitFor(() => {
      const puts = api.calls.filter((c) => c.method === "PUT" && c.path === "/feeds/plain-policy");
      expect(puts).toHaveLength(2);
      expect(puts[1]?.body).toMatchObject({
        format_options: { strict_hostnames: true },
        update_gates: { max_change_ratio: 0.25, confirm_after: "4h", min_entries: null },
        rule_policy: { redirects: "keep" },
      });
      const body = puts[1]?.body as FeedDef;
      expect(Object.hasOwn(body.format_options ?? {}, "domains_as")).toBe(false);
      expect(Object.hasOwn(body.update_gates ?? {}, "reject_drop_ratio")).toBe(false);
    });
    await waitFor(() => {
      expect(screen.queryByRole("button", { name: "Apply Changes" })).not.toBeInTheDocument();
    });
    // Reset, it is Core's default again and shows no more.
    expect(screen.queryByLabelText("Large drop (%)")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Fewest entries")).toBeInTheDocument();

    // Core 422 field error renders inline beside the field and opens the thresholds group.
    failNextPut = true;
    const confirmInput = screen.getByLabelText("Confirmation delay");
    fireEvent.change(confirmInput, { target: { value: "6d" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    const confirmField = confirmInput.closest(".field")!;
    expect(await within(confirmField as HTMLElement).findByText(/confirm_after must be ≤ 7d/i)).toBeInTheDocument();
    expect(confirmInput.closest("details")).toHaveAttribute("open");
  });

  it("shows loading and error retry states when /resolved fails and supports Suricata aggregate expiry flow", async () => {
    let stored: FeedDef = {
      id: "suricata-ids",
      name: "Suricata IDS",
      format: "suricata",
      category: "security",
      provider: "gh-lists",
      file: "ids.rules",
      enabled: true,
    };
    const effectiveOf = (s: FeedDef): FeedDef => ({
      ...s,
      format_options: { strict_hostnames: false, ...s.format_options },
      update_gates: { ...CORE_UPDATE_GATE_DEFAULTS, ...s.update_gates },
      modes: {
        dns: s.modes?.dns ?? { ...CORE_MODE_DEFAULTS.dns },
        ip: s.modes?.ip ?? { ...CORE_MODE_DEFAULTS.ip },
        browser: s.modes?.browser ?? { ...CORE_MODE_DEFAULTS.browser },
        suricata: s.modes?.suricata ?? { ...CORE_MODE_DEFAULTS.suricata },
      },
    });

    let failResolved = true;
    const api = mockApi([
      { method: "GET", path: "/feeds", pure: true, body: () => ({ items: [effectiveOf(stored)], next_cursor: null }) },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feeds/suricata-ids/status",
        body: baseFeedStatus({
          feed: "suricata-ids",
          name: "Suricata IDS",
          file: "ids.rules",
          applicable: {
            "format_options.domains_as": { applies: false, reason: "plain only" },
            "modes.dns": { applies: true },
            "modes.ip": { applies: true },
            "modes.browser": { applies: false, reason: "adblock only" },
            "modes.suricata": { applies: true },
          },
        }),
      },
      {
        method: "GET",
        path: "/feeds/suricata-ids/resolved",
        refuses: true,
        body: () => {
          if (failResolved) {
            return reply(503, { error: { code: "unavailable", message: "core busy" } });
          }
          return makeResolvedView(stored, effectiveOf(stored));
        },
      },
      { method: "GET", path: "/feeds/suricata-ids/summaries", body: [] },
      { method: "GET", path: "/feeds/suricata-ids/entries", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/references", body: { uses: [], used_by: [] } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "PUT",
        path: "/feeds/suricata-ids",
        body: (call: Call) => {
          stored = call.body as FeedDef;
          return effectiveOf(stored);
        },
      },
    ]);

    renderLive("/feeds/suricata-ids/settings");

    // Failed /resolved renders an error note with Retry and hides the form so defaults are never guessed.
    expect(await screen.findByText("Could not load feed settings")).toBeInTheDocument();
    expect(screen.queryByLabelText("Change limit (%)")).not.toBeInTheDocument();

    failResolved = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    const suricataSelect = await screen.findByRole("combobox", { name: "Original Suricata signatures" });

    // A feed that sets no threshold offers two.
    const thresholds = screen.getByText("Update thresholds").closest("details")!;
    expect(within(thresholds).getAllByRole("textbox").map((input) => input.getAttribute("aria-label"))).toEqual([
      "Change limit (%)",
      "Confirmation delay",
    ]);

    // Switch Suricata mode to Keep adding (aggregate), validate bad expiry, then save valid expiry.
    fireEvent.click(suricataSelect);
    const aggOption = await screen.findByRole("option", { name: "Keep adding" });
    fireEvent.pointerDown(aggOption);
    fireEvent.mouseUp(aggOption);
    fireEvent.click(aggOption);

    const expiryInput = await screen.findByLabelText<HTMLInputElement>("Expire missing IDS rules after");
    fireEvent.change(expiryInput, { target: { value: "30m" } });
    expect(await screen.findByText(/expiry between 1h and 366d/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Apply Changes" })).toBeDisabled();

    fireEvent.change(expiryInput, { target: { value: "30d" } });
    expect(screen.getByRole("button", { name: "Apply Changes" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    await waitFor(() => {
      const put = api.calls.find((c) => c.method === "PUT" && c.path === "/feeds/suricata-ids");
      expect(put?.body).toEqual({
        id: "suricata-ids",
        name: "Suricata IDS",
        format: "suricata",
        category: "security",
        provider: "gh-lists",
        file: "ids.rules",
        enabled: true,
        modes: { suricata: { mode: "aggregate", expire_after: "30d" } },
      });
    });
  });

  it("shows why a provider feed's last check failed", async () => {
    const error = "the list is over the 256 MiB download limit; raise feeds.max_download_mib";
    const feed: FeedDef = {
      id: "big",
      name: "Big",
      provider: "gh-lists",
      file: "big.txt",
      format: "plain",
      category: "privacy",
      enabled: true,
    };
    mockApi([
      { method: "GET", path: "/feeds", pure: true, body: () => ({ items: [feed], next_cursor: null }) },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feeds/big/status",
        body: baseFeedStatus({ feed: "big", name: "Big", file: "big.txt", failures: 1, last_error: error, last_check: "2026-12-19T15:00:00Z", last_ok: "2026-12-19T14:00:00Z" }),
      },
      { method: "GET", path: "/feeds/big/resolved", pure: true, body: () => makeResolvedView(feed, feed) },
      { method: "GET", path: "/feeds/big/summaries", body: [] },
      { method: "GET", path: "/feeds/big/entries", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/alerts", body: { items: [{ id: 31, kind: "feed_down", feed: "big", feed_provider: "gh-lists", area: "health", type: "operational", severity: "warning", state: "open", title: "Failing", details: {} }], next_cursor: null } },
    ]);

    renderLive("/feeds/big");
    expect(await screen.findByText(error)).toBeInTheDocument();
    expect(screen.getByText(/The feed keeps the records it has\./)).toHaveTextContent(/A check last worked/);
    expect(await screen.findByRole("link", { name: "View alert" })).toHaveAttribute("href", "/alerts/31");
  });

  const manualEffective = (s: FeedDef): FeedDef => ({
    ...s,
    format_options: { strict_hostnames: false, ...(s.format === "plain" ? { domains_as: "exact" } : {}), ...s.format_options },
    update_gates: { ...CORE_UPDATE_GATE_DEFAULTS, ...s.update_gates },
    rule_policy: { redirects: "keep", client_rules: "keep", browser_changes: "keep", ...s.rule_policy },
    modes: { ...CORE_MODE_DEFAULTS, browser: { mode: "replace" }, ...s.modes },
  });

  function mockManualFeed(initial: FeedDef & { id: string; name: string }) {
    const path = `/feeds/${initial.id}`;
    let stored: FeedDef = initial;
    return mockApi([
      { method: "GET", path: "/feeds", pure: true, body: () => ({ items: [manualEffective(stored)], next_cursor: null }) },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: `${path}/status`,
        body: baseFeedStatus({
          feed: initial.id,
          name: initial.name,
          manual: true,
          provider: null,
          file: null,
          last_check: null,
          last_download: null,
          next_check: null,
          saved_at: "2026-12-19T09:00:00Z",
          last_change: "2026-12-19T09:00:00Z",
          version: "abcdef1234567890",
          totals: { dns: 5, ip: 0, browser: 0 },
          active_by_kind: { ...emptyMatchKinds(), dns_exact: 5 },
        }),
      },
      { method: "GET", path: `${path}/resolved`, pure: true, body: () => makeResolvedView(stored, manualEffective(stored)) },
      { method: "GET", path: `${path}/summaries`, body: [] },
      { method: "GET", path: `${path}/entries`, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "PUT",
        path,
        body: (call: Call) => {
          stored = call.body as FeedDef;
          return manualEffective(stored);
        },
      },
    ]);
  }

  it.each(["plain", "adblock", "suricata"] as const)("offers a manual %s list no rule policy, thresholds or rule handling", async (format) => {
    const feed: FeedDef & { id: string; name: string } = { id: "manual-list", name: "Manual list", format, category: "privacy", enabled: true };
    // An import stores the defaults too. They are no choice to show.
    if (format === "adblock") {
      feed.rule_policy = { redirects: "keep", client_rules: "keep", browser_changes: "keep" };
      feed.modes = { ...CORE_MODE_DEFAULTS, browser: { mode: "replace" } };
    }
    const api = mockManualFeed(feed);

    renderLive("/feeds/manual-list");
    expect(await screen.findByText("Saved file")).toBeInTheDocument();
    expect(screen.getByText("abcdef12")).toBeInTheDocument();
    expect(screen.queryByText("Last check")).not.toBeInTheDocument();
    expect(screen.queryByText("Last download")).not.toBeInTheDocument();
    expect(screen.queryByText("Next check")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const strict = await screen.findByRole("switch", { name: "Strict hostnames" });
    for (const title of ["Rule policy", "Update thresholds", "Rule handling"]) {
      expect(screen.queryByText(title)).not.toBeInTheDocument();
    }

    fireEvent.click(strict);
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const put = api.calls.find((c) => c.method === "PUT" && c.path === "/feeds/manual-list");
      expect(put?.body).toEqual({ ...feed, format_options: { strict_hostnames: true } });
    });
  });

  it("shows what a manual list is set to do otherwise, and resets it", async () => {
    const feed: FeedDef & { id: string; name: string } = {
      id: "manual-set",
      name: "Manual set",
      format: "adblock",
      category: "privacy",
      enabled: true,
      modes: { dns: { mode: "replace" }, browser: { mode: "drop" } },
      rule_policy: { redirects: "drop", client_rules: "keep" },
      update_gates: { max_parse_error_ratio: 0.05, max_change_ratio: 0.2 },
    };
    const api = mockManualFeed(feed);

    renderLive("/feeds/manual-set/settings");
    expect(await screen.findByRole("combobox", { name: "Browser rules" })).toHaveTextContent("Not stored");
    expect(screen.getByRole("combobox", { name: "Redirects" })).toHaveTextContent("Drop");
    expect(screen.getByLabelText<HTMLInputElement>("Unreadable lines (%)").value).toBe("5");
    for (const name of ["DNS rules", "IP rules", "Client-specific rules"]) {
      expect(screen.queryByRole("combobox", { name })).not.toBeInTheDocument();
    }
    expect(screen.queryByLabelText("Change limit (%)")).not.toBeInTheDocument();

    for (const label of ["Browser rules", "Redirects", "Unreadable lines (%)"]) {
      fireEvent.click(screen.getByRole("button", { name: `Reset ${label} to default` }));
    }
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const put = api.calls.find((c) => c.method === "PUT" && c.path === "/feeds/manual-set");
      expect(put?.body).toEqual({
        ...feed,
        modes: { dns: { mode: "replace" } },
        rule_policy: { client_rules: "keep" },
        update_gates: { max_change_ratio: 0.2 },
      });
    });
    for (const title of ["Rule policy", "Update thresholds", "Rule handling"]) {
      await waitFor(() => expect(screen.queryByText(title)).not.toBeInTheDocument());
    }
  });

  describe("a threshold that stopped the newest update", () => {
    const list: FeedDef & { id: string } = {
      id: "stopped",
      name: "Stopped list",
      format: "plain",
      category: "privacy",
      provider: "gh-lists",
      file: "stopped.txt",
      enabled: true,
    };
    type Pending = NonNullable<FeedStatus["pending_update"]>;
    const stoppedUpdate = (status: "held" | "rejected", gate: string, reason: string): Pending => ({
      run: 54,
      status,
      gate,
      reason,
      actions: ["discard", "check_now"],
      changes: [],
      next: { kind: "none", explanation: "", ways: [] },
      regate_queued: false,
    });
    const UNREADABLE = stoppedUpdate("rejected", "parse_errors", "20 of 1000 rule lines can't be read (2.00 % > 1.00 %)");

    function openStopped(path: string, pending: Pending | null, set?: FeedDef["update_gates"], statusAnswers: Promise<void> | null = null) {
      let stored: FeedDef = set ? { ...list, update_gates: set } : list;
      let current = pending;
      const effective = () => ({ ...stored, update_gates: { ...CORE_UPDATE_GATE_DEFAULTS, ...stored.update_gates }, modes: CORE_MODE_DEFAULTS });
      const api = mockApi([
        { method: "GET", path: "/feeds", pure: true, body: () => ({ items: [effective()], next_cursor: null }) },
        { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
        {
          method: "GET",
          path: "/feeds/stopped/status",
          pure: true,
          body: async () => {
            await statusAnswers;
            return baseFeedStatus({ feed: "stopped", name: "Stopped list", file: "stopped.txt", pending_update: current });
          },
        },
        { method: "GET", path: "/feeds/stopped/resolved", pure: true, body: () => makeResolvedView(stored, effective()) },
        { method: "GET", path: "/feeds/stopped/summaries", body: [] },
        { method: "GET", path: "/feeds/stopped/entries", body: { items: [], next_cursor: null } },
        { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
        { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
        {
          method: "PUT",
          path: "/feeds/stopped",
          body: (call: Call) => {
            stored = call.body as FeedDef;
            return effective();
          },
        },
      ]);
      const { qc } = renderLive(path);
      /** A newer update passes, and the console reads the status again. */
      const pass = async () => {
        current = null;
        await act(() => qc.invalidateQueries({ queryKey: qk.feed("stopped", "status") }));
        await waitFor(() => expect(qc.getQueryData<FeedStatus>(qk.feed("stopped", "status"))?.pending_update).toBeNull());
      };
      return { api, pass };
    }

    const offered = async () => {
      const details = (await screen.findByLabelText("Change limit (%)")).closest("details")!;
      return within(details).getAllByRole("textbox", { hidden: true }).map((input) => input.getAttribute("aria-label"));
    };
    const TWO = ["Change limit (%)", "Confirmation delay"];

    it("shows the change limit as it was typed, and saves it without rounding", async () => {
      const { api } = openStopped("/feeds/stopped/settings", null);
      const input = await screen.findByLabelText<HTMLInputElement>("Change limit (%)");
      const type = (value: string) => {
        fireEvent.change(input, { target: { value } });
        expect(input.value).toBe(value);
      };
      // In floating point 0.14 * 100 is 14.000000000000002, and 1.4 / 100 is 0.013999999999999999.
      for (const [steps, ratio] of [
        [["14"], 0.14],
        [["29"], 0.29],
        [["1.4"], 0.014],
        [["12.5"], 0.125],
        [["0", "0.0", "0.05"], 0.0005],
      ] as const) {
        steps.forEach(type);
        fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
        await waitFor(() => expect(api.calls.findLast((c) => c.method === "PUT")?.body).toEqual({ ...list, update_gates: { max_change_ratio: ratio } }));
        await saveEnded();
        expect(input.value).toBe(steps.at(-1));
      }
    });

    it("leads from the rejected update to its field, which stays while it is edited and can be reset once set", async () => {
      const { api, pass } = openStopped("/feeds/stopped", UNREADABLE);
      fireEvent.click(await screen.findByRole("link", { name: "Change threshold" }));
      const input = await screen.findByLabelText<HTMLInputElement>("Unreadable lines (%)");
      await waitFor(() => expect(input).toHaveFocus());
      expect(input.closest("details")).toHaveAttribute("open");
      expect(input.value).toBe("1");
      expect(await offered()).toEqual([...TWO, "Unreadable lines (%)"]);
      expect(screen.queryByRole("button", { name: "Reset Unreadable lines (%) to default" })).not.toBeInTheDocument();

      fireEvent.change(input, { target: { value: "3" } });
      // Really left, as by a user's click: a save gives the focus back to the field that had it, and there the field stays.
      act(() => input.blur());
      await pass();
      expect(input).toBeInTheDocument();
      expect(input.value).toBe("3");

      fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
      await waitFor(() => {
        const put = api.calls.find((c) => c.method === "PUT");
        expect(put?.body).toEqual({ ...list, update_gates: { max_parse_error_ratio: 0.03 } });
      });
      await saveEnded();
      fireEvent.click(screen.getByRole("button", { name: "Reset Unreadable lines (%) to default" }));
      fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
      await waitFor(async () => expect(await offered()).toEqual(TWO));
    });

    it("opens the field from its address, also where the status comes last", async () => {
      let answer!: () => void;
      openStopped("/feeds/stopped/settings/unreadable-lines", UNREADABLE, undefined, new Promise((resolve) => (answer = resolve)));
      expect(await offered()).toEqual(TWO);
      answer();
      const input = await screen.findByLabelText("Unreadable lines (%)");
      await waitFor(() => expect(input).toHaveFocus());
      expect(screen.queryByText(/unavailable for the current configuration/)).not.toBeInTheDocument();
    });

    it("goes when a newer update passes, but not from under the cursor", async () => {
      const { pass } = openStopped("/feeds/stopped/settings", UNREADABLE);
      const input = await screen.findByLabelText<HTMLInputElement>("Unreadable lines (%)");
      fireEvent.focus(input);
      await pass();
      expect(input).toBeInTheDocument();
      fireEvent.blur(input);
      expect(await offered()).toEqual(TWO);
    });

    it("shows no third threshold for an update with too many changes, and leads to the change limit", async () => {
      openStopped("/feeds/stopped", stoppedUpdate("held", "change_ratio", "900 dns changes against 1000 entries, over the limit of 500"));
      fireEvent.click(await screen.findByRole("link", { name: "Change threshold" }));
      const input = await screen.findByLabelText("Change limit (%)");
      await waitFor(() => expect(input).toHaveFocus());
      expect(await offered()).toEqual(TWO);
    });

    it("shows a threshold that is set and stopped the update once, with its value and reset", async () => {
      openStopped("/feeds/stopped/settings", UNREADABLE, { max_parse_error_ratio: 0.015 });
      expect((await screen.findByLabelText<HTMLInputElement>("Unreadable lines (%)")).value).toBe("1.5");
      expect(await offered()).toEqual([...TWO, "Unreadable lines (%)"]);
      expect(screen.getByRole("button", { name: "Reset Unreadable lines (%) to default" })).toBeInTheDocument();
    });

    it.each([
      ["drop", "dns entries down from 1000 to 0 (−100.00 %, at least 99.00 %)", "Large drop (%)"],
      ["entries", "0 entries, fewer than min_entries 1", "Fewest entries"],
      ["entries", "900 entries, more than max_entries 500", "Most entries"],
      ["too_large", "With this update the feed would have too much. This limit is fixed.", null],
    ])("knows the threshold of %s: %s", async (gate, reason, field) => {
      openStopped("/feeds/stopped", stoppedUpdate("rejected", gate, reason));
      expect(await screen.findByText(reason)).toBeInTheDocument();
      const link = screen.queryByRole("link", { name: "Change threshold" });
      if (field) {
        fireEvent.click(link!);
        await waitFor(() => expect(screen.getByLabelText(field)).toHaveFocus());
      } else {
        expect(link).not.toBeInTheDocument();
        fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
      }
      expect(await offered()).toEqual(field ? [...TWO, field] : TWO);
    });
  });

  it("shows what the $all and xn-- switches reach before they are turned on, and saves only what changed", async () => {
    let stored: FeedDef = {
      id: "all-rules", name: "All Rules", format: "adblock", category: "security",
      provider: "gh-lists", file: "all.txt", enabled: true,
    };
    const effectiveOf = (s: FeedDef): FeedDef => ({
      ...s,
      format_options: { strict_hostnames: false, domains_as: "exact", bare_ips: "keep", literal_punycode: false, all_as_dns: false, important_all_as_dns: false, ...s.format_options },
      update_gates: { ...CORE_UPDATE_GATE_DEFAULTS, ...s.update_gates },
      modes: { ...CORE_MODE_DEFAULTS, ...s.modes },
    });
    const run = baseRunRow({
      id: 7,
      feed_id: "all-rules",
      parse: {
        lines: 10,
        rule_lines: 10,
        kept: 9,
        warnings: { InvalidPunycode: 3 },
        all_rules: { names: 1, important: 2, samples: ["heroagigo.com"], important_samples: ["cloudflare.com", "cloudflare.net"] },
      },
    });
    const expired = baseRunRow({ id: 8, feed_id: "all-rules", kind: "expire", parse: {} });
    const held = baseRunRow({ id: 9, feed_id: "all-rules", status: "held", parse: { rule_lines: 5, kept: 5, all_rules: { names: 7, important: 0 } } });
    const api = mockApi([
      { method: "GET", path: "/feeds", pure: true, body: () => ({ items: [effectiveOf(stored)], next_cursor: null }) },
      { method: "GET", path: "/feeds/status", body: { items: [baseFeedStatus({ feed: "all-rules", name: "All Rules", latest_run: expired })] } },
      { method: "GET", path: "/feeds/all-rules/status", body: baseFeedStatus({ feed: "all-rules", name: "All Rules", latest_run: expired }) },
      { method: "GET", path: "/feeds/all-rules/resolved", pure: true, body: () => makeResolvedView(stored, effectiveOf(stored)) },
      { method: "GET", path: "/feeds/all-rules/runs", body: { items: [held, expired, run], next_cursor: null } },
      { method: "GET", path: "/feeds/all-rules/summaries", body: [] },
      { method: "GET", path: "/feeds/all-rules/entries", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "PUT",
        path: "/feeds/all-rules",
        body: (call: Call) => {
          stored = call.body as FeedDef;
          return effectiveOf(stored);
        },
      },
    ]);
    const putOptions = () =>
      api.calls.filter((c) => c.method === "PUT" && c.path === "/feeds/all-rules").map((c) => (c.body as FeedDef).format_options);

    renderLive("/feeds/all-rules/settings");
    const dns = await screen.findByRole("switch", { name: "Block $all, $document and $popup rules in DNS too" });
    expect(dns).not.toBeChecked();
    // From the last run that read the file, not the expiry or the held download after it.
    expect(await screen.findByText(/^In the last update: 1 \(heroagigo\.com…\)\. Each covers the name, everything below it and names whose CNAME leads there/)).toBeInTheDocument();
    // The rules that override exceptions have their own switch and count.
    expect(screen.getByText(/^In the last update: 2 \(cloudflare\.com, cloudflare\.net…\)\./)).toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Block $all, $document and $popup rules with $important in DNS too" })).not.toBeChecked();
    expect(screen.getByText("The last update skipped 3 such names. They are not blocked.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Apply Changes" })).not.toBeInTheDocument();

    fireEvent.click(dns);
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putOptions()).toEqual([{ all_as_dns: true }]));

    await saveEnded();
    fireEvent.click(screen.getByRole("button", { name: "Reset Block $all, $document and $popup rules in DNS too to default" }));
    fireEvent.click(screen.getByRole("switch", { name: "Block invalid xn-- names as written" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(putOptions()[1]).toEqual({ literal_punycode: true }));
  });

  it("warns on the feed that its list does nothing in DNS and lacks the files it includes", async () => {
    const feed: FeedDef = { id: "parts", name: "Parts", format: "adblock", category: "privacy", provider: "gh-lists", file: "parts.txt", enabled: true };
    let gaps: Partial<FeedStatus> = { nothing_for_dns: true, includes: { files: 2, names: ["part-1.txt", "part-2.txt"] } };
    const status = () => baseFeedStatus({ feed: "parts", name: "Parts", ...gaps });
    mockApi([
      { method: "GET", path: "/feeds", body: { items: [feed], next_cursor: null } },
      { method: "GET", path: "/feeds/parts/status", pure: true, body: status },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    ]);
    const first = renderLive("/feeds/parts");
    expect(await screen.findByText("This list blocks nothing in DNS")).toBeInTheDocument();
    expect(screen.getByText(/^Their rules are missing: part-1\.txt, part-2\.txt\. /)).toBeInTheDocument();
    first.unmount();

    gaps = { nothing_for_dns: false, includes: { files: 0, names: [] } };
    renderLive("/feeds/parts");
    expect(await screen.findByText("Details")).toBeInTheDocument();
    expect(screen.queryByText("This list blocks nothing in DNS")).not.toBeInTheDocument();
    expect(screen.queryByText(/files that Picket doesn't fetch/)).not.toBeInTheDocument();
  });

  it("shows a feed's decisions as unknown while Core can't read its metrics", async () => {
    const feed: FeedDef = { id: "parts", name: "Parts", format: "adblock", category: "privacy", provider: "gh-lists", file: "parts.txt", enabled: true };
    let hits: FeedStatus["hits_24h"] = { decisive: 0, also_matched: 0 };
    mockApi([
      { method: "GET", path: "/feeds", body: { items: [feed], next_cursor: null } },
      { method: "GET", path: "/feeds/parts/status", pure: true, body: () => baseFeedStatus({ feed: "parts", name: "Parts", hits_24h: hits }) },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    ]);
    const decided = async (value: string) => {
      const page = renderLive("/feeds/parts");
      const label = await screen.findByText("24h decided / also matched");
      await waitFor(() => expect(label.parentElement).toHaveTextContent(`24h decided / also matched${value}`));
      expect(screen.getByText("Active entries").parentElement).toHaveTextContent("100");
      page.unmount();
    };
    await decided("0 / 0");
    hits = null;
    await decided("—");
  });

  it("displays successful, held, rejected, and expired run details with samples and retains daily summaries when runs expire", async () => {
    const feed: FeedDef = {
      id: "adblock-feed",
      name: "Adblock Feed",
      format: "adblock",
      category: "security",
      provider: "gh-lists",
      file: "adblock.txt",
      enabled: true,
    };

    const run54Rejected = baseRunRow({
      id: 54,
      feed_id: "adblock-feed",
      status: "rejected",
      gate: "parse_errors",
      gate_kind: "gate",
      error: "12 of 100 rule lines can't be read (12.00 % > 1.00 %)",
      added: { dns: 0, ip: 0, browser: 0 },
      removed: { dns: 0, ip: 0, browser: 0 },
      total: { dns: 0, ip: 0, browser: 0 },
      parse: {
        lines: 120,
        rule_lines: 100,
        kept: 88,
        errors: 12,
        error_samples: [
          { line_no: 14, reason: "invalid_host", text: "||bad host^.example" },
          { line_no: 27, reason: "bad_modifier", text: "||ads.example^$unknownmod" },
        ],
        warnings: { UnsupportedValue: 1 },
        warning_samples: [{ line_no: 33, reason: "UnsupportedValue", text: "/^(?!www)ads/" }],
        notices: { BroadBrowser: 1 },
        notice_samples: [{ line_no: 42, reason: "BroadBrowser", text: "##.banner" }],
        suffix_snapshot: "2026-12-01",
      },
      updated_at: "2026-12-19T12:00:00Z",
    });

    const run53Held = baseRunRow({
      id: 53,
      feed_id: "adblock-feed",
      status: "held",
      gate: "change_ratio",
      gate_kind: "gate",
      error: "DNS changed by 150 (limit 100)",
      added: { dns: 150, ip: 0, browser: 0 },
      removed: { dns: 0, ip: 0, browser: 0 },
      total: { dns: 250, ip: 0, browser: 0 },
      resolution: {
        at: "2026-12-19T11:30:00Z",
        by: "download",
        how: "superseded",
        run: 54,
      },
      updated_at: "2026-12-19T11:00:00Z",
    });

    const run52Accepted = baseRunRow({
      id: 52,
      feed_id: "adblock-feed",
      status: "accepted",
      added: { dns: 20, ip: 2, browser: 1 },
      removed: { dns: 3, ip: 0, browser: 0 },
      total: { dns: 100, ip: 4, browser: 2 },
      policy_dropped: { redirects: 2 },
      updated_at: "2026-12-19T10:00:00Z",
    });

    const run51Expired = baseRunRow({
      id: 51,
      feed_id: "adblock-feed",
      kind: "expire",
      status: "entries_expired",
      added: { dns: 0, ip: 0, browser: 0 },
      removed: { dns: 8, ip: 0, browser: 0 },
      total: { dns: 83, ip: 2, browser: 1 },
      updated_at: "2026-12-18T01:00:00Z",
      confirmed_at: "2026-12-19T09:00:00Z",
    });

    const runDetails: Record<number, RunDetail> = {
      54: { run: run54Rejected, policy_drops: [] },
      53: { run: run53Held, policy_drops: [] },
      52: {
        run: run52Accepted,
        policy_drops: [
          {
            id: 901,
            option: "redirects",
            raw: "||redir.example^$dnsrewrite=192.0.2.5",
            status: "open",
            first_run: 52,
            last_seen_run: 52,
          },
        ],
      },
      51: { run: run51Expired, policy_drops: [] },
    };

    let statusMode: "held" | "rejected" | "expired_history" = "held";

    mockApi([
      { method: "GET", path: "/feeds", body: { items: [feed], next_cursor: null } },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feeds/adblock-feed/status",
        pure: true,
        body: () => {
          if (statusMode === "held") {
            return baseFeedStatus({
              feed: "adblock-feed",
              name: "Adblock Feed",
              pending_update: {
                run: 53,
                status: "held",
                gate: "change_ratio",
                reason: "DNS changed by 150 (limit 100)",
                actions: ["accept", "discard", "check_now"],
                blob: "blob-53",
                changes: [{ rule_type: "dns", added: 150, removed: 0, previous: 100, limit: 100 }],
                in_use: { run: 52, at: "2026-12-19T10:00:00Z", total: { dns: 100, ip: 4, browser: 2 } },
                next: {
                  kind: "judged_again",
                  earliest: "2026-12-19T12:00:00Z",
                  explanation: "A confirming check after 1h can apply this update.",
                  ways: ["same_content"],
                },
                regate_queued: false,
                since: "2026-12-19T11:00:00Z",
                downloaded_at: "2026-12-19T11:00:00Z",
              },
            });
          }
          if (statusMode === "rejected") {
            return baseFeedStatus({
              feed: "adblock-feed",
              name: "Adblock Feed",
              pending_update: {
                run: 54,
                status: "rejected",
                gate: "parse_errors",
                reason: "12 of 100 rule lines can't be read (12.00 % > 1.00 %)",
                actions: ["discard", "check_now"],
                blob: null,
                changes: [],
                in_use: { run: 52, at: "2026-12-19T10:00:00Z", total: { dns: 100, ip: 4, browser: 2 } },
                next: { kind: "none", explanation: "Confirmation will not apply a rejected update.", ways: [] },
                parse: run54Rejected.parse,
                regate_queued: false,
                since: null,
                downloaded_at: "2026-12-19T12:00:00Z",
              },
            });
          }
          return baseFeedStatus({ feed: "adblock-feed", name: "Adblock Feed", pending_update: null });
        },
      },
      {
        method: "GET",
        path: "/feeds/adblock-feed/runs",
        pure: true,
        body: () =>
          statusMode === "expired_history"
            ? { items: [], next_cursor: null }
            : { items: [run54Rejected, run53Held, run52Accepted, run51Expired], next_cursor: null },
      },
      {
        method: "GET",
        path: /^\/feeds\/adblock-feed\/runs\/(\d+)$/,
        refuses: true,
        body: (call: Call) => {
          const runId = Number(call.path.split("/").at(-1));
          if (statusMode === "expired_history" || !Object.hasOwn(runDetails, runId)) {
            return reply(404, { error: { code: "not_found", message: "run not found" } });
          }
          return runDetails[runId];
        },
      },
      {
        method: "GET",
        path: "/feeds/adblock-feed/summaries",
        body: [
          {
            feed_id: "adblock-feed",
            day: "2026-12-18",
            active_total: 86,
            active_signatures: 0,
            added: 5,
            removed: 8,
            applied_runs: 1,
            held_runs: 0,
            rejected_runs: 0,
            parse_errors: 0,
            updated_at: "2026-12-18T23:00:00Z",
          },
          {
            feed_id: "adblock-feed",
            day: "2026-12-19",
            active_total: 106,
            active_signatures: 0,
            added: 23,
            removed: 3,
            applied_runs: 1,
            held_runs: 1,
            rejected_runs: 1,
            parse_errors: 12,
            updated_at: "2026-12-19T12:00:00Z",
          },
        ],
      },
      { method: "GET", path: "/feeds/adblock-feed/entries", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    ]);

    // 1. Held update on Overview: shows change summary, in-use version, earliest confirmation, Accept button, and jump to run details.
    const firstRender = renderLive("/feeds/adblock-feed");
    expect(await screen.findByText(/Update held · Change limit/i)).toBeInTheDocument();
    expect(screen.getByText(/Active version in use: run #52/i)).toBeInTheDocument();
    expect(screen.getByText(/150 changes vs limit 100/i)).toBeInTheDocument();
    expect(screen.getByText(/Earliest confirmation:/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Accept update" })).toBeInTheDocument();

    const jump = screen.getByRole("button", { name: "View run #53 details" });
    expect(jump.querySelectorAll(".lucide-arrow-up-right")).toHaveLength(1);
    fireEvent.click(jump);
    expect(await screen.findByText("Run #53 details")).toBeInTheDocument();
    expect(screen.getByText(/Superseded by run #54/i)).toBeInTheDocument();

    // 2. Successful run (#52) exposes per-type counts and policy drop samples.
    fireEvent.click(screen.getByRole("button", { name: "Details for run #52" }));
    expect(await screen.findByText("Run #52 details")).toBeInTheDocument();
    expect(screen.getByText("||redir.example^$dnsrewrite=192.0.2.5")).toBeInTheDocument();

    // 3. Expired entries run (#51) uses neutral gray state (not amber).
    const expiredBadge = screen.getByText("Entries expired");
    expect(expiredBadge.className).toContain("gray");

    // 4. Rejected run (#54) exposes parse error, warning and notice samples, and suffix snapshot in History.
    fireEvent.click(screen.getByRole("button", { name: "Details for run #54" }));
    expect(await screen.findByText("Run #54 details")).toBeInTheDocument();
    expect(screen.getByText("||bad host^.example")).toBeInTheDocument();
    expect(screen.getByText("||ads.example^$unknownmod")).toBeInTheDocument();
    expect(screen.getByText("/^(?!www)ads/")).toBeInTheDocument();
    expect(screen.getByText("##.banner")).toBeInTheDocument();
    expect(screen.getByText("2026-12-01")).toBeInTheDocument();

    firstRender.unmount();

    // 5. Rejected update on Overview shows error samples directly with counts and hides Accept update.
    statusMode = "rejected";
    const rejectedRender = renderLive("/feeds/adblock-feed");
    expect(await screen.findByText(/Update rejected · Unreadable lines/i)).toBeInTheDocument();
    expect(screen.getByText("Unreadable line samples (2)")).toBeInTheDocument();
    expect(screen.getByText("||bad host^.example")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Accept update" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Discard update" })).toBeInTheDocument();
    rejectedRender.unmount();

    // 6. Expired short-term history: runs empty + 404 detail handled gracefully while daily summaries stay visible newest-first.
    statusMode = "expired_history";
    const expiredRender = renderLive("/feeds/adblock-feed/history");
    expect(await screen.findByText(/No details of updates are kept/)).toBeInTheDocument();
    expect(await screen.findByText("19 Dec 2026")).toBeInTheDocument();
    expect(screen.getByText("18 Dec 2026")).toBeInTheDocument();
    const historyPanel = screen.getByRole("tabpanel");
    const dayHeadings = within(historyPanel)
      .getAllByText(/^1[89] Dec 2026$/)
      .map((el) => el.textContent);
    expect(dayHeadings).toEqual(["19 Dec 2026", "18 Dec 2026"]);
    // What was held, rejected or unreadable is said only for the days that had some.
    const dayText = (day: string) => within(historyPanel).getByText(day).closest("li")?.textContent;
    expect(dayText("19 Dec 2026")).toBe("19 Dec 2026106 active+23 / −3 · 1 applied · 1 held · 1 rejected · 12 parse errors");
    expect(dayText("18 Dec 2026")).toBe("18 Dec 202686 active+5 / −8 · 1 applied");
    expiredRender.unmount();

    // Also verify 404 on a specific run detail after jumping from a stale pending run shows expired notice + summaries.
    statusMode = "rejected";
    const staleDetailRender = renderLive("/feeds/adblock-feed");
    const jumpBtn = await screen.findByRole("button", { name: "View run #54 details" });
    statusMode = "expired_history";
    fireEvent.click(jumpBtn);
    expect(await screen.findByText("Run #54 details expired")).toBeInTheDocument();
    expect(screen.getByText(/Short-term run details are no longer kept/i)).toBeInTheDocument();
    expect(await screen.findByText("19 Dec 2026")).toBeInTheDocument();
    staleDetailRender.unmount();
  });

  it("aligns manual edit timestamps and counts with the active run after reload for accepted and rejected saves", async () => {
    const manualFeed: FeedDef = {
      id: "manual-check",
      name: "Manual Check",
      format: "adblock",
      category: "mixed",
      enabled: true,
    };

    let stage: "initial" | "accepted_reload" | "rejected_reload" | "first_rejected" = "initial";

    const currentStatus = (): FeedStatus => {
      if (stage === "initial") {
        return baseFeedStatus({
          feed: "manual-check",
          name: "Manual Check",
          manual: true,
          provider: null,
          file: null,
          saved_at: "2026-12-19T10:00:00Z",
          last_change: "2026-12-19T10:00:00Z",
          version: "ver11111aaaa",
          totals: { dns: 2, ip: 0, browser: 0 },
          active_by_kind: { ...emptyMatchKinds(), dns_subdomains: 2 },
        });
      }
      if (stage === "accepted_reload") {
        return baseFeedStatus({
          feed: "manual-check",
          name: "Manual Check",
          manual: true,
          provider: null,
          file: null,
          saved_at: "2026-12-19T11:00:00Z",
          last_change: "2026-12-19T11:00:00Z",
          version: "ver22222bbbb",
          totals: { dns: 3, ip: 0, browser: 0 },
          active_by_kind: { ...emptyMatchKinds(), dns_subdomains: 3 },
        });
      }
      if (stage === "rejected_reload") {
        return baseFeedStatus({
          feed: "manual-check",
          name: "Manual Check",
          manual: true,
          provider: null,
          file: null,
          saved_at: "2026-12-19T12:00:00Z",
          last_change: "2026-12-19T11:00:00Z",
          version: "ver33333cccc",
          totals: { dns: 3, ip: 0, browser: 0 },
          active_by_kind: { ...emptyMatchKinds(), dns_subdomains: 3 },
          latest_run: baseRunRow({
            id: 12,
            feed_id: "manual-check",
            kind: "save",
            status: "rejected",
            gate: "parse_errors",
            updated_at: "2026-12-19T12:00:00Z",
          }),
          pending_update: {
            run: 12,
            status: "rejected",
            gate: "parse_errors",
            reason: "2 of 2 rule lines can't be read (100.00 % > 1.00 %)",
            actions: ["discard"],
            blob: null,
            changes: [],
            next: { kind: "none", explanation: "Fix the file and save again.", ways: [] },
            regate_queued: false,
            since: null,
            downloaded_at: "2026-12-19T12:00:00Z",
          },
        });
      }
      return baseFeedStatus({
        feed: "manual-check",
        name: "Manual Check",
        manual: true,
        provider: null,
        file: null,
        saved_at: "2026-12-19T12:30:00Z",
        last_change: null,
        version: "ver44444dddd",
        totals: { dns: 0, ip: 0, browser: 0 },
        active_by_kind: emptyMatchKinds(),
        latest_run: baseRunRow({
          id: 13,
          feed_id: "manual-check",
          kind: "save",
          status: "rejected",
          gate: "parse_errors",
          updated_at: "2026-12-19T12:30:00Z",
        }),
      });
    };

    mockApi([
      { method: "GET", path: "/feeds", body: { items: [manualFeed], next_cursor: null } },
      {
        method: "GET",
        path: "/feed-status",
        pure: true,
        body: () => ({ items: [currentStatus()], next_cursor: null }),
      },
      { method: "GET", path: "/feeds/manual-check/status", pure: true, body: () => currentStatus() },
      {
        method: "GET",
        path: "/feeds/manual-check/file",
        pure: true,
        body: () => ({
          content: "||one.example^\n||two.example^\n",
          version: "ver11111aaaa",
          saved_at: "2026-12-19T10:00:00Z",
          size: 30,
        }),
      },
      {
        method: "PUT",
        path: "/feeds/manual-check/file",
        body: () => {
          stage = "accepted_reload";
          return { version: "ver22222bbbb", saved_at: "2026-12-19T11:00:00Z", size: 46, warnings: [] };
        },
      },
      { method: "GET", path: "/feeds/manual-check/summaries", body: [] },
      { method: "GET", path: "/feeds/manual-check/entries", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    ]);

    // Save a manual edit from Records tab.
    const editView = renderLive("/feeds/manual-check/records");
    await openFeedText();
    const textarea = await screen.findByLabelText<HTMLTextAreaElement>("Manual feed rules");
    await waitFor(() => expect(textarea.value).toContain("||one.example^"));
    fireEvent.change(textarea, { target: { value: "||one.example^\n||two.example^\n||three.example^\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Save file" }));
    await waitFor(() => expect(screen.queryByLabelText("Manual feed rules")).not.toBeInTheDocument());
    editView.unmount();

    // Reload after accepted edit: Saved file, Last change, and Active entries align with the active run.
    const reloadedAccepted = renderLive("/feeds/manual-check");
    expect(await screen.findByText("ver22222")).toBeInTheDocument();
    expect(screen.queryByText(/newer than active run/i)).not.toBeInTheDocument();
    const detailsSection = screen.getByText("Details").closest("section")!;
    expect(within(detailsSection).getByText("3")).toBeInTheDocument();
    reloadedAccepted.unmount();

    // Reload after rejected edit: Saved file flags newer version while Active entries stays 3.
    stage = "rejected_reload";
    const reloadedRejected = renderLive("/feeds/manual-check");
    expect(await screen.findByText("ver33333")).toBeInTheDocument();
    expect(screen.getByText(/newer than active run/i)).toBeInTheDocument();
    const rejectedDetails = screen.getByText("Details").closest("section")!;
    expect(within(rejectedDetails).getByText("3")).toBeInTheDocument();
    reloadedRejected.unmount();

    // Feeds table Updated column shows "—" (not the rejected latest_run timestamp) when no active run exists.
    stage = "first_rejected";
    const tableRender = renderLive("/feeds");
    const row = (await screen.findByText("Manual Check")).closest("tr")!;
    const cells = within(row).getAllByRole("cell");
    expect(cells[4]).toHaveTextContent("0");
    expect(cells[6]).toHaveTextContent("—");
    tableRender.unmount();
  });

  it("surfaces skipped provider files on Overview and Files", async () => {
    mockApi([
      {
        method: "GET",
        path: "/feed-providers",
        body: {
          items: [
            {
              id: "gh-capped",
              name: "Capped Lists",
              module: "github",
              enabled: true,
              trigger: { kind: "dynamic" },
              files: [{ match: "domains/*.txt" }],
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feed-provider-status",
        body: { items: [], next_cursor: null },
      },
      {
        method: "GET",
        path: "/feed-providers/gh-capped/status",
        body: {
          provider: "gh-capped",
          name: "Capped Lists",
          module: "github",
          enabled: true,
          checking: false,
          checks_24h: 3,
          failures_24h: 0,
          feeds: ["existing-feed"],
          lists_files: true,
          listing_incomplete: false,
          pending_review: 0,
          skipped: { provider_cap: 2, install_limit: 1, pending: 1, cap: 50, limit: 500 },
          trigger: "dynamic",
        },
      },
      {
        method: "GET",
        path: "/feed-providers/gh-capped/checks",
        body: { items: [], next_cursor: null },
      },
      {
        method: "GET",
        path: "/feed-providers/gh-capped/listing",
        body: {
          items: [
            {
              file: "domains/active.txt",
              selected: true,
              excluded: false,
              excluded_by: [],
              feed: "existing-feed",
              no_feed: null,
              confirmed_format: "plain",
              detected_format: "plain",
              detect_outcome: "detected",
              detect_candidates: [],
            },
            {
              file: "domains/queued.txt",
              selected: true,
              excluded: false,
              excluded_by: [],
              feed: null,
              no_feed: "pending",
              confirmed_format: null,
              detected_format: "plain",
              detect_outcome: "detected",
              detect_candidates: [],
            },
          ],
          total: 2,
          prefixes: [],
          next_cursor: null,
          listing: { files: 2, complete: true, listed_at: "2026-12-19T12:00:00Z" },
        },
      },
      {
        method: "GET",
        path: "/feed-providers/gh-capped/skipped",
        body: (call: Call) =>
          call.query.get("cursor") === "page-2"
            ? {
                counts: { provider_cap: 2, install_limit: 1, pending: 1, cap: 50, limit: 500 },
                items: [{ file: "domains/over-install.txt", reason: "install_limit" }],
                next_cursor: null,
              }
            : {
                counts: { provider_cap: 2, install_limit: 1, pending: 1, cap: 50, limit: 500 },
                items: [
                  { file: "domains/over-cap-1.txt", reason: "provider_cap" },
                  { file: "domains/queued.txt", reason: "pending" },
                ],
                next_cursor: "page-2",
              },
      },
      {
        method: "POST",
        path: "/feed-providers/gh-capped/files/apply",
        body: { applied: true },
      },
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            {
              id: "existing-feed",
              name: "Existing Feed",
              format: "plain",
              provider: "gh-capped",
              file: "domains/active.txt",
              enabled: true,
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/feed-providers/gh-capped");

    // Overview surfaces skipped-file limit warnings and exact counts.
    expect(await screen.findByText(/3 selected files skipped due to feed limits/i)).toBeInTheDocument();
    expect(
      screen.getByText(/2 over the per-provider cap \(50\); 1 over the installation feed limit \(500\); 1 waiting to be added/i),
    ).toBeInTheDocument();

    // Clicking View skipped files jumps to Files and loads paginated skipped files.
    fireEvent.click(screen.getByRole("button", { name: "View skipped files" }));
    expect(await screen.findByText("domains/over-cap-1.txt")).toBeInTheDocument();
    expect(screen.getAllByText("Pending").length).toBeGreaterThanOrEqual(1);

    fireEvent.click(screen.getByRole("button", { name: "Next skipped files page" }));
    expect(await screen.findByText("domains/over-install.txt")).toBeInTheDocument();
    expect(screen.getByText("Install limit")).toBeInTheDocument();
  });

  it("keeps live disabled provider Check now reachable by keyboard and touch without posting a check", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/feed-providers",
        body: {
          items: [
            {
              id: "gh-paused",
              name: "Paused provider",
              module: "github",
              enabled: false,
              config: { owner: "example", repo: "lists", ref: "main" },
              files: [{ match: "domains/*.txt", feed: { format: "plain" } }],
              exclude: [],
              trigger: { kind: "dynamic", min_interval: "15m", max_interval: "1d" },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feed-providers/gh-paused/status",
        body: {
          provider: "gh-paused",
          name: "Paused provider",
          enabled: false,
          checking: false,
          failures_24h: 0,
          next_check: null,
          last_check: null,
        },
      },
      { method: "GET", path: "/feed-providers/gh-paused/checks", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "POST", path: "/feed-providers/gh-paused/check", body: { accepted: true } },
    ]);

    renderLive("/feed-providers/gh-paused");

    const checkBtn = await screen.findByRole("button", { name: "Check now" });
    expect(checkBtn).not.toBeDisabled();
    expect(checkBtn).toHaveAttribute("aria-disabled", "true");

    act(() => checkBtn.focus());
    expect(screen.getByRole("tooltip")).toHaveTextContent("Enable this provider in Settings to check it.");

    fireEvent.keyDown(checkBtn, { key: "Escape" });
    expect(screen.queryByRole("tooltip")).toBeNull();

    fireEvent.click(checkBtn);
    expect(screen.getByRole("tooltip")).toHaveTextContent("Enable this provider in Settings to check it.");
    expect(api.calls.some((c) => c.method === "POST" && c.path === "/feed-providers/gh-paused/check")).toBe(false);
  });

  it("edits feed format and rule_policy with Core applicability, per-field reset, module restrictions, and inline 422 errors (#1298)", async () => {
    let stored: FeedDef = {
      id: "adblock-policy",
      name: "Adblock Policy",
      format: "adblock",
      provider: "gh-lists",
      file: "adblock.txt",
      category: "privacy",
      enabled: true,
      rule_policy: { redirects: "keep" },
      update_gates: { max_parse_error_ratio: 0.1 },
    };
    const effectiveOf = (s: FeedDef): FeedDef => ({
      ...s,
      format_options: { strict_hostnames: false, ...s.format_options },
      rule_policy: { redirects: "drop", client_rules: "drop", browser_changes: "drop", ...s.rule_policy },
      update_gates: { ...CORE_UPDATE_GATE_DEFAULTS, ...s.update_gates },
      modes: {
        dns: s.modes?.dns ?? { ...CORE_MODE_DEFAULTS.dns },
        ip: s.modes?.ip ?? { ...CORE_MODE_DEFAULTS.ip },
        browser: s.modes?.browser ?? { ...CORE_MODE_DEFAULTS.browser },
        suricata: s.modes?.suricata ?? { ...CORE_MODE_DEFAULTS.suricata },
      },
    });
    let rejectNext = false;

    const api = mockApi([
      {
        method: "GET",
        path: "/feeds",
        body: () => ({ items: [effectiveOf(stored)], next_cursor: null }),
      },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feed-formats",
        body: [
          { format: "adblock", produces: ["dns", "ip", "browser"], options: ["strict_hostnames"], policy_options: ["redirects", "client_rules", "browser_changes"], original_signatures: false },
          { format: "hosts", produces: ["dns"], options: ["strict_hostnames"], policy_options: ["redirects"], original_signatures: false },
          { format: "plain", produces: ["dns", "ip"], options: ["domains_as", "strict_hostnames"], policy_options: [], original_signatures: false },
          { format: "suricata", produces: ["dns", "ip"], options: ["strict_hostnames"], policy_options: [], original_signatures: true },
          { format: "misp-warninglist", produces: ["dns", "ip"], options: ["strict_hostnames"], policy_options: [], original_signatures: false },
        ],
      },
      {
        method: "GET",
        path: "/feeds/adblock-policy/status",
        body: baseFeedStatus({
          feed: "adblock-policy",
          name: "Adblock Policy",
          file: "adblock.txt",
          applicable: {
            "format_options.domains_as": { applies: false, reason: "plain only" },
            "modes.dns": { applies: true },
            "modes.ip": { applies: true },
            "modes.browser": { applies: true },
            "rule_policy.redirects": { applies: true },
            "rule_policy.client_rules": { applies: true },
            "rule_policy.browser_changes": { applies: false, reason: "Browser rules are currently dropped" },
          },
        }),
      },
      {
        method: "GET",
        path: "/feeds/adblock-policy/resolved",
        body: () => makeResolvedView(stored, effectiveOf(stored)),
      },
      { method: "GET", path: "/references", body: { uses: [], used_by: [] } },
      { method: "GET", path: "/feeds/adblock-policy/summaries", body: [] },
      { method: "GET", path: "/feeds/adblock-policy/entries", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "PUT",
        path: "/feeds/adblock-policy",
        refuses: true,
        body: (call: Call) => {
          if (rejectNext) {
            rejectNext = false;
            return reply(422, {
              error: {
                code: "validation",
                message: "Validation failed",
                issues: [
                  { severity: "error", entity: "feed", id: "adblock-policy", field: "name", message: "Feed name already in use" },
                  { severity: "error", entity: "feed", id: "adblock-policy", field: "rule_policy.client_rules", message: "Not allowed" },
                ],
              },
            });
          }
          stored = call.body as FeedDef;
          return effectiveOf(stored);
        },
      },
    ]);

    renderLive("/feeds/adblock-policy/settings");

    // Rule policy group surfaces redirects, client_rules, and applicability reason for browser_changes.
    fireEvent.click(await screen.findByText("Rule policy"));
    expect(await screen.findByText(/Browser rules are currently dropped/i)).toBeInTheDocument();

    // Edit client_rules to Keep, reset redirects (stored override -> omitted key), and trigger 422 inline field errors.
    fireEvent.click(screen.getByRole("combobox", { name: "Client-specific rules" }));
    const keepOpt = await screen.findByRole("option", { name: "Keep" });
    fireEvent.pointerDown(keepOpt);
    fireEvent.mouseUp(keepOpt);
    fireEvent.click(keepOpt);

    fireEvent.click(screen.getByRole("button", { name: "Reset Redirects to default" }));

    rejectNext = true;
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Feed name already in use")).toBeInTheDocument();
    expect(screen.getByText("Not allowed")).toBeInTheDocument();

    // Retry save succeeds: omits reset redirects key, saves client_rules, preserves unrelated update_gates override.
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const puts = api.calls.filter((c) => c.method === "PUT" && c.path === "/feeds/adblock-policy");
      expect(puts).toHaveLength(2);
      const body = puts[1]?.body as Record<string, unknown>;
      expect(body.rule_policy).toEqual({ client_rules: "keep" });
      expect(body.update_gates).toEqual({ max_parse_error_ratio: 0.1 });
    });

    await saveEnded();
    // Switch format from adblock -> hosts and verify format change is persisted.
    fireEvent.click(screen.getByRole("combobox", { name: "Format" }));
    const hostsOpt = await screen.findByRole("option", { name: "Hosts" });
    fireEvent.pointerDown(hostsOpt);
    fireEvent.mouseUp(hostsOpt);
    fireEvent.click(hostsOpt);
    expect(screen.getByText(/re-parses the feed's current source/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const puts = api.calls.filter((c) => c.method === "PUT" && c.path === "/feeds/adblock-policy");
      expect(puts).toHaveLength(3);
      expect((puts[2]?.body as Record<string, unknown>).format).toBe("hosts");
    });
  });

  it("shows feed delete cascade preview with bundles/profiles/provider exclusion and enforces LiveDeleteSection on providers and bundles (#1302)", async () => {
    let feedRefsFail = true;
    let bundleRefs: { uses: unknown[]; used_by: { kind: string; id: string; name?: string; field?: string; role: string; exists: boolean }[] } = {
      uses: [],
      used_by: [],
    };
    let bundleDeleteConflict = true;

    const api = mockApi([
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            {
              id: "prov-feed",
              name: "Provider Feed",
              provider: "prov-1",
              file: "lists/ads.txt",
              format: "adblock",
              category: "privacy",
              enabled: true,
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds/prov-feed/status", body: baseFeedStatus({ feed: "prov-feed", name: "Provider Feed", file: "lists/ads.txt" }) },
      {
        method: "GET",
        path: "/feeds/prov-feed/resolved",
        body: makeResolvedView(
          { id: "prov-feed", name: "Provider Feed", provider: "prov-1", file: "lists/ads.txt", format: "adblock", category: "privacy", enabled: true },
          { id: "prov-feed", name: "Provider Feed", provider: "prov-1", file: "lists/ads.txt", format: "adblock", category: "privacy", enabled: true },
        ),
      },
      {
        method: "GET",
        path: "/references",
        refuses: true,
        body: (call: Call) => {
          const kind = call.query.get("kind");
          const id = call.query.get("id");
          if (kind === "feed" && id === "prov-feed") {
            if (feedRefsFail) return reply(503, { error: { code: "unavailable", message: "refs unavailable" } });
            return {
              uses: [],
              used_by: [{ kind: "bundle", id: "blk-1", name: "Main Block", role: "member", exists: true }],
            };
          }
          if (kind === "feed_provider" && id === "prov-1") {
            return {
              uses: [],
              used_by: [{ kind: "feed", id: "prov-feed", name: "Provider Feed", role: "provider", exists: true }],
            };
          }
          if (kind === "bundle" && id === "blk-1") {
            return bundleRefs;
          }
          return { uses: [], used_by: [] };
        },
      },
      { method: "DELETE", path: "/feeds/prov-feed", body: {} },
      {
        method: "GET",
        path: "/feed-providers",
        body: {
          items: [
            {
              id: "prov-1",
              name: "Used Provider",
              module: "http",
              enabled: true,
              config: { url: "https://lists.example/a.txt" },
              files: [],
              exclude: [],
              trigger: { kind: "dynamic" },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feed-providers/prov-1/resolved",
        body: {
          stored: { id: "prov-1", name: "Used Provider", module: "http", enabled: true, config: { url: "https://lists.example/a.txt" }, files: [], exclude: [], trigger: { kind: "dynamic" } },
          effective: { id: "prov-1", name: "Used Provider", module: "http", enabled: true, config: { url: "https://lists.example/a.txt" }, files: [], exclude: [], trigger: { kind: "dynamic" } },
          inherited: {},
          sources: {},
          applies: {},
        },
      },
      { method: "GET", path: "/feed-providers/prov-1/status", body: { provider: "prov-1", name: "Used Provider", enabled: true, checking: false, failures_24h: 0 } },
      { method: "GET", path: "/feed-providers/prov-1/discoveries", body: { pending: [] } },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [{ id: "blk-1", name: "Main Block", purpose: "block", feeds: [{ feed: "prov-feed" }] }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/bundle-status", body: [] },
      { method: "GET", path: "/bundles/blk-1/status", body: { id: "blk-1", name: "Main Block", purpose: "block", status: "ok", feeds: [], dry_run: false } },
      { method: "GET", path: "/bundles/blk-1/versions", body: { items: [], next_cursor: null } },
      {
        method: "DELETE",
        path: "/bundles/blk-1",
        refuses: true,
        body: () => {
          if (bundleDeleteConflict) {
            bundleDeleteConflict = false;
            bundleRefs = {
              uses: [],
              used_by: [{ kind: "settings", id: "settings", field: "safety.category_defaults", role: "reference", exists: true }],
            };
            return reply(409, { error: { code: "in_use", message: "bundle is now referenced by safety settings" } });
          }
          return {};
        },
      },
      {
        method: "GET",
        path: "/profiles",
        body: {
          items: [
            { id: "default", name: "Default", block: ["blk-1"], allow: [] },
            { id: "guests", name: "Guests", block: [], allow: [], trial_bundles: ["blk-1"] },
            { id: "office", name: "Office", block: [], allow: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/download-modules", body: [{ id: "http", lists_files: false, needs_secret: false }] },
      { method: "GET", path: "/feed-formats", body: [] },
      { method: "GET", path: "/feeds/prov-feed/summaries", body: [] },
      { method: "GET", path: "/feeds/prov-feed/entries", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/sqs-queues", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/proxies", body: { items: [], next_cursor: null } },
    ]);

    // 1. Feed delete: unread refs block delete with Retry; retry loads cascade preview; cancel keeps feed; confirm deletes.
    const feedView = renderLive("/feeds/prov-feed/settings");
    expect(await screen.findByText("Could not check affected bundles")).toBeInTheDocument();
    const unavailable = screen.getByRole("button", { name: "Delete feed" });
    expect(unavailable).toHaveAttribute("aria-disabled", "true");
    expect(unavailable.closest(".delete-row")).not.toBeNull();

    feedRefsFail = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Delete feed" })).not.toHaveAttribute("aria-disabled");
    });

    const remove = screen.getByRole("button", { name: "Delete feed" });
    expect(remove).toHaveClass("danger");
    expect(remove.closest(".delete-row")).not.toBeNull();
    fireEvent.click(remove);
    expect(await screen.findByText(/Main Block/)).toBeInTheDocument();
    expect(screen.getByText(/Affects 2 profiles/i)).toBeInTheDocument();
    expect(screen.getByText(/lists\/ads\.txt/)).toBeInTheDocument();

    // Cancel keeps the feed.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(api.calls.some((c) => c.method === "DELETE" && c.path === "/feeds/prov-feed")).toBe(false);

    // Confirm deletes and reports cascade.
    fireEvent.click(screen.getByRole("button", { name: "Delete feed" }));
    fireEvent.click(screen.getAllByRole("button", { name: "Delete feed" }).at(-1)!);
    await waitFor(() => {
      expect(api.calls.some((c) => c.method === "DELETE" && c.path === "/feeds/prov-feed")).toBe(true);
    });
    feedView.unmount();

    // 2. Provider delete is blocked when referenced by a feed.
    const provView = renderLive("/feed-providers/prov-1/settings");
    const delProvBtn = await screen.findByRole("button", { name: "Delete provider" });
    await waitFor(() => expect(delProvBtn).toHaveAttribute("aria-disabled", "true"));
    act(() => delProvBtn.focus());
    expect(screen.getByRole("tooltip")).toHaveTextContent(/In use by Feed "Provider Feed"/i);
    provView.unmount();

    // 3. Bundle delete when a reference is added right before submit (409) refreshes references and disables delete.
    const bundleView = renderLive("/bundles/blk-1/settings");
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Delete bundle" })).not.toHaveAttribute("aria-disabled");
    });
    fireEvent.click(screen.getByRole("button", { name: "Delete bundle" }));
    fireEvent.click(await screen.findByRole("button", { name: "Confirm delete" }));

    expect(await screen.findByText(/bundle is now referenced by safety settings/i)).toBeInTheDocument();
    await waitFor(() => {
      const btn = screen.getByRole("button", { name: "Delete bundle" });
      expect(btn).toHaveAttribute("aria-disabled", "true");
    });
    bundleView.unmount();
  });

  it.each([
    ["manual-allow", "dns", "allow", "green"],
    ["lookup-exclude", "dns", "block", "red"],
    ["manual-block", "dns", "rewrite", "blue"],
    ["manual-block", "dns", "badfilter", "muted"],
    ["manual-block", "browser", "block", "red"],
    ["manual-allow", "ip", "allow", "green"],
  ])("colors %s %s %s by what it does", async (feed, ruleType, effect, tone) => {
    const entry = {
      id: 1, key: "example", raw: "demo.example", rule_type: ruleType, effect, source: "manual",
      kind: "name", first_run: 1, first_seen_at: "2026-11-24T00:00:00Z", last_seen_at: "2026-11-24T00:00:00Z",
      flags: 0, disabled: false, permanent_allow_eligible: false,
    };
    mockApi([{ method: "GET", path: `/feeds/${feed}/entries`, body: { items: [entry], next_cursor: null } }]);
    renderLive(`/feeds/${feed}/records`);
    const toggle = await screen.findByRole("button", { name: /demo\.example/ });
    expect(within(toggle.closest("tr")!).getByText(effect)).toHaveClass(tone);
  });

  it("discovers Suricata original signatures on first open, separates mixed extracted/original views, and resets cursors (#1277)", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            { id: "sig-only", name: "Payload Only IDS", format: "suricata", category: "security", enabled: true },
            { id: "sig-mixed", name: "Mixed IDS", format: "suricata", category: "security", enabled: true },
            { id: "sig-empty", name: "Empty IDS", format: "suricata", category: "security", enabled: true },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feeds/sig-only/status",
        body: baseFeedStatus({
          feed: "sig-only",
          name: "Payload Only IDS",
          totals: { dns: 0, ip: 0, browser: 0 },
          original_signatures: 1,
        }),
      },
      {
        method: "GET",
        path: "/feeds/sig-only/entries",
        body: (call: Call) => {
          if (call.query.get("rule_type") === "suricata") {
            return {
              items: [
                {
                  id: 101,
                  key: "1:2000001",
                  raw: 'alert http any any -> any any (content:"payload"; sid:2000001;)',
                  rule_type: "suricata",
                  kind: "original_signature",
                  effect: "alert",
                  source: "downloaded",
                  first_run: 1,
                  first_seen_at: "2026-12-19T10:00:00Z",
                  last_seen_at: "2026-12-19T10:00:00Z",
                  flags: 0,
                  permanent_allow_eligible: false,
                },
              ],
              next_cursor: null,
            };
          }
          return { items: [], next_cursor: null };
        },
      },
      {
        method: "GET",
        path: "/feeds/sig-mixed/status",
        body: baseFeedStatus({
          feed: "sig-mixed",
          name: "Mixed IDS",
          totals: { dns: 2, ip: 0, browser: 0 },
          original_signatures: 1,
        }),
      },
      {
        method: "GET",
        path: "/feeds/sig-mixed/entries",
        body: (call: Call) => {
          if (call.query.get("rule_type") === "suricata") {
            return {
              items: [
                {
                  id: 201,
                  key: "1:2000002",
                  raw: 'alert tls any any -> any any (tls.sni; content:"c2.example"; sid:2000002;)',
                  disabled: true,
                  rule_type: "suricata",
                  kind: "original_signature",
                  effect: "alert",
                  source: "downloaded",
                  first_run: 1,
                  first_seen_at: "2026-12-19T10:00:00Z",
                  last_seen_at: "2026-12-19T10:00:00Z",
                  flags: 0,
                  permanent_allow_eligible: false,
                },
              ],
              next_cursor: null,
            };
          }
          if (call.query.get("cursor") === "ext-p2") {
            return {
              items: [
                {
                  id: 12,
                  key: "dns:b.example",
                  raw: "b.example",
                  rule_type: "dns",
                  kind: "dns_exact",
                  effect: "block",
                  source: "downloaded",
                  first_run: 1,
                  first_seen_at: "2026-12-19T10:00:00Z",
                  last_seen_at: "2026-12-19T10:00:00Z",
                  flags: 0,
                  permanent_allow_eligible: false,
                },
              ],
              next_cursor: null,
            };
          }
          return {
            items: [
              {
                id: 11,
                key: "dns:a.example",
                raw: "a.example",
                rule_type: "dns",
                kind: "dns_exact",
                effect: "block",
                source: "downloaded",
                first_run: 1,
                first_seen_at: "2026-12-19T10:00:00Z",
                last_seen_at: "2026-12-19T10:00:00Z",
                flags: 0,
                permanent_allow_eligible: false,
              },
            ],
            next_cursor: "ext-p2",
          };
        },
      },
      {
        method: "GET",
        path: "/feeds/sig-empty/status",
        body: baseFeedStatus({
          feed: "sig-empty",
          name: "Empty IDS",
          totals: { dns: 0, ip: 0, browser: 0 },
          original_signatures: 0,
        }),
      },
      { method: "GET", path: "/feeds/sig-empty/entries", body: { items: [], next_cursor: null } },
      { method: "GET", path: /^\/feeds\/[^/]+\/export-size$/, body: { entries: 1, file_bytes: 100, file_cap: 1000000, json_bytes: 200, body_cap: 32000000 } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    ]);

    // 1. Payload-only Suricata feed defaults straight to original signatures.
    const onlyView = renderLive("/feeds/sig-only/records");
    expect(await screen.findByText(/sid:2000001/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /sid:2000001/ }));
    expect(screen.getByText("Type").nextElementSibling).toHaveTextContent(/suricata/i);
    expect(screen.getByRole("cell", { name: "alert" })).toHaveClass("muted");
    expect(screen.queryByRole("button", { name: /Allow permanently/ })).not.toBeInTheDocument();
    expect(screen.queryByText("No matching records.")).not.toBeInTheDocument();
    onlyView.unmount();

    // 2. Mixed Suricata feed surfaces extracted page 1 -> page 2, then switches to originals without carrying extracted cursor.
    const mixedView = renderLive("/feeds/sig-mixed/records");
    expect(await screen.findByText("a.example")).toBeInTheDocument();
    expect(screen.getByText("Page 1 · 1 shown")).toBeInTheDocument();
    expect(screen.getByText(/1 original Suricata signature is stored separately/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Next records page" }));
    expect(await screen.findByText("b.example")).toBeInTheDocument();
    expect(screen.getByText("Page 2 of 2 · 1 shown")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "View original signatures" }));
    expect(await screen.findByText(/sid:2000002/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /sid:2000002/ }));
    expect(screen.getByText("Disabled by").nextElementSibling).toHaveTextContent("Its publisher");
    const suriCall = api.calls.find(
      (c) => c.method === "GET" && c.path === "/feeds/sig-mixed/entries" && c.query.get("rule_type") === "suricata",
    );
    expect(suriCall?.query.get("cursor")).toBeNull();
    mixedView.unmount();

    // 3. Genuinely empty Suricata feed shows No matching records.
    const emptyView = renderLive("/feeds/sig-empty/records");
    expect(await screen.findByText("No matching records.")).toBeInTheDocument();
    emptyView.unmount();
  });

  it("displays expiring and indefinite retained records, warns on large export sizes, and supports cancellable/retryable exports (#1305)", async () => {
    let exportMode: "hang" | "429" | "ok" = "hang";
    const origFetch = globalThis.fetch;

    mockApi([
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [{ id: "agg-feed", name: "Aggregate Feed", format: "adblock", category: "privacy", enabled: true }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds/agg-feed/status", body: baseFeedStatus({ feed: "agg-feed", name: "Aggregate Feed" }) },
      {
        method: "GET",
        path: "/feeds/agg-feed/export-size",
        body: {
          entries: 250000,
          file_bytes: 12 * 1024 * 1024,
          file_cap: 8 * 1024 * 1024,
          json_bytes: 50 * 1024 * 1024,
          body_cap: 256 * 1024 * 1024,
        },
      },
      {
        method: "GET",
        path: "/feeds/agg-feed/entries",
        body: {
          items: [
            {
              id: 1,
              key: "dns:expiring.example",
              raw: "||expiring.example^",
              rule_type: "dns",
              kind: "dns_subdomains",
              effect: "block",
              source: "downloaded",
              first_run: 1,
              first_seen_at: "2026-12-01T10:00:00Z",
              last_seen_at: "2026-12-10T10:00:00Z",
              dropped_at: "2026-12-11T10:00:00Z",
              expires_at: "2026-12-25T10:00:00Z",
              flags: 0,
              permanent_allow_eligible: false,
            },
            {
              id: 2,
              key: "dns:forever.example",
              raw: "||forever.example^",
              rule_type: "dns",
              kind: "dns_subdomains",
              effect: "block",
              source: "downloaded",
              first_run: 1,
              first_seen_at: "2026-12-01T10:00:00Z",
              last_seen_at: "2026-12-10T10:00:00Z",
              dropped_at: "2026-12-12T10:00:00Z",
              expires_at: null,
              flags: 0,
              permanent_allow_eligible: false,
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/feeds/agg-feed/export",
        refuses: true,
        body: () => {
          if (exportMode === "429") {
            return reply(429, { error: { code: "rate_limited", message: "another export is already running" } });
          }
          if (exportMode === "hang") {
            return new Promise(() => {
              // Stays pending until aborted by Cancel export.
            });
          }
          return "||expiring.example^\n||forever.example^\n";
        },
      },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    ]);

    // Intercept abort signal on hanging /export request so AbortController rejects promptly in JSDOM.
    const mockedFetch = globalThis.fetch;
    globalThis.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      if (req.url.includes("/feeds/agg-feed/export?") && exportMode === "429") {
        return Promise.resolve(
          new Response(
            JSON.stringify({ error: { code: "rate_limited", message: "another export is already running" } }),
            { status: 429, headers: { "Content-Type": "application/json", "Retry-After": "15" } },
          ),
        );
      }
      if (req.url.includes("/feeds/agg-feed/export?") && exportMode === "hang") {
        return new Promise<Response>((_resolve, reject) => {
          const onAbort = () => reject(new DOMException("The operation was aborted.", "AbortError"));
          if (req.signal.aborted) {
            onAbort();
            return;
          }
          req.signal.addEventListener("abort", onAbort, { once: true });
        });
      }
      return mockedFetch(input, init);
    };

    try {
      renderLive("/feeds/agg-feed/records");

      // 1. Both expiring and indefinite retained entries show when they left the source.
      const expiring = await screen.findByRole("button", { name: /expiring.example/, expanded: false });
      fireEvent.click(expiring);
      expect(screen.getByText("Left source")).toBeInTheDocument();
      expect(screen.getByText("Expires")).toBeInTheDocument();
      expect(screen.getByText("Last seen")).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: /forever.example/ }));
      expect(expiring).toHaveAttribute("aria-expanded", "false");
      expect(screen.getByText("Left source")).toBeInTheDocument();
      expect(screen.queryByText("Expires")).not.toBeInTheDocument();
      expect(screen.getByText(/kept indefinitely/i)).toBeInTheDocument();
      expect(await screen.findByText(/Export exceeds reimport limits/i)).toBeInTheDocument();

      // 2. Starting an export disables both buttons and supports cancellation.
      await clickFeedTransfer("Export list");
      expect(await screen.findByRole("button", { name: "Cancel export" })).toBeInTheDocument();
      const busyFiles = await openFeedTransfer();
      expect(busyFiles.getByRole("button", { name: "Exporting list…" })).toBeDisabled();
      expect(screen.getByRole("button", { name: "Export JSON" })).toBeDisabled();

      fireEvent.click(screen.getByRole("button", { name: "Cancel export" }));
      expect(await screen.findByText("Export cancelled.")).toBeInTheDocument();
      expect((await openFeedTransfer()).getByRole("button", { name: "Export list" })).toBeEnabled();

      // 3. 429 busy response surfaces retry-after and recovers on Retry export.
      exportMode = "429";
      fireEvent.click(screen.getByRole("button", { name: "Export JSON" }));
      expect(await screen.findByText(/another export is already running/i)).toBeInTheDocument();
      expect(screen.getByText(/Try again in 15\s*s/i)).toBeInTheDocument();

      exportMode = "ok";
      const createUrlOrig = URL.createObjectURL;
      const revokeUrlOrig = URL.revokeObjectURL;
      URL.createObjectURL = () => "blob:test-export";
      URL.revokeObjectURL = () => undefined;
      try {
        fireEvent.click(screen.getByRole("button", { name: "Retry export" }));
        expect(await screen.findByText("JSON export downloaded.")).toBeInTheDocument();
      } finally {
        URL.createObjectURL = createUrlOrig;
        URL.revokeObjectURL = revokeUrlOrig;
      }
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("links only matching feed_held alert, pins accept/discard target across newer runs, and respects in-flight accept and actions (#1301)", async () => {
    let pausedUntil: string | null = null;
    let pending: Record<string, unknown> | null = {
      run: 42,
      status: "held",
      gate: "change_limit",
      blob: "blob-42",
      actions: ["accept", "discard", "check_now"],
      changes: [],
      next: { kind: "wait", explanation: "Waiting for confirmation" },
      regate_queued: false,
      accept: null,
    };

    const api = mockApi([
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            {
              id: "prov-held",
              name: "Held Feed",
              provider: "prov-a",
              file: "list.txt",
              format: "adblock",
              category: "security",
              enabled: true,
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feeds/prov-held/status",
        body: () =>
          baseFeedStatus({
            feed: "prov-held",
            name: "Held Feed",
            paused_until: pausedUntil,
            pending_update: pending as FeedStatus["pending_update"],
          }),
      },
      {
        method: "GET",
        path: "/alerts",
        body: {
          items: [
            { id: 10, kind: "feed_down", area: "health", state: "open", severity: "warning", title: "Feed down", feed: "prov-held", count: 1, first_seen: "2026-12-19T09:00:00Z", last_seen: "2026-12-19T09:00:00Z", details: {} },
            { id: 11, kind: "feed_held", area: "lists", state: "open", severity: "warning", title: "Old held run", feed: "prov-held", count: 1, first_seen: "2026-12-19T09:30:00Z", last_seen: "2026-12-19T09:30:00Z", details: { run: 40 } },
            { id: 12, kind: "feed_held", area: "lists", state: "open", severity: "warning", title: "Run 42 held", feed: "prov-held", count: 1, first_seen: "2026-12-19T10:00:00Z", last_seen: "2026-12-19T10:00:00Z", details: { run: 42 } },
          ],
          next_cursor: null,
        },
      },
      {
        method: "POST",
        path: "/feeds/prov-held/runs/42/accept",
        refuses: true,
        body: () => reply(409, { error: { code: "superseded", message: "run #42 was superseded by run #43" } }),
      },
      { method: "POST", path: "/feed-providers/prov-a/check", body: { accepted: true } },
      { method: "GET", path: "/feeds/prov-held/summaries", body: [] },
      { method: "GET", path: "/feeds/prov-held/entries", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    ]);

    const { qc } = renderLive("/feeds/prov-held");

    // 1. Alert link targets ONLY alert #12 (feed_held matching run 42), ignoring feed_down (#10) and run #40 (#11).
    const alertLink = await screen.findByRole("link", { name: "View alert" });
    expect(alertLink.getAttribute("href")).toContain("/alerts/12");

    // 2. Open Accept confirmation for run 42, then newer run 43 arrives before submit.
    fireEvent.click(screen.getByRole("button", { name: "Accept update" }));
    expect(await screen.findByText(/Apply run #42/i)).toBeInTheDocument();

    pending = {
      ...pending,
      run: 43,
      blob: "blob-43",
    };
    await act(async () => {
      await qc.invalidateQueries({ queryKey: qk.feed("prov-held", "status") });
    });

    expect(await screen.findByText(/A newer pending update \(run #43\) arrived/i)).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Accept update" }).at(-1)!);

    await waitFor(() => {
      const acceptCall = api.calls.find((c) => c.method === "POST" && c.path === "/feeds/prov-held/runs/42/accept");
      expect(acceptCall?.body).toEqual({ blob: "blob-42" });
    });
    expect(api.calls.some((c) => c.path.includes("/runs/43/accept"))).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    // 3. When accept is queued/running and discard is omitted from actions, Accept is disabled and Check provider now works.
    pending = {
      run: 43,
      status: "held",
      gate: "change_limit",
      blob: "blob-43",
      actions: ["accept", "check_now"],
      changes: [],
      next: { kind: "wait", explanation: "Applying" },
      regate_queued: false,
      accept: "queued",
    };
    await act(async () => {
      await qc.invalidateQueries({ queryKey: qk.feed("prov-held", "status") });
    });

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Accept update" })).toHaveAttribute("aria-disabled", "true");
    });
    expect(screen.queryByRole("button", { name: "Discard update" })).not.toBeInTheDocument();

    // An accept that only waits can still be discarded; one that runs can't.
    for (const accept of ["queued", "running"]) {
      pending = { ...pending, accept, actions: ["accept", "discard", "check_now"] };
      await act(async () => {
        await qc.invalidateQueries({ queryKey: qk.feed("prov-held", "status") });
      });
      await waitFor(() => {
        const discard = screen.getByRole("button", { name: "Discard update" });
        expect(discard.getAttribute("aria-disabled")).toBe(accept === "running" ? "true" : null);
      });
    }

    fireEvent.click(screen.getByRole("button", { name: "Check provider now" }));
    await waitFor(() => {
      expect(api.calls.some((c) => c.method === "POST" && c.path === "/feed-providers/prov-a/check")).toBe(true);
    });

    // 4. While the provider is paused, the reason the check is off gives the time like other times.
    pausedUntil = "2099-12-24T06:00:00Z";
    await act(async () => {
      await qc.invalidateQueries({ queryKey: qk.feed("prov-held", "status") });
    });
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Check provider now" })).toHaveAttribute("aria-disabled", "true");
    });
    fireEvent.click(screen.getByRole("button", { name: "Check provider now" }));
    const hint = await screen.findByText(/Provider checks are paused until/);
    expect(hint).toHaveTextContent(`Provider checks are paused until ${queryTime(pausedUntil)}.`);
    expect(hint.querySelector("time")).toHaveAttribute("datetime", "2099-12-24T06:00:00.000Z");
  });
});

describe("record changes range (#1473)", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  async function choose(label: string, optionLabel: string) {
    fireEvent.click(await screen.findByRole("combobox", { name: label }));
    const opt = await screen.findByRole("option", { name: optionLabel });
    fireEvent.pointerDown(opt);
    fireEvent.mouseUp(opt);
    fireEvent.click(opt);
  }

  it("asks Core for exactly the named number of UTC days, ending today", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-12-20T12:00:00Z"));
    const summary = {
      feed_id: "manual-block", active_total: 40, active_signatures: 0, applied_runs: 1, held_runs: 0, rejected_runs: 0, parse_errors: 0,
      updated_at: "2026-12-20T08:00:00Z",
    };
    const api = mockApi([
      {
        method: "GET",
        path: "/feeds/manual-block/status",
        body: baseFeedStatus({ feed: "manual-block", name: "Manual block", manual: true, provider: null, file: null }),
      },
      {
        method: "GET",
        path: "/feeds/manual-block/summaries",
        body: [
          { ...summary, day: "2026-12-20", added: 7, removed: 2 },
          { ...summary, day: "2026-12-14", added: 30, removed: 0 },
        ],
      },
    ]);
    const reads = () => api.calls.filter((c) => c.method === "GET" && c.path === "/feeds/manual-block/summaries");
    const lastFrom = () => reads().at(-1)?.query.get("from");

    renderLive("/feeds/manual-block/history");
    // The default, 30 days: 2026-11-21 through 2026-12-20.
    await waitFor(() => {
      expect(lastFrom()).toBe("2026-11-21");
    });

    // The chart has every day, also those without an update.
    const chart = await screen.findByRole("slider", { name: "Record changes in the last 30 days, 37 added, 2 removed" });
    expect(chart).toHaveAttribute("aria-valuemax", "30");
    fireEvent.keyDown(chart, { key: "End" });
    expect(chart).toHaveAttribute("aria-valuetext", "20 Dec, Changes 9, Added 7, Removed 2, 40 active records");
    fireEvent.keyDown(chart, { key: "ArrowLeft" });
    expect(chart).toHaveAttribute("aria-valuetext", expect.stringMatching(/^19 Dec, Changes 0/));

    await choose("Record changes range", "7 days");
    await waitFor(() => {
      expect(lastFrom()).toBe("2026-12-14");
    });

    await choose("Record changes range", "90 days");
    await waitFor(() => {
      expect(lastFrom()).toBe("2026-09-22");
    });

    // No upper bound: the window ends with today's (UTC) summary.
    expect(reads().every((c) => !c.query.has("to"))).toBe(true);
  });
});
