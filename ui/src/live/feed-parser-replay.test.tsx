import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { FeedDef, FeedStatus, RunRow } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply } from "@/test/mock-api";
import { clickFeedTransfer } from "@/test/feed-files";
import { LiveApp } from "./app";

type ParserStatus = NonNullable<FeedStatus["parser"]>;

const FEED: FeedDef = {
  id: "allowed",
  name: "Allowed names",
  format: "plain",
  category: "privacy",
  provider: "gh-lists",
  file: "allowed.txt",
  enabled: true,
};

const RULE = { rule_type: "dns", line: "*.exaapi.com", value: "exaapi.com", matches: "name_and_subdomains" };

const HELD: RunRow = {
  id: 71,
  feed_id: "allowed",
  kind: "replay",
  status: "held",
  gate: "parser_scope",
  gate_kind: "gate",
  error: "1 of the changes would let more through",
  added: { dns: 1, ip: 0, browser: 0 },
  removed: { dns: 0, ip: 0, browser: 0 },
  total: { dns: 3, ip: 0, browser: 0 },
  policy_dropped: {},
  parse: { replay: { added: [RULE], removed: [], widened: 1, widened_samples: [RULE], scope: { allows: ["dns"], blocks: [], excludes: [], bundles: ["passes"] } } },
};

function status(parser: ParserStatus | null): FeedStatus {
  return {
    feed: "allowed",
    name: "Allowed names",
    enabled: true,
    manual: false,
    provider: "gh-lists",
    file: "allowed.txt",
    busy: false,
    failures: 0,
    failures_24h: 0,
    checks_24h: 1,
    changes_7d: 0,
    delay: { sample: { exact: 0, interval_only: 0 }, window_s: 604_800 },
    hits_24h: { decisive: 0, also_matched: 0 },
    pending_update: null,
    parser,
    totals: { dns: 2, ip: 0, browser: 0 },
    active_by_kind: {
      browser_cosmetic: 0,
      browser_network: 0,
      browser_other: 0,
      dns_exact: 2,
      dns_exception: 0,
      dns_pattern: 0,
      dns_regex: 0,
      dns_rewrite: 0,
      dns_subdomains: 0,
      ip_literal: 0,
      ip_range: 0,
    },
    original_signatures: 0,
    nothing_for_dns: false,
    includes: { files: 0, names: [] },
    applicable: {},
  };
}

/** A held update that an administrator discarded, and one that a new reading replaced. */
const HISTORY: RunRow[] = [
  { ...HELD, id: 73, status: "rejected", gate: "discarded", gate_kind: "outcome", error: null, parse: null },
  { ...HELD, id: 72, status: "rejected", gate: "change_ratio", error: null, parse: null, resolution: { at: "2026-12-19T11:30:00Z", by: "replay", how: "superseded", run: 73 } },
];

function open(first: ParserStatus | null, path = "/feeds/allowed") {
  let parser: ParserStatus | null = first;
  const api = mockApi([
    { method: "GET", path: "/feeds", body: { items: [FEED], next_cursor: null } },
    { method: "GET", path: "/feed-status", pure: true, body: () => ({ items: [status(parser)], next_cursor: null }) },
    { method: "GET", path: "/feeds/allowed/status", pure: true, body: () => status(parser) },
    { method: "GET", path: "/feeds/allowed/runs", pure: true, body: { items: HISTORY, next_cursor: null } },
    { method: "GET", path: "/feeds/allowed/runs/72", pure: true, body: { run: HISTORY[1], policy_drops: [] } },
    { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
    { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    {
      method: "POST",
      path: "/feeds/allowed/parser-replay",
      body: () => {
        parser = null;
        return { state: "running", settings: false, replay: null, unreprocessed: null };
      },
    },
    {
      method: "POST",
      path: "/feeds/allowed/import",
      refuses: true,
      body: () => reply(409, { error: { code: "edit_waits", message: "approve the change on the feed's page or take it back, then import again" } }),
    },
  ]);
  window.history.replaceState(null, "", path);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
  return api;
}

const sent = (api: ReturnType<typeof mockApi>) =>
  api.calls.find((c) => c.method === "POST" && c.path === "/feeds/allowed/parser-replay")?.body;

describe("a feed a Picket update reads differently", () => {
  it("shows what a held change lets through and approves exactly that run", async () => {
    const api = open({ state: "held", settings: false, replay: HELD, unreprocessed: null });
    expect(await screen.findByText("A Picket update needs your approval")).toBeInTheDocument();
    expect(screen.getByText("1 of the changes would let more through")).toBeInTheDocument();
    const widened = screen.getByText("Would let more through (examples)").closest("div")!;
    expect(within(widened).getByText("*.exaapi.com")).toBeInTheDocument();
    expect(within(widened).getByText(/this name and its subdomains/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Approve changes" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Approve changes" }));
    await waitFor(() => expect(sent(api)).toEqual({ approve: 71 }));
    await waitFor(() => expect(screen.queryByText("A Picket update needs your approval")).not.toBeInTheDocument());
  });

  it("shows a held settings change in the feed list and overview until it is approved", async () => {
    open({ state: "held", settings: true, replay: HELD, unreprocessed: null }, "/feeds/allowed?show=held");
    // The list stays behind the open feed.
    const list = await screen.findByRole("table", { name: "Feeds" });
    expect(await within(list).findByText("Change needs approval")).toBeInTheDocument();
    await waitFor(() => expect(screen.getAllByText("Change needs approval")).toHaveLength(2));
    expect(screen.queryByText("Update held")).not.toBeInTheDocument();

    fireEvent.click(await screen.findByRole("button", { name: "Approve changes" }));
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Approve changes" }));
    await waitFor(() => expect(screen.queryByText("Change needs approval")).not.toBeInTheDocument());
    await waitFor(() => expect(screen.getAllByText("Up to date").length).toBeGreaterThan(0));
  });

  it.each([
    { what: "a parser change", kind: "replay" as const, settings: false, gate: "source_missing", keeps: /as an earlier version read them/ },
    { what: "a settings edit", kind: "reingest" as const, settings: true, gate: "parse_errors", keeps: /as its earlier settings read them/ },
  ])("offers $what that failed again without approving anything", async ({ kind, settings, gate, keeps }) => {
    const run: RunRow = { ...HELD, kind, status: "rejected", gate, gate_kind: "outcome", error: null, parse: null };
    const api = open({ state: "rejected", settings, replay: run, unreprocessed: null });
    expect(await screen.findByText(keeps)).toBeInTheDocument();
    expect(await screen.findByText("Could not read the feed again")).toBeInTheDocument();
    await waitFor(() => expect(screen.getAllByText("Change not applied")).toHaveLength(2));
    expect(screen.queryByRole("button", { name: "Approve changes" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(sent(api)).toEqual({}));
  });

  it("says in the history what ended an update", async () => {
    open(null, "/feeds/allowed/history");
    expect(await screen.findByText(/· Outcome: Discarded/)).toBeInTheDocument();
    expect(screen.getByText(/· Gate: Change limit/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Details for run #72" }));
    expect(await screen.findByText(/Superseded by run #73 via a new reading of the file/)).toBeInTheDocument();
  });

  it("says why an import is refused while an edit waits, and what to do", async () => {
    open({ state: "held", settings: true, replay: HELD, unreprocessed: null }, "/feeds/allowed/records");
    await clickFeedTransfer("Import");
    fireEvent.change(await screen.findByLabelText("Import content"), { target: { value: "imported.example" } });
    const dialog = screen.getByRole("dialog");
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Import" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Import" }));
    expect(await within(dialog).findByText(/approve the change on the feed's page or take it back, then import again/)).toBeInTheDocument();
  });

  it("says how long entries no line explains stay", async () => {
    open({
      state: "current",
      settings: false,
      replay: null,
      unreprocessed: { count: { dns: 2, ip: 0, browser: 0 }, samples: ["*.old.example"], never_expire: true },
    });
    expect(await screen.findByText("2 entries may be out of date")).toBeInTheDocument();
    expect(screen.getByText("*.old.example")).toBeInTheDocument();
    expect(screen.getByText(/until the provider lists them again or the feed's format/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Try again" })).not.toBeInTheDocument();
  });
});
