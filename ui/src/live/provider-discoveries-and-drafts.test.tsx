import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { BundleDef, Discoveries, FeedDef, FeedProviderDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import {
  chooseComboboxOption as choose,
  makeProviderFile as makeFile,
  makeProviderStatus,
  chooseFilter,
} from "./provider-test-helpers";

describe("Discovery review workflow and pending counts (#1281)", () => {
  it("surfaces pending/reopened review counts distinct from skipped files, links feed_added alerts, supports all outcomes, and retains failed items for retry", async () => {
    const p1: FeedProviderDef = {
      id: "gh",
      name: "GitHub Feeds",
      module: "github",
      enabled: true,
      config: { owner: "o", repo: "r" },
      files: [{ match: "lists/*.txt" }],
      exclude: [],
    };
    const p2: FeedProviderDef = {
      id: "clean",
      name: "Clean Provider",
      module: "http",
      enabled: true,
      config: { url: "https://lists.example/clean.txt" },
      files: [],
      exclude: [],
    };
    let discoveries: Discoveries = {
      pending: [
        {
          feed: "gh-new",
          file: "lists/new.txt",
          name: "New Discovered List",
          discovered_at: "2026-12-19T05:00:00Z",
          reopened: false,
          alert: 41,
        },
        {
          feed: "gh-reopened",
          file: "lists/reopened.txt",
          name: "Reopened List",
          discovered_at: "2026-12-18T05:00:00Z",
          reopened: true,
          alert: null,
        },
      ],
      skipped: { provider_cap: 1, install_limit: 0, pending: 0, cap: 50, limit: 100 },
      reviewed: 1,
    };
    const feeds: FeedDef[] = [
      { id: "gh-new", name: "New Discovered List", provider: "gh", file: "lists/new.txt", format: "adblock", enabled: true },
      { id: "gh-reopened", name: "Reopened List", provider: "gh", file: "lists/reopened.txt", format: "adblock", enabled: true },
    ];
    const bundles: BundleDef[] = [
      { id: "block-main", name: "Main block", purpose: "block", feeds: [] },
    ];
    let failAddOnce = true;

    const api = mockApi([
      { path: "/download-modules", body: [{ id: "github", lists_files: true, formats: ["adblock", "plain"] }] },
      { path: "/feed-providers", body: { items: [p1, p2] } },
      {
        path: "/feed-provider-status",
        body: () => ({
          items: [
            makeProviderStatus({
              provider: "gh",
              name: "GitHub Feeds",
              feeds: ["gh-new", "gh-reopened"],
              pending_review: discoveries.pending.length,
              skipped: { provider_cap: 1, install_limit: 0, pending: 0, cap: 50, limit: 100 },
            }),
            makeProviderStatus({
              provider: "clean",
              name: "Clean Provider",
              module: "http",
              lists_files: false,
            }),
          ],
        }),
      },
      {
        path: "/feed-providers/gh/status",
        body: () =>
          makeProviderStatus({
            provider: "gh",
            name: "GitHub Feeds",
            feeds: ["gh-new", "gh-reopened"],
            pending_review: discoveries.pending.length,
            skipped: { provider_cap: 1, install_limit: 0, pending: 0, cap: 50, limit: 100 },
          }),
      },
      { path: "/feed-providers/gh/discoveries", body: () => discoveries },
      {
        path: "/feed-providers/gh/skipped",
        body: {
          items: [{ file: "lists/over-cap.txt", reason: "provider_cap" }],
          next_cursor: null,
          counts: { provider_cap: 1, install_limit: 0, pending: 0, cap: 50, limit: 100 },
        },
      },
      {
        path: "/feed-providers/gh/listing",
        body: {
          items: [
            makeFile({ file: "lists/new.txt", selected: true, feed: "gh-new" }),
            makeFile({ file: "lists/reopened.txt", selected: true, feed: "gh-reopened" }),
            makeFile({ file: "lists/over-cap.txt", selected: true, no_feed: "provider_cap" }),
            makeFile({ file: "lists/open.txt" }),
          ],
          total: 4,
          prefixes: [],
          next_cursor: null,
          listing: { files: 4, whole: true },
          source_version: "1",
        },
      },
      {
        method: "POST",
        path: "/feed-providers/gh/discoveries/review",
        body: (c: Call) => {
          const req = c.body as { feeds: string[]; action: string | { add_to_bundle: string } };
          if (typeof req.action === "object" && failAddOnce) {
            failAddOnce = false;
            discoveries = {
              ...discoveries,
              pending: discoveries.pending.filter((p) => p.feed !== "gh-reopened"),
              reviewed: discoveries.reviewed + 1,
            };
            return {
              results: [
                { feed: "gh-new", ok: false, code: "conflict", message: "bundle busy, retry" },
                { feed: "gh-reopened", ok: true, code: null, message: null },
              ],
            };
          }
          discoveries = {
            ...discoveries,
            pending: discoveries.pending.filter((p) => !req.feeds.includes(p.feed)),
            reviewed: discoveries.reviewed + req.feeds.length,
          };
          return {
            results: req.feeds.map((feed) => ({ feed, ok: true, code: null, message: null })),
          };
        },
      },
      { path: "/feeds", body: { items: feeds } },
      { path: "/bundles", body: { items: bundles } },
      { path: "/edges", body: { items: [] } },
      {
        path: "/alerts/41",
        body: {
          alert: {
            id: 41,
            type: "operational",
            kind: "feed_added",
            dedupe_key: "feed_added:gh-new",
            title: "New feed discovered",
            area: "lists",
            severity: "info",
            state: "open",
            edge: null,
            bundle: null,
            feed: "gh-new",
            feed_provider: "gh",
            first_seen: "2026-12-19T05:00:00Z",
            last_seen: "2026-12-19T05:00:00Z",
            count: 1,
            resolved_by_hand: false,
            details: { provider: "gh", file: "lists/new.txt" },
          },
          history: [],
          history_dropped: 0,
        },
      },
    ]);

    // 1. feed_added alert links directly to Provider Files review.
    window.history.replaceState(null, "", "/alerts/41");
    const alertView = render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    const reviewLink = await screen.findByRole("link", { name: /Review discovered feeds/i });
    expect(reviewLink).toHaveAttribute("href", "/feed-providers/gh/files");
    alertView.unmount();

    // 2. Providers list shows pending review count distinct from skipped and filters by Needs review.
    window.history.replaceState(null, "", "/feed-providers");
    const listView = render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    expect(await screen.findByText("2 to review")).toBeVisible();
    expect(screen.getByText("1 skipped")).toBeVisible();
    await chooseFilter("Needs review (2)");
    const providersTable = screen.getByRole("table", { name: "Feed providers" });
    expect(within(providersTable).getByText("GitHub Feeds")).toBeVisible();
    expect(within(providersTable).queryByText("Clean Provider")).toBeNull();
    listView.unmount();

    // 3. Provider Overview shows Pending review distinct from Skipped and jumps to Files Pending review filter.
    window.history.replaceState(null, "", "/feed-providers/gh");
    const provView = render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    expect(await screen.findByText(/2 discovered feeds await review/)).toBeVisible();
    expect(screen.getByText(/\(1 reopened\)/)).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Review in Files" }));

    // 4. Files shows pending & Reopened items, alert link, and partial failure keeps only failed feed selected for retry.
    expect(await screen.findByText("Discovered feeds awaiting review (2)")).toBeVisible();
    expect(screen.getByRole("link", { name: "Alert #41" })).toHaveAttribute("href", "/alerts/41");
    fireEvent.click(screen.getByRole("button", { name: "Select all pending" }));
    await choose("Review outcome", "Add to bundle");
    await choose("Review target bundle", "Main block");
    fireEvent.click(screen.getByRole("button", { name: "Apply review" }));

    expect(await screen.findByText(/1 feed reviewed; 1 failed and remain selected for retry/)).toBeVisible();
    expect(screen.getByText(/bundle busy, retry/)).toBeVisible();
    await waitFor(() => {
      expect(screen.getByRole("checkbox", { name: "Select discovered feed New Discovered List" })).toBeChecked();
    });

    // 5. Switch outcome to Delete first to verify explicit delete confirmation, then switch to Keep outside bundles and retry cleanly.
    await choose("Review outcome", "Delete feeds and exclude files");
    const deleteBtn = screen.getByRole("button", { name: "Delete 1 discovered feed" });
    expect(deleteBtn).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: "Confirm deleting 1 discovered feed" }));
    expect(deleteBtn).toBeEnabled();

    await choose("Review outcome", "Keep outside bundles");
    fireEvent.click(screen.getByRole("button", { name: "Apply review" }));
    await waitFor(() => {
      const reviewCalls = api.calls.filter(
        (c) => c.method === "POST" && c.path === "/feed-providers/gh/discoveries/review",
      );
      expect(reviewCalls).toHaveLength(2);
      expect(reviewCalls[1]?.body).toEqual({ feeds: ["gh-new"], action: "keep", source_version: "1" });
    });
    // Once all pending feeds are reviewed, no stale review selection keeps data-unsaved stuck.
    await waitFor(() => {
      expect(document.querySelector("[data-unsaved]")).toBeNull();
    });
    provView.unmount();
  });

  it.each([
    ["is reviewed", true],
    ["fails", false],
  ])("keeps a feed ticked while a review runs, when the first %s", async (_, ok) => {
    let releaseReview!: () => void;
    const held = new Promise<void>((resolve) => {
      releaseReview = resolve;
    });
    const provider: FeedProviderDef = {
      id: "gh",
      name: "GitHub Feeds",
      module: "github",
      enabled: true,
      config: { owner: "o", repo: "r" },
      files: [{ match: "lists/*.txt" }],
      exclude: [],
    };
    const skipped = { provider_cap: 0, install_limit: 0, pending: 0, cap: 50, limit: 100 };
    const feeds: FeedDef[] = ["first", "second"].map((id) => ({
      id,
      name: id,
      provider: "gh",
      file: `lists/${id}.txt`,
      format: "adblock",
      enabled: true,
    }));
    const pending = feeds.map((f) => ({
      feed: f.id!,
      file: f.file!,
      name: f.name,
      discovered_at: "2026-12-19T05:00:00Z",
      reopened: false,
      alert: null,
    }));
    const api = mockApi([
      { path: "/download-modules", body: [{ id: "github", lists_files: true, formats: ["adblock", "plain"] }] },
      { path: "/feed-providers", body: { items: [provider] } },
      {
        path: "/feed-providers/gh/status",
        body: makeProviderStatus({ provider: "gh", name: "GitHub Feeds", feeds: ["first", "second"], pending_review: 2 }),
      },
      // The answer to the review comes before the list without the reviewed feed.
      { path: "/feed-providers/gh/discoveries", body: { pending, skipped, reviewed: 0 } },
      {
        path: "/feed-providers/gh/listing",
        body: {
          items: feeds.map((f) => makeFile({ file: f.file!, selected: true, feed: f.id })),
          total: feeds.length,
          prefixes: [],
          next_cursor: null,
          listing: { files: 2, whole: true },
          source_version: "1",
        },
      },
      {
        method: "POST",
        path: "/feed-providers/gh/discoveries/review",
        body: async () => {
          await held;
          return {
            results: [{ feed: "first", ok, code: ok ? null : "conflict", message: ok ? null : "bundle busy, retry" }],
          };
        },
      },
      { path: "/feeds", body: { items: feeds } },
      { path: "/bundles", body: { items: [] } },
    ]);
    const box = (name: string) => screen.getByRole("checkbox", { name: `Select discovered feed ${name}` });

    window.history.replaceState(null, "", "/feed-providers/gh/files");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);

    fireEvent.click(await screen.findByRole("checkbox", { name: "Select discovered feed first" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply review" }));
    await waitFor(() => expect(api.calls.filter((c) => c.path.endsWith("/discoveries/review"))).toHaveLength(1));
    fireEvent.click(box("second"));
    releaseReview();

    if (ok) {
      await waitFor(() => expect(box("first")).not.toBeChecked());
    } else {
      expect(await screen.findByText(/bundle busy, retry/)).toBeVisible();
      expect(box("first")).toBeChecked();
    }
    expect(box("second")).toBeChecked();
  });

  it.each([
    ["adds it once that is accepted", "Accept and save"],
    ["leaves it out, still ticked, when that is cancelled", "Cancel"],
  ])("asks about a feed that would let subdomains through in the bundle, and %s", async (_, button) => {
    const provider: FeedProviderDef = {
      id: "gh",
      name: "GitHub Feeds",
      module: "github",
      enabled: true,
      config: { owner: "o", repo: "r" },
      files: [{ match: "lists/*.txt" }],
      exclude: [],
    };
    const skipped = { provider_cap: 0, install_limit: 0, pending: 0, cap: 50, limit: 100 };
    const feeds: FeedDef[] = ["exact", "wide", "wider"].map((id) => ({
      id,
      name: id,
      provider: "gh",
      file: `lists/${id}.txt`,
      format: "plain",
      enabled: true,
    }));
    const added = new Set<string>();
    const review = (feed: string) => ({
      total: 1,
      accept: `accept-${feed}`,
      feeds: [{ feed, places: [{ role: "allow", bundle: "passes" }], options: ["domains_as"], names: null, all_rules: null }],
    });
    const api = mockApi([
      { path: "/download-modules", body: [{ id: "github", lists_files: true, formats: ["adblock", "plain"] }] },
      { path: "/feed-providers", body: { items: [provider] } },
      {
        path: "/feed-providers/gh/status",
        body: makeProviderStatus({ provider: "gh", name: "GitHub Feeds", feeds: feeds.map((f) => f.id!), pending_review: 3 }),
      },
      {
        path: "/feed-providers/gh/discoveries",
        body: () => ({
          pending: feeds
            .filter((f) => !added.has(f.id!))
            .map((f) => ({
              feed: f.id!,
              file: f.file!,
              name: f.name,
              discovered_at: "2026-12-19T05:00:00Z",
              reopened: false,
              alert: null,
            })),
          skipped,
          reviewed: added.size,
        }),
      },
      {
        path: "/feed-providers/gh/listing",
        body: {
          items: feeds.map((f) => makeFile({ file: f.file!, selected: true, feed: f.id })),
          total: feeds.length,
          prefixes: [],
          next_cursor: null,
          listing: { files: 3, whole: true },
          source_version: "1",
        },
      },
      {
        method: "POST",
        path: "/feed-providers/gh/discoveries/review",
        body: (c: Call) => {
          const req = c.body as { feeds: string[]; accept_subdomains?: Record<string, string> };
          return {
            results: req.feeds.map((feed) => {
              if (feed !== "exact" && req.accept_subdomains?.[feed] !== `accept-${feed}`) {
                return { feed, ok: false, code: "subdomains_review", message: "review", details: review(feed) };
              }
              added.add(feed);
              return { feed, ok: true, code: null, message: null, details: null };
            }),
          };
        },
      },
      { path: "/feeds", body: { items: feeds } },
      { path: "/bundles", body: { items: [{ id: "passes", name: "Passes", purpose: "allow", feeds: [] }] } },
    ]);
    const sent = () => api.calls.filter((c) => c.path.endsWith("/discoveries/review")).map((c) => c.body);
    const action = { add_to_bundle: "passes" };

    window.history.replaceState(null, "", "/feed-providers/gh/files");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);

    fireEvent.click(await screen.findByRole("button", { name: "Select all pending" }));
    await choose("Review outcome", "Add to bundle");
    await choose("Review target bundle", "Passes");
    fireEvent.click(screen.getByRole("button", { name: "Apply review" }));

    // One question for both feeds, though core refuses each on its own.
    const dialog = await screen.findByRole("dialog", { name: "Let subdomains through?" });
    expect(await within(dialog).findAllByText("Allowed by bundle Passes")).toHaveLength(2);
    expect(within(dialog).getByText(/These 2 feeds match/)).toBeVisible();
    expect(sent()).toMatchObject([{ action, feeds: ["exact", "wide", "wider"] }]);
    fireEvent.click(within(dialog).getByRole("button", { name: button }));

    if (button === "Cancel") {
      expect(await screen.findByText(/1 feed reviewed; 2 failed and remain selected for retry/)).toBeVisible();
      expect(screen.getAllByText(/Not saved\. Turn off what makes the feed match subdomains/)).toHaveLength(2);
      expect(await screen.findByRole("checkbox", { name: "Select discovered feed wide" })).toBeChecked();
      expect(sent()).toHaveLength(1);
    } else {
      await waitFor(() => expect(screen.queryByText(/Discovered feeds awaiting review/)).toBeNull());
      expect(sent()).toHaveLength(2);
      expect(sent()[1]).toMatchObject({
        action,
        feeds: ["wide", "wider"],
        accept_subdomains: { wide: "accept-wide", wider: "accept-wider" },
      });
    }
  });
});

describe("Provider Files & Settings draft preservation and write guard (Checklists A & E)", () => {
  it("preserves Files edits/search/formats/selections across pages & tab switches, blocks Files writes while Settings is dirty, and resets on provider switch", async () => {
    const p1: FeedProviderDef = {
      id: "p1",
      name: "Nested Repo",
      module: "github",
      enabled: true,
      config: { owner: "o", repo: "nested" },
      files: [{ match: "region/*.txt" }],
      exclude: ["region/eu/skip.txt"],
    };
    const p2: FeedProviderDef = {
      id: "p2",
      name: "Other Repo",
      module: "github",
      enabled: true,
      config: { owner: "o", repo: "other" },
      files: [],
      exclude: [],
    };
    let rejectSettingsOnce = true;

    const api = mockApi([
      { path: "/download-modules", body: [{ id: "github", lists_files: true, formats: ["adblock", "plain", "hosts"] }] },
      { path: "/feed-providers", body: { items: [p1, p2] } },
      { path: "/feed-provider-status", body: { items: [] } },
      {
        path: "/feed-providers/p1/status",
        body: makeProviderStatus({ provider: "p1", name: "Nested Repo" }),
      },
      {
        path: "/feed-providers/p2/status",
        body: makeProviderStatus({ provider: "p2", name: "Other Repo", checks_24h: 0 }),
      },
      {
        path: "/feed-providers/p1/listing",
        body: (c: Call) => {
          const page2Cursor = Buffer.from("kregion/eu/skip.txt", "utf8").toString("base64url");
          const cursor = c.query.get("cursor");
          const q = (c.query.get("q") ?? "").toLowerCase();
          const page1 = [
            makeFile({
              file: "region/eu/ads/list.txt",
              detect_outcome: "ambiguous",
              detect_candidates: ["adblock", "plain"],
            }),
            makeFile({
              file: "region/eu/skip.txt",
              excluded: true,
              excluded_by: ["region/eu/skip.txt"],
            }),
          ];
          const page2 = [
            makeFile({
              file: "region/eu/track/extra.txt",
              detect_outcome: "detected",
              detected_format: "hosts",
            }),
          ];
          const items = (cursor === page2Cursor ? page2 : page1).filter((f) =>
            q ? f.file.toLowerCase().includes(q) : true,
          );
          return {
            items,
            total: [...page1, ...page2].filter((f) => f.file.toLowerCase().includes(q)).length,
            prefixes: [],
            next_cursor: cursor === page2Cursor ? null : page2Cursor,
            listing: { files: 3, whole: true },
            source_version: "1",
          };
        },
      },
      {
        path: "/feed-providers/p2/listing",
        body: {
          items: [makeFile({ file: "other/list.txt" })],
          total: 1,
          prefixes: [],
          next_cursor: null,
          listing: { files: 1, whole: true },
          source_version: "1",
        },
      },
      { path: "/feed-providers/p1/resolved", body: { stored: p1, effective: p1, revision: "rev-1" } },
      { path: "/feed-providers/p2/resolved", body: { stored: p2, effective: p2, revision: "rev-2" } },
      {
        method: "PUT",
        path: "/feed-providers/p1",
        body: () => {
          if (rejectSettingsOnce) {
            rejectSettingsOnce = false;
            return reply(422, { error: { code: "validation", message: "Repository owner rejected" } });
          }
          return { id: "p1", entity: p1, warnings: [] };
        },
      },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [{ id: "b1", name: "Block", purpose: "block", feeds: [] }] } },
      { path: "/sqs-queues", body: { items: [] } },
      { path: "/secrets", body: { items: [] } },
      { path: "/proxies", body: { items: [] } },
      { path: "/trust-stores", body: { items: [] } },
    ]);

    window.history.replaceState(null, "", "/feed-providers/p1/files");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);

    // 1. Nested path search, cross-page selection, and manual format choice.
    const searchInput = await screen.findByRole("searchbox", { name: "Search files" });
    fireEvent.change(searchInput, { target: { value: "region/eu" } });
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select region/eu/ads/list.txt" }));
    fireEvent.click(screen.getByRole("button", { name: "Next files page" }));
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select region/eu/track/extra.txt" }));
    fireEvent.click(screen.getByRole("button", { name: "Add as feeds" }));
    await choose("Format for region/eu/ads/list.txt", "Adblock");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    // 2. Switch Files -> Overview -> Files: ALL Files state survives intact!
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    fireEvent.click(screen.getByRole("tab", { name: "Files" }));
    expect(await screen.findByRole("searchbox", { name: "Search files" })).toHaveValue("region/eu");
    expect(screen.getByText("2 selected")).toBeVisible();
    expect(screen.getByRole("checkbox", { name: "Select region/eu/track/extra.txt" })).toBeChecked();

    // 3. Edit Settings (dirty) -> switch to Files -> Files writes are blocked with warning & Go to Settings.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const nameInput = await screen.findByLabelText("Name");
    fireEvent.change(nameInput, { target: { value: "Renamed Nested Repo" } });
    expect(screen.getByRole("button", { name: "Remove exclusion region/eu/skip.txt" })).toBeDisabled();
    fireEvent.click(screen.getByRole("tab", { name: "Files" }));

    expect(await screen.findByText("Unsaved provider settings")).toBeVisible();
    expect(screen.getByRole("button", { name: /Probe formats/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Add as feeds" })).toHaveAttribute("aria-disabled", "true");
    expect(api.calls.filter((c) => c.method === "POST" && c.path.includes("/files/"))).toHaveLength(0);

    // 4. Jump back to Settings -> failed save preserves draft and keeps Files blocked -> Cancel unblocks Files while keeping Files draft!
    fireEvent.click(screen.getByRole("button", { name: "Go to Settings" }));
    expect(await screen.findByLabelText("Name")).toHaveValue("Renamed Nested Repo");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Repository owner rejected")).toBeVisible();
    expect(screen.getByLabelText("Name")).toHaveValue("Renamed Nested Repo");

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    fireEvent.click(screen.getByRole("tab", { name: "Files" }));
    expect(screen.queryByText("Unsaved provider settings")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Add as feeds" }));
    expect(await screen.findByRole("combobox", { name: "Format for region/eu/ads/list.txt" })).toHaveTextContent("Adblock");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(screen.getByRole("searchbox", { name: "Search files" })).toHaveValue("region/eu");

    // 5. Switching to a different provider (p2) while Files still has unsaved edits prompts to discard;
    //    confirming discard opens p2 cleanly with all lifted Files & Settings drafts reset.
    const providersTable = screen.getByRole("table", { name: "Feed providers" });
    fireEvent.click(within(providersTable).getByText("Other Repo"));
    expect(await screen.findByText("Discard unsaved changes?")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Discard changes" }));
    fireEvent.click(await screen.findByRole("tab", { name: "Files" }));
    expect(await screen.findByText("other/list.txt")).toBeVisible();
    expect(screen.getByRole("searchbox", { name: "Search files" })).toHaveValue("");
    expect(screen.queryByText("2 selected")).toBeNull();
  });
});
