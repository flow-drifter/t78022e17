// The comment of a permanent rule, and how many profiles the card names.
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { BundleDef, EntryView, FeedDef, ProfileDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi } from "@/test/mock-api";
import { LiveApp } from "./app";
import { LivePermanentRule } from "./permanent-rule";
import { LiveProvider } from "./provider";

const feeds: FeedDef[] = [
  { id: "manual-allow", name: "Manual allow", format: "adblock", enabled: true },
  { id: "manual-block", name: "Manual block", format: "adblock", enabled: true },
];
const bundles: BundleDef[] = [
  { id: "allow-common", name: "Common allows", purpose: "allow", feeds: [{ feed: "manual-allow" }] },
  { id: "block-common", name: "Common blocks", purpose: "block", feeds: [{ feed: "manual-block" }] },
];
const profilesNamed = (count: number): ProfileDef[] =>
  Array.from({ length: count }, (_, i) => ({ id: `p${i}`, name: `Profile ${i}`, allow: ["allow-common"], block: ["block-common"] }));
const list = (items: unknown[]) => ({ items, next_cursor: null });

const actions = {
  allow: { open: "Allow permanently", submit: "Add allow rule", feed: "manual-allow", rule: "@@||github.com^" },
  block: { open: "Block", submit: "Add block rule", feed: "manual-block", rule: "||github.com^" },
} as const;

async function openCard(action: "allow" | "block", { content = "", count = 1 } = {}) {
  const { open, feed } = actions[action];
  const api = mockApi([
    { path: "/feeds", body: list(feeds) },
    { path: "/bundles", body: list(bundles) },
    { path: "/profiles", body: list(profilesNamed(count)) },
    {
      path: /^\/bundles\/[^/]+\/explain$/,
      body: {
        bundle: "b", name: "github.com", outcome: "none", step: null, built: "same", feed_runs: {}, matches: [], partial: false,
        represents: { kind: "current_feeds", head: null, built_at: null },
        rewrite_order_unknown: false, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
      },
    },
    { path: "/feed-status", body: list([]) },
    { path: `/feeds/${feed}/file`, body: { content, version: "v1" } },
    { method: "POST", path: `/feeds/${feed}/file/lines`, body: { changed: true, version: "v2", warnings: [] } },
  ]);
  render(
    <LiveProvider queryClient={makeQueryClient({ retry: false })}>
      <LivePermanentRule action={action} name="github.com" log={{ profile: "p0", qtype: "A" }} />
    </LiveProvider>,
  );
  await waitFor(() => expect(screen.getByRole("button", { name: open })).toHaveAttribute("aria-haspopup", "dialog"));
  fireEvent.click(screen.getByRole("button", { name: open }));
  await waitFor(() => expect(screen.queryByText(/^Checking/)).toBeNull());
  return () => api.calls.filter((c) => c.method === "POST").map((c) => (c.body as { lines: string[] }).lines);
}

describe.each(["allow", "block"] as const)("a permanent %s", (action) => {
  const { submit, rule } = actions[action];

  it("saves the comment at the end of the line", async () => {
    const saved = await openCard(action);
    fireEvent.change(screen.getByLabelText("Comment (optional)"), { target: { value: " False positive " } });
    fireEvent.click(screen.getByRole("button", { name: submit }));
    await waitFor(() => expect(saved()).toEqual([[`${rule}  # False positive`]]));
  });

  it("saves the line alone without one", async () => {
    const saved = await openCard(action);
    fireEvent.click(screen.getByRole("button", { name: submit }));
    await waitFor(() => expect(saved()).toEqual([[rule]]));
  });

  it("knows the rule that is there with another comment", async () => {
    await openCard(action, { content: `! list\n${rule} # older note\n` });
    expect(await screen.findByText("Rule already in this feed")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: submit })).toBeDisabled();
  });

  it("names up to three profiles, and counts more", async () => {
    await openCard(action, { count: 3 });
    expect(screen.getByText("Profile 0, Profile 1, Profile 2")).toBeInTheDocument();
  });

  it("counts more than three profiles", async () => {
    await openCard(action, { count: 12 });
    expect(screen.getByText("12 profiles")).toBeInTheDocument();
    expect(screen.queryByText(/Profile 1/)).toBeNull();
  });
});

describe("a rule with a comment in a feed's records", () => {
  it("shows both apart, and is still found by its line", async () => {
    const line = "@@||github.com^  # False positive";
    const entry: EntryView = {
      id: 1, rule_type: "dns", key: "com.github", kind: "suffix", flags: 0, raw: line, rule: "@@||github.com^", first_run: 1, effect: "allow", disabled: false,
      source: "manual", permanent_allow_eligible: false, first_seen_at: "2026-12-30T10:00:00Z", last_seen_at: "2026-12-30T10:00:00Z",
    };
    const saved: unknown[] = [];
    mockApi([
      { path: "/feeds", body: list(feeds) },
      { path: "/bundles", body: list(bundles) },
      { path: "/feeds/manual-allow/entries", body: list([entry]) },
      { method: "GET", path: "/feeds/manual-allow/file", body: { content: `! list\n${line}\n`, version: "v1", saved_at: "2026-12-30T10:00:00Z", size: 40 } },
      {
        method: "PUT",
        path: "/feeds/manual-allow/file",
        body: (c: { body: unknown }) => {
          saved.push(c.body);
          return { changed: true, version: "v2", saved_at: "2026-12-30T11:00:00Z", warnings: [] };
        },
      },
    ]);
    window.history.replaceState(null, "", "/feeds/manual-allow/records");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    const row = await screen.findByRole("button", { name: /^@@\|\|github\.com\^/ });
    expect(within(row).getByText("@@||github.com^")).toBeInTheDocument();
    expect(within(row).getByText("False positive")).toBeInTheDocument();
    fireEvent.click(row);
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Remove rule" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Remove rule" }));
    await waitFor(() => expect(saved).toEqual(["! list\n"]));
  });
});
