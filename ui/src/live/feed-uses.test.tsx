import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { FeedDef, FeedUses } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply } from "@/test/mock-api";
import { clickFeedFileAction } from "@/test/feed-files";
import { LiveApp } from "./app";

const FEED: FeedDef = { id: "own", name: "Own rules", format: "adblock", category: "mixed", enabled: true };
const NONE: FeedUses = { blocks: [], trials: [], allows: [], sent_to: [], kept_from: [], other_bundles: [] };
const named = (...ids: string[]) => ids.map((id) => ({ id, name: id.charAt(0).toUpperCase() + id.slice(1) }));

function open(uses: FeedUses | (() => unknown), path = "/feeds/own", feed: Partial<FeedDef> = {}) {
  const api = mockApi([
    { method: "GET", path: "/feeds", body: { items: [{ ...FEED, ...feed }], next_cursor: null } },
    { method: "GET", path: "/feeds/own/uses", pure: true, refuses: true, body: typeof uses === "function" ? uses : () => uses },
    { method: "GET", path: "/feeds/own/file", body: { content: "||ads.example^\n", version: "v1" } },
    { method: "GET", path: "/bundles", body: { items: named("base", "scope", "skips", "spare"), next_cursor: null } },
    { method: "GET", path: "/profiles", body: { items: named("kids", "adults", "guests", "work", "lab", "tv"), next_cursor: null } },
    { method: "GET", path: "/lookup-providers", body: { items: named("reputation", "threats"), next_cursor: null } },
  ]);
  window.history.replaceState(null, "", path);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
  return api;
}

const section = async () => (await screen.findByRole("heading", { name: "Related" })).closest("section")!;

afterEach(() => window.history.replaceState(null, "", "/"));

describe("what uses a feed (#1771)", () => {
  const uses: FeedUses = {
    ...NONE,
    blocks: ["adults", "guests", "kids", "lab", "tv", "work"].map((profile) => ({ profile, bundles: ["base"] })),
    sent_to: [{ provider: "reputation", profiles: ["kids"], bundles: ["scope"] }],
    kept_from: [{ provider: "threats", profiles: ["kids"], bundles: ["skips"] }],
    other_bundles: ["spare"],
  };

  it("links every profile, provider and bundle once and pages through the whole list", async () => {
    open(uses);
    const links = within(await section());
    const adults = await links.findByRole("link", { name: /Adults.*Blocks via Base.*Profile/ });
    expect(adults).toHaveAttribute("href", "/profiles/adults");
    expect(within(adults).getByText("Adults")).toHaveClass("profile");
    expect(links.getAllByRole("link")).toHaveLength(8);
    expect(await links.findByRole("link", { name: /Reputation.*May receive matches for Kids via Scope/ }))
      .toHaveAttribute("href", "/lookups/reputation");
    expect(links.getByRole("link", { name: /Threats.*Excluded for Kids via Skips/ }))
      .toHaveAttribute("href", "/lookups/threats");
    fireEvent.click(links.getByRole("button", { name: "Next page" }));
    expect(links.getAllByRole("link").map((a) => a.getAttribute("href"))).toEqual([
      "/bundles/base", "/bundles/scope", "/bundles/skips", "/bundles/spare",
    ]);
    expect(links.queryByText(/The feed is off/)).not.toBeInTheDocument();
    fireEvent.click(links.getByRole("button", { name: "Previous page" }));
    expect(links.getByRole("link", { name: /Work.*Blocks/ })).toBeInTheDocument();
  });

  it("keeps distinct effects on shared destinations and names the affected profiles", async () => {
    open({
      ...NONE,
      trials: [{ profile: "kids", bundles: ["base", "scope"] }],
      allows: [{ profile: "kids", bundles: ["skips"] }],
      sent_to: [{ provider: "reputation", profiles: ["kids"], bundles: ["scope"] }],
      kept_from: [{ provider: "reputation", profiles: ["adults"], bundles: ["skips"] }],
    });
    const group = await section();
    const links = within(group);
    const profile = await links.findByRole("link", { name: /Kids.*On trial via Base, Scope/ });
    expect(profile).toHaveTextContent("Allows via Skips");
    const provider = await links.findByRole("link", { name: /Reputation.*May receive matches for Kids/ });
    expect(provider).toHaveTextContent("Excluded for Adults via Skips");
    expect(links.getByRole("link", { name: /Adults.*Profile/ })).toHaveAttribute("href", "/profiles/adults");
    expect(new Set(links.getAllByRole("link").map((a) => a.getAttribute("href"))).size).toBe(6);
    expect(links.getAllByRole("link")).toHaveLength(6);
  });

  it("limits the names in a scope but keeps every link reachable", async () => {
    const profiles = Array.from({ length: 100 }, (_, i) => `dept-${i}`);
    open({ ...NONE, sent_to: [{ provider: "reputation", profiles, bundles: ["scope"] }] });
    const links = within(await section());
    const provider = await links.findByRole("link", { name: /Reputation.*May receive matches/ });
    expect(provider).toHaveTextContent("dept-0, dept-1, dept-2 +97 more via Scope");
    expect(links.getByText("Showing 1–8 of 102 related items")).toBeInTheDocument();
  });

  it("keeps relationships on Overview and protects an unsaved Records draft when following a link", async () => {
    const api = open(uses, "/feeds/own/records");
    await clickFeedFileAction("Edit rules & comments");
    const text = await screen.findByLabelText("New rule or comment");
    fireEvent.change(text, { target: { value: "||more.example^" } });
    expect(screen.queryByText("Related")).not.toBeInTheDocument();
    expect(api.calls.some((c) => c.path === "/feeds/own/uses")).toBe(false);
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    const group = await section();
    fireEvent.click(await within(group).findByRole("link", { name: /Reputation/ }));
    expect(await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/feeds/own");
    expect(text).toHaveValue("||more.example^");
  });

  it("does not repeat the related list inside the file editor", async () => {
    const api = open(uses, "/feeds/own/records");
    await clickFeedFileAction("Edit file");
    const dialog = await screen.findByRole("dialog");
    const text = await within(dialog).findByLabelText("Manual feed rules");
    await waitFor(() => expect(text).toHaveValue("||ads.example^\n"));
    expect(within(dialog).queryByRole("heading", { name: "Related" })).not.toBeInTheDocument();
    expect(api.calls.some((c) => c.path === "/feeds/own/uses")).toBe(false);
  });

  it("says that nothing uses a feed", async () => {
    open(NONE);
    expect(await within(await section()).findByText("Nothing uses this feed.")).toBeInTheDocument();
  });

  it("says that a feed that is off still acts where it is used", async () => {
    open({ ...NONE, allows: [{ profile: "kids", bundles: ["base"] }] }, "/feeds/own", { enabled: false });
    const found = await section();
    expect(await within(found).findByText(/the entries it has stay in effect/)).toBeInTheDocument();
    expect(await within(found).findByRole("link", { name: /Kids.*Allows via Base/ })).toBeInTheDocument();
  });

  it("links a reference bundle without claiming it affects any profile", async () => {
    open({ ...NONE, other_bundles: ["spare"] });
    const links = within(await section());
    expect(await links.findByRole("link", { name: /Spare.*Bundle/ })).toHaveAttribute("href", "/bundles/spare");
    expect(links.getByText("No profile or lookup provider uses this feed.")).toBeInTheDocument();
  });

  it("claims nothing when it could not be read, and reads again", async () => {
    let fail = true;
    open(() => (fail ? reply(500, { error: { code: "internal", message: "down" } }) : NONE));
    const found = await section();
    expect(await within(found).findByText("Could not load what uses this feed")).toBeInTheDocument();
    expect(within(found).queryByText("Nothing uses this feed.")).not.toBeInTheDocument();
    fail = false;
    fireEvent.click(within(found).getByRole("button", { name: "Retry" }));
    expect(await within(found).findByText("Nothing uses this feed.")).toBeInTheDocument();
  });
});
