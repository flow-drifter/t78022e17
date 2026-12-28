import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { FeedDef, FeedUses } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply } from "@/test/mock-api";
import { LiveApp } from "./app";

const FEED: FeedDef = { id: "own", name: "Own rules", format: "adblock", category: "mixed", enabled: true };
const NONE: FeedUses = { blocks: [], trials: [], allows: [], sent_to: [], kept_from: [], other_bundles: [] };
const named = (...ids: string[]) => ids.map((id) => ({ id, name: id.charAt(0).toUpperCase() + id.slice(1) }));

function open(uses: FeedUses | (() => unknown), path = "/feeds/own", feed: Partial<FeedDef> = {}) {
  mockApi([
    { method: "GET", path: "/feeds", body: { items: [{ ...FEED, ...feed }], next_cursor: null } },
    { method: "GET", path: "/feeds/own/uses", pure: true, refuses: true, body: typeof uses === "function" ? uses : () => uses },
    { method: "GET", path: "/feeds/own/file", body: { content: "||ads.example^\n", version: "v1" } },
    { method: "GET", path: "/bundles", body: { items: named("base", "scope", "skips", "spare"), next_cursor: null } },
    { method: "GET", path: "/profiles", body: { items: named("kids", "adults", "guests", "work", "lab", "tv"), next_cursor: null } },
    { method: "GET", path: "/lookup-providers", body: { items: named("reputation", "threats"), next_cursor: null } },
  ]);
  window.history.replaceState(null, "", path);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
}

const section = async () => (await screen.findByRole("heading", { name: "What uses this feed" })).closest("section")!;
const fact = (group: HTMLElement, label: string) => within(group).getByText(label).parentElement!.querySelector("dd")!;
const linkNames = (row: HTMLElement) => within(row).getAllByRole("link").map((a) => a.textContent);

afterEach(() => window.history.replaceState(null, "", "/"));

describe("what uses a feed (#1771)", () => {
  const uses: FeedUses = {
    ...NONE,
    blocks: ["adults", "guests", "kids", "lab", "tv", "work"].map((profile) => ({ profile, bundles: ["base"] })),
    sent_to: [{ provider: "reputation", profiles: ["kids"], bundles: ["scope"] }],
    kept_from: [{ provider: "threats", profiles: ["kids"], bundles: ["skips"] }],
    other_bundles: ["spare"],
  };

  it.each(["/feeds/own", "/feeds/own/records", "/feeds/own/settings"])("names profiles and lookup providers by effect at %s", async (path) => {
    open(uses, path);
    if (path.endsWith("records")) fireEvent.click(await screen.findByRole("button", { name: "Edit rules & comments" }));
    const found = await section();
    await waitFor(() => {
      expect(linkNames(fact(found, "Blocks for profiles"))).toEqual(["Adults", "Guests", "Kids", "Lab", "Base"]);
      expect(linkNames(fact(found, "Names it matches can be sent to"))).toEqual(["Reputation", "Kids", "Scope"]);
      expect(linkNames(fact(found, "Names it matches are not looked up by"))).toEqual(["Threats", "Kids", "Skips"]);
    });
    const blocks = within(fact(found, "Blocks for profiles"));
    expect(blocks.getByText("+2 more")).toBeInTheDocument();
    expect(blocks.getByText("Bundle").parentElement).toHaveTextContent(/^Bundle Base$/);
    expect(fact(found, "Also in bundles")).toHaveTextContent("Spare");
    expect(within(found).queryByText("Allows for profiles")).not.toBeInTheDocument();
    expect(within(found).getByRole("link", { name: "Reputation" })).toHaveAttribute("href", "/lookups/reputation");
    expect(within(found).getByRole("link", { name: "Adults" })).toHaveAttribute("href", "/profiles/adults");
    expect(within(found).getByRole("link", { name: "Scope" })).toHaveAttribute("href", "/bundles/scope");
    expect(within(found).queryByText(/The feed is off/)).not.toBeInTheDocument();
  });

  it("shortens a long list of providers with a count", async () => {
    const many = ["a", "b", "c", "d", "e", "f"].map((provider) => ({ provider, profiles: ["kids"], bundles: ["scope"] }));
    open({ ...NONE, sent_to: many });
    const found = await section();
    expect(await within(found).findByText("2 more lookup providers")).toBeInTheDocument();
    expect(within(found).getAllByText("Names it matches can be sent to")).toHaveLength(5);
  });

  it("asks before a link of the summary leaves an edited file", async () => {
    open(uses, "/feeds/own/records");
    fireEvent.click(await screen.findByRole("button", { name: "Edit file" }));
    const dialog = await screen.findByRole("dialog");
    const text = await within(dialog).findByLabelText("Manual feed rules");
    await waitFor(() => expect(text).toHaveValue("||ads.example^\n"));
    fireEvent.change(text, { target: { value: "||ads.example^\n||more.example^\n" } });
    fireEvent.click(await within(dialog).findByRole("link", { name: "Reputation" }));
    expect(await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/feeds/own/records");
  });

  it("says that nothing uses a feed", async () => {
    open(NONE);
    expect(await within(await section()).findByText("Nothing uses this feed.")).toBeInTheDocument();
  });

  it("says that a feed that is off still acts where it is used", async () => {
    open({ ...NONE, allows: [{ profile: "kids", bundles: ["base"] }] }, "/feeds/own", { enabled: false });
    const found = await section();
    expect(await within(found).findByText(/the entries it has stay in effect/)).toBeInTheDocument();
    await waitFor(() => expect(linkNames(fact(found, "Allows for profiles"))).toEqual(["Kids", "Base"]));
  });

  it("groups trial profiles above the distinct bundles that use the feed", async () => {
    open({ ...NONE, trials: [
      { profile: "kids", bundles: ["base", "scope"] },
      { profile: "work", bundles: ["base"] },
    ] });
    const found = await section();
    const bundle = await within(found).findByRole("link", { name: "Scope" });
    const line = within(found).getByText("Bundles").parentElement!;
    expect(line).toHaveTextContent(/^Bundles Base, Scope$/);
    expect(line).toContainElement(bundle);
    expect(line).not.toContainElement(await within(found).findByRole("link", { name: "Work" }));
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
