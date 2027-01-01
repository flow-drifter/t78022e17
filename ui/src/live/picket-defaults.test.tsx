// What Picket gives by default in the console (#3049): a bundle's entries and the rules of Picket's own lists.
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { mergeBundleEdits } from "./bundle-helpers";
import { LiveApp } from "./app";

const FEEDS = [
  { id: "manual-block", name: "Manual block", format: "adblock", enabled: true, system: true },
  { id: "picket--block", name: "Names Picket blocks", format: "adblock", enabled: true, system: true, picket: true },
  { id: "own", name: "My blocks", format: "adblock", enabled: true },
];
const BUNDLE = {
  id: "block-common",
  name: "Common blocks",
  purpose: "block",
  system: true,
  pattern_budget_mib: 224,
  feeds: [{ feed: "manual-block" }, { feed: "picket--block" }, { feed: "own" }],
  picket: ["manual-block", "picket--block"],
  revision: "r1",
};
const list = (items: unknown[]) => ({ items, next_cursor: null });

function open(path: string) {
  window.history.replaceState(null, "", path);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
}

describe("Picket's entries of a bundle", () => {
  it("are switched off and on, where an own one is removed", async () => {
    let bundle: Record<string, unknown> = BUNDLE;
    const saved: Record<string, unknown>[] = [];
    mockApi([
      { method: "GET", path: "/feeds", body: list(FEEDS) },
      { method: "GET", path: "/bundles", body: () => list([bundle]) },
      { method: "GET", path: "/bundles/block-common", body: () => bundle },
      {
        method: "PUT",
        path: "/bundles/block-common",
        body: (c: Call) => {
          const body = c.body as typeof BUNDLE & { picket_off: string[] };
          saved.push(body);
          bundle = { ...body, picket: BUNDLE.picket.filter((id) => !body.picket_off.includes(id)), revision: `r${saved.length + 1}` };
          return { id: "block-common", entity: bundle, warnings: [] };
        },
      },
    ]);
    open("/bundles/block-common/feeds");
    fireEvent.click(await screen.findByRole("button", { name: /^My blocks/ }));
    expect(screen.getByRole("button", { name: "Remove from bundle" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Names Picket blocks/ }));
    expect(screen.queryByRole("button", { name: "Remove from bundle" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("switch", { name: "In this bundle" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(saved).toHaveLength(1));
    expect(saved[0]).toMatchObject({ feeds: [{ feed: "manual-block" }, { feed: "own" }], picket_off: ["picket--block"] });

    expect(await screen.findByText("Not in this bundle")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("switch", { name: "Names Picket blocks in this bundle", checked: false }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(saved).toHaveLength(2));
    expect(saved[1]).toMatchObject({ picket_off: [] });
  });

  it("that came while a draft was open stay on when it is saved over them", () => {
    const base = { ...BUNDLE, purpose: "block" as const, feeds: [{ feed: "manual-block" }, { feed: "own" }], picket: ["manual-block"] };
    const mine = { ...base, feeds: [{ feed: "manual-block" }] };
    const now = { ...BUNDLE, purpose: "block" as const };
    const merged = mergeBundleEdits(base, mine, now, true);
    expect(merged.feeds).toEqual([{ feed: "manual-block" }]);
    expect(merged.picket_off).toEqual([]);
  });
});

describe("one of Picket's own lists", () => {
  const rules = (on: boolean, why: string | null) => [
    { id: "icloud-private-relay", rule: "||mask.icloud.com^$dnsrewrite=NXDOMAIN;;", about: "Asks Apple devices not to use it.", on, why },
  ];

  it("shows its rules with switches, and nothing to edit", async () => {
    const sent: unknown[] = [];
    mockApi([
      { method: "GET", path: "/feeds", body: list(FEEDS) },
      { method: "GET", path: "/feeds/picket--block/picket-rules", body: rules(false, "upgrade") },
      {
        method: "PUT",
        path: "/feeds/picket--block/picket-rules/icloud-private-relay",
        body: (c: Call) => {
          sent.push(c.body);
          return rules(true, null);
        },
      },
    ]);
    open("/feeds/picket--block/records");
    const rule = await screen.findByRole("switch", { name: "mask.icloud.com" });
    expect(rule).not.toBeChecked();
    expect(screen.getByText("Switched off by the update that added this list")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Edit as text" })).not.toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "Settings" })).not.toBeInTheDocument();
    fireEvent.click(rule);
    await waitFor(() => expect(sent).toEqual([{ on: true }]));
  });

  it("says when a switch fails", async () => {
    mockApi([
      { method: "GET", path: "/feeds", body: list(FEEDS) },
      { method: "GET", path: "/feeds/picket--block/picket-rules", body: rules(true, null) },
      {
        method: "PUT",
        path: "/feeds/picket--block/picket-rules/icloud-private-relay",
        refuses: true,
        body: () => reply(503, { error: { code: "busy", message: "Core is busy" } }),
      },
    ]);
    open("/feeds/picket--block/records");
    const panel = await screen.findByRole("switch", { name: "mask.icloud.com" });
    fireEvent.click(panel);
    expect(await screen.findByText(/Core is busy/)).toBeInTheDocument();
    expect(within(document.body).getByRole("switch", { name: "mask.icloud.com" })).toBeChecked();
  });
});
