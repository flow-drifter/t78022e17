// Ignore bundles: what they take, who uses them, and the setting of a block bundle.
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { BundleDef, FeedDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import { mergeBundleEdits } from "./bundle-helpers";

const feeds: FeedDef[] = [
  { id: "ads", name: "Ad list", format: "adblock", enabled: true, provider: "http" },
  { id: "picket--block", name: "Names Picket blocks", format: "adblock", enabled: true, system: true, picket: true },
  { id: "manual-ignore", name: "Manual ignore", format: "adblock", enabled: true, system: true },
  { id: "own", name: "My names", format: "hosts", enabled: true },
];
const common: BundleDef = {
  id: "ignore-common", name: "Common ignores", purpose: "ignore", system: true, feeds: [{ feed: "manual-ignore" }], picket: ["manual-ignore"], revision: "r1",
};
const office: BundleDef = { id: "office", name: "Office ignores", purpose: "ignore", feeds: [], revision: "r1" };
const block = (id: string, name: string, ignore?: BundleDef["ignore"]): BundleDef => ({
  id, name, purpose: "block", pattern_budget_mib: 224, feeds: [{ feed: "ads" }], ignore, revision: "r1",
});
const list = (items: unknown[]) => ({ items, next_cursor: null });

function open(path: string, bundles: BundleDef[]) {
  const saved: BundleDef[] = [];
  mockApi([
    { method: "GET", path: "/feeds", body: list(feeds) },
    { method: "GET", path: "/bundles", body: () => list(bundles) },
    ...bundles.map(({ id }) => ({ method: "GET", path: `/bundles/${id}`, body: () => bundles.find((b) => b.id === id) })),
    {
      method: "PUT",
      path: /^\/bundles\/[^/]+$/,
      body: (c: Call) => {
        const body = c.body as BundleDef;
        saved.push(body);
        bundles = bundles.map((b) => (b.id === body.id ? { ...body, revision: `r${saved.length + 1}` } : b));
        return { id: body.id, entity: body, warnings: [] };
      },
    },
    {
      method: "POST",
      path: "/bundles",
      body: (c: Call) => {
        saved.push(c.body as BundleDef);
        return { id: (c.body as BundleDef).id, entity: c.body, warnings: [] };
      },
    },
  ]);
  window.history.replaceState(null, "", path);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
  return saved;
}

async function choose(label: string, name: string) {
  fireEvent.click(screen.getByRole("combobox", { name: label }));
  const option = await screen.findByRole("option", { name });
  fireEvent.pointerDown(option);
  fireEvent.mouseUp(option);
  fireEvent.click(option);
}

describe("a block bundle's ignore bundle", () => {
  const field = (state: string) => screen.findByRole("group", { name: `Ignore bundle · ${state}` });
  const apply = () => fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

  it("is Picket's default, another one or none, and can be reset", async () => {
    const saved = open("/bundles/b/settings", [common, office, block("b", "Blocks")]);
    expect(within(await field("Picket default")).getByRole("combobox")).toHaveTextContent("Common ignores");
    await choose("Ignore bundle", "Office ignores");
    expect(await field("Overridden")).toBeInTheDocument();
    apply();
    await waitFor(() => expect(saved.at(-1)?.ignore).toEqual({ bundle: "office" }));

    await waitFor(() => expect(screen.queryByRole("button", { name: "Apply Changes" })).toBeNull());
    await choose("Ignore bundle", "None");
    apply();
    await waitFor(() => expect(saved.at(-1)?.ignore).toEqual({ bundle: null }));

    await waitFor(() => expect(screen.queryByRole("button", { name: "Apply Changes" })).toBeNull());
    fireEvent.click(screen.getByRole("button", { name: "Reset Ignore bundle to default" }));
    expect(within(await field("Picket default")).getByRole("combobox")).toHaveTextContent("Common ignores");
    apply();
    await waitFor(() => expect(saved).toHaveLength(3));
    expect(saved[2]?.ignore).toBeNull();
  });

  it("is saved together with the feeds", async () => {
    const saved = open("/bundles/b/settings", [common, office, block("b", "Blocks")]);
    await field("Picket default");
    await choose("Ignore bundle", "Office ignores");
    fireEvent.click(screen.getByRole("tab", { name: "Feeds" }));
    fireEvent.click(await screen.findByRole("button", { name: "Add My names" }));
    apply();
    await waitFor(() => expect(saved).toHaveLength(1));
    expect(saved[0]).toMatchObject({ ignore: { bundle: "office" }, feeds: [{ feed: "ads" }, { feed: "own" }] });
  });

  it("goes along to a copy", async () => {
    const saved = open("/bundles/b/duplicate", [common, office, block("b", "Blocks", { bundle: "office" })]);
    expect(within(await field("Overridden")).getByRole("combobox")).toHaveTextContent("Office ignores");
    fireEvent.click(screen.getByRole("button", { name: "Create bundle" }));
    await waitFor(() => expect(saved[0]).toMatchObject({ purpose: "block", ignore: { bundle: "office" } }));
  });

  it("is kept over a change made elsewhere only when it was edited", () => {
    const base = block("b", "Blocks");
    const now = block("b", "Renamed", { bundle: "office" });
    expect(mergeBundleEdits(base, { ...base, hot_max_mib: 5 }, now, true).ignore).toEqual({ bundle: "office" });
    expect(mergeBundleEdits(base, { ...base, ignore: { bundle: null } }, now, true)).toMatchObject({ name: "Renamed", ignore: { bundle: null } });
  });
});

describe("an ignore bundle", () => {
  it("can be created", async () => {
    const saved = open("/bundles/new", [common]);
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Office ignores" } });
    await choose("Purpose", "Ignore");
    fireEvent.click(screen.getByRole("button", { name: "Create bundle" }));
    await waitFor(() => expect(saved[0]).toMatchObject({ name: "Office ignores", purpose: "ignore" }));
  });

  it("can be duplicated, without anything that a build needs", async () => {
    const saved = open("/bundles/ignore-common/duplicate", [common]);
    fireEvent.click(await screen.findByRole("button", { name: "Create bundle" }));
    await waitFor(() => expect(saved[0]).toMatchObject({ purpose: "ignore", feeds: [{ feed: "manual-ignore" }] }));
    expect(saved[0]).not.toHaveProperty("hot_max_mib");
  });

  it("takes manual feeds only, without rule types or storage", async () => {
    const saved = open("/bundles/ignore-common/feeds", [common, block("b", "Blocks")]);
    await screen.findByRole("button", { name: "Manual ignore" });
    const table = within(screen.getByRole("tabpanel")).getByRole("table", { name: "Feeds" });
    expect([...table.querySelectorAll("[data-feed] strong")].map((name) => name.textContent)).toEqual(["Manual ignore", "My names"]);
    fireEvent.click(within(table).getByRole("button", { name: "Manual ignore" }));
    expect(await screen.findByRole("switch", { name: "In this bundle" })).toBeChecked();
    expect(screen.queryByText("Rule types")).toBeNull();
    expect(screen.queryByText("Storage")).toBeNull();
    fireEvent.click(within(table).getByRole("button", { name: "Add My names" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(saved[0]?.feeds).toEqual([{ feed: "manual-ignore" }, { feed: "own" }]));

    await waitFor(() => expect(screen.queryByRole("button", { name: "Apply Changes" })).toBeNull());
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByLabelText("Name")).toHaveValue("Common ignores");
    expect(screen.queryByText("Pattern budget")).toBeNull();
    expect(screen.queryByRole("combobox", { name: "Ignore bundle" })).toBeNull();
  });

  it("shows who uses it, and nothing about builds", async () => {
    open("/bundles/ignore-common", [common, office, block("a", "By default"), block("b", "Chosen", { bundle: "ignore-common" }), block("c", "Other", { bundle: "office" }), block("d", "Without", { bundle: null })]);
    const users = (await screen.findByRole("heading", { name: "Block bundles that use it" })).closest("section");
    expect(within(users!).getAllByRole("link").map((a) => a.textContent)).toEqual([expect.stringContaining("By default"), expect.stringContaining("Chosen")]);
    expect(screen.getByRole("link", { name: "1 feed" })).toHaveAttribute("href", "/bundles/ignore-common/feeds");
    for (const text of ["Build now", "Compiled totals", "Check a name", "Version"]) expect(screen.queryByText(text)).toBeNull();
    expect(screen.getAllByRole("tab").map((tab) => tab.getAttribute("aria-label"))).toEqual(["Overview", "Feeds", "Settings"]);
  });
});
