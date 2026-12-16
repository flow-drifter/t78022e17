// The comparison of everything an object overrides (DESIGN §6.3), on each kind of form: Inherit all
// is one change of the draft, whatever the form keeps its values in, and nothing is saved by it.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { W5 } from "@/test/core-w5";
import { T, type Rec } from "@/test/helpers";
import { lookupCore } from "@/test/lookup-core";
import { mockApi, mutations } from "@/test/mock-api";
import { netCore } from "@/test/net-core";
import { renderApp } from "@/test/render";
import { KIDS, core as profiles } from "@/features/profiles/testing";
import { overrideChanges } from "./overrides";

const STORED = (W5["/lookup-providers/q9/resolved"] as { stored: Rec }).stored;

/** Opens the comparison and gives its rows by setting: what is set here, and what it would inherit. */
async function compare(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole("button", { name: /^Compare overrides/ }, T));
  const dialog = await screen.findByRole("dialog", { name: /overrides$/ }, T);
  const rows = within(dialog).getAllByRole("rowheader").map((h) => {
    const cells = within(h.closest("tr")!).getAllByRole("cell");
    return [h.textContent, cells[0]?.textContent, cells[1]?.textContent];
  });
  return { dialog, rows };
}

describe("what a save does to the overrides", () => {
  it("counts new, changed and removed ones apart, and says nothing when they stay", () => {
    const m = (o: Rec) => new Map(Object.entries(o));
    expect(overrideChanges(m({ a: 1, b: 2, c: 3 }), m({ a: 1, b: 5, d: null }))).toBe("1 new override · 1 override changed · 1 back to inherited");
    expect(overrideChanges(m({}), m({ a: null, b: false }))).toBe("2 new overrides");
    expect(overrideChanges(m({ a: [1] }), m({ a: [1] }))).toBe("");
  });
});

describe("Compare overrides", () => {
  it("lists a lookup provider's, its own upstream group left out, and takes one or all of them out of the draft", async () => {
    const user = userEvent.setup();
    const core = lookupCore([{ ...STORED, cache: { block_ttl_s: 3600, clean_ttl_s: 60 }, category: "mixed" }]);
    const { calls } = mockApi(core.routes);
    renderApp("/lookup-providers/q9?tab=settings");
    const { dialog, rows } = await compare(user);
    expect(rows).toEqual([
      ["Keep a Block verdict for", "3,600 seconds", "86,400 secondsPicket default"],
      ["Keep a Clean verdict for", "60 seconds", "21,600 secondsPicket default"],
      ["Category", "Mixed", "SecurityFrom preset Quad9"],
    ]);
    await user.click(within(dialog).getByRole("button", { name: "Inherit Category" }));
    await waitFor(() => expect(within(dialog).getAllByRole("rowheader")).toHaveLength(2), T);
    await user.click(within(dialog).getByRole("button", { name: "Inherit all 2" }));
    // Nothing left to compare: the dialog closes, and the draft waits to be saved.
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    expect(screen.getByRole("button", { name: "Compare overrides (0)" })).toBeDisabled();
    expect(screen.getByText("Unsaved changes · 3 back to inherited")).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Save lookup provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    for (const k of ["cache", "category"]) expect(mutations(calls)[0]!.body).not.toHaveProperty(k);
  });

  it("takes every override of a profile out at once: two inside one object, and a blocked reply whole", async () => {
    const user = userEvent.setup();
    const set = { temporary_allows: { self_service: true, max_active: 5 }, block_response: { type: "nxdomain", ttl: 60 }, query_log: "none" };
    const { calls } = profiles([{ ...KIDS, ...set }]);
    renderApp("/profiles/kids?tab=settings");
    const { dialog, rows } = await compare(user);
    expect(rows.map((r) => r[0])).toEqual(["Blocked replies", "Query log", "Active allows per device", "Temporary allows"]);
    await user.click(within(dialog).getByRole("button", { name: "Inherit all 4" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    for (const k of Object.keys(set)) expect(mutations(calls)[0]!.body, k).not.toHaveProperty(k);
  });

  it("takes every override of an upstream out at once", async () => {
    const user = userEvent.setup();
    const net = netCore([{ id: "q9", name: "Q9", preset: { id: "quad9", params: {} }, ip: "9.9.9.11", port: 8853, tls_host: "dns11.quad9.net" }], []);
    const { calls } = mockApi(net.routes);
    renderApp("/upstreams/q9");
    const { dialog, rows } = await compare(user);
    expect(rows).toEqual([
      ["IP address", "9.9.9.11", "9.9.9.9From preset Quad9"],
      ["Port", "8853", "853From preset Quad9"],
      ["TLS name", "dns11.quad9.net", "dns.quad9.netFrom preset Quad9"],
    ]);
    await user.click(within(dialog).getByRole("button", { name: "Inherit all 3" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    await user.click(screen.getByRole("button", { name: "Save upstream" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toEqual({ id: "q9", name: "Q9", preset: { id: "quad9", params: {} } });
  });
});
