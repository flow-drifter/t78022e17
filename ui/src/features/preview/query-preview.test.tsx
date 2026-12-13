import { describe, expect, it } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { mockApi, reply, type Call } from "@/test/mock-api";
import type { components } from "@/api/schema";
import { QueryPreview, sampleRecords } from "./query-preview";

const source: components["schemas"]["PreviewSource"] = { address: "192.0.2.20", address_from: "last_seen", last_seen_at: "2026-11-01T00:20:00Z", mac: "02:00:00:00:00:01", mac_from: "client_first_mac" };
const stage: components["schemas"]["MatcherStage"] = { stage: "query", value: "example.org", qtype: "A", bundle: "block", outcome: "exception", matches: [{ rule: "@@||example.org^", feed: "manual", how: "pattern", role: "decisive" }, { rule: "||example.org^", feed: "manual", how: "pattern", role: { overridden: "badfilter" } }] };

function result(kind: components["schemas"]["PreviewKind"] = "serving"): components["schemas"]["PreviewResult"] {
  return {
    policy: { kind, configuration: "a".repeat(64), serving_configuration: "a".repeat(64), applied_configuration: "b".repeat(64), serving_heads: { block: "c".repeat(64) }, applied_heads: {}, evaluated_heads: { block: "c".repeat(64) }, confirmation: "unconfirmed", online: false, proposed_feed_runs: {} },
    selection: { profile: "default", reason: "default", client: null }, outcome: "unknown", response: { source: "sample_or_upstream", upstream_group: "default" }, winning_rule: stage,
    stages: [stage], providers: [{ provider: "reputation", in_scope: true, cached_verdict_unknown: true, fail_mode: "open", would_consult: true, called: false }], sample_returned: null,
    host_mapping_rewrites: false, grants: [{ address: "192.0.2.5", client_ttl: 60, timeout_s: 180, granularity: "per_device" }], unknowns: ["Provider reputation verdict is unknown"], notes: [],
  };
}
function mount(props: Parameters<typeof QueryPreview>[0] = {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  const wrap = (p: Parameters<typeof QueryPreview>[0]) => <QueryClientProvider client={qc}><QueryPreview device="192.0.2.20" edge="test-edge" {...p} /></QueryClientProvider>;
  const view = render(wrap(props));
  return { ...view, rerenderPreview: (p: Parameters<typeof QueryPreview>[0]) => view.rerender(wrap(p)) };
}
const edgeRoute = { path: "/edges", body: { items: [{ id: "test-edge", name: "Test edge" }], next_cursor: null } };

async function open() {
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "Preview a query" }));
  const dialog = await screen.findByRole("dialog", { name: "Preview a query" });
  await user.type(within(dialog).getByLabelText("Name"), "example.org");
  expect(within(dialog).getByLabelText("Name")).toHaveValue("example.org");
  return { user, dialog };
}

describe("offline query preview", () => {
  it("shows policy confirmation, provider uncertainty and conditional grants without saving", async () => {
    const { calls } = mockApi([edgeRoute, { method: "POST", path: "/preview", body: { name: "example.org", qtype: "A", source, before: result(), after: null } }]);
    mount();
    const { user, dialog } = await open();
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    expect(await within(dialog).findByText("Provider reputation verdict is unknown")).toBeVisible();
    expect(within(dialog).getByText(/last seen on this edge/)).toHaveTextContent(source.last_seen_at!);
    expect(within(dialog).getByText(/first MAC in the client entry/)).toHaveTextContent(source.mac!);
    expect(within(dialog).getByText(/Edge unconfirmed/)).toBeVisible();
    expect(within(dialog).getByText("Deciding rule")).toBeVisible();
    expect(within(dialog).getAllByText(/Overridden.*by \$badfilter/)[0]).toBeVisible();
    expect(within(dialog).getByText(/answer TTL 60s, grant timeout 180s/)).toBeVisible();
    expect(within(dialog).queryByText("Unsaved changes")).not.toBeInTheDocument();
    const writes = calls.filter((c) => c.method !== "GET");
    expect(writes.map((c) => c.path)).toEqual(["/preview"]);
    expect(writes[0]!.headers.get("X-Picket-UI")).toBe("1");
    expect(writes[0]!.body).toMatchObject({ device: "192.0.2.20", edge: "test-edge", name: "example.org", qtype: "A", policy: "serving" });
    await user.type(within(dialog).getByLabelText("Name"), ".changed");
    expect(within(dialog).queryByText("Provider reputation verdict is unknown")).not.toBeInTheDocument();
  });

  it("explains unknown source-dependent admission without claiming a refusal", async () => {
    const before = { ...result(), selection: { profile: null, reason: "unknown_address", client: null } };
    mockApi([edgeRoute, { method: "POST", path: "/preview", body: { name: "example.org", qtype: "A", source: { ...source, address: null, address_from: "unknown", last_seen_at: null }, before } }]);
    mount();
    const { user, dialog } = await open();
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    expect(await within(dialog).findByText(/Source identity unverified/)).toBeVisible();
    expect(within(dialog).queryByText(/No profile admits|No profile applies/)).toBeNull();
  });

  it("shows the ingress limitation even when the source address is known", async () => {
    const before = {
      ...result(), selection: { profile: null, reason: "unknown_address", client: null },
      response: { source: "unknown_admission" }, stages: [], providers: [], grants: [], winning_rule: null,
      unknowns: ["The edge verifies the network and MAC on ingress before applying its UniFi assignment."],
    };
    mockApi([edgeRoute, { method: "POST", path: "/preview", body: { name: "example.org", qtype: "A", source, before } }]);
    mount();
    const { user, dialog } = await open();
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    expect(await within(dialog).findByText(/Source identity unverified/)).toBeVisible();
    expect(within(dialog).getByText(/verifies the network and MAC on ingress/)).toBeVisible();
    expect(within(dialog).queryByText(/No profile admits|No profile applies|Depends on the source address/)).toBeNull();
  });

  it("compares the pending profile draft and reports a missing historical version", async () => {
    const { calls } = mockApi([edgeRoute, { method: "POST", path: "/preview", body: (c: Call) => {
      const b = c.body as { after: unknown };
      return typeof b.after === "object" ? reply(410, { error: { code: "version_not_retained", message: "This bundle version is no longer retained" } }) : { name: "example.org", qtype: "A", source, before: result(), after: result("proposed") };
    } }]);
    mount({ profile: "default", proposedChange: { kind: "profile", id: "default", op: "put", body: { id: "default", block: [] } } });
    const { user, dialog } = await open();
    await user.click(within(dialog).getByRole("combobox", { name: "Compare with" }));
    await user.click(await screen.findByRole("option", { name: "Pending change" }));
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    expect(await within(dialog).findByText("Proposed policy", { exact: false })).toBeVisible();
    expect(calls.find((c) => c.path === "/preview")?.body).toMatchObject({ profile: "default", after: "proposed", proposed_change: { kind: "profile", op: "put", body: { block: [] } } });
    await user.click(within(dialog).getByRole("combobox", { name: "Compare with" }));
    await user.click(await screen.findByRole("option", { name: "Retained bundle version" }));
    await user.type(within(dialog).getByLabelText("Bundle version"), "d".repeat(16));
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("Preview failed");
    expect(within(dialog).getByRole("alert")).toHaveTextContent("no longer retained");
  });

  it("rejects malformed sample records before requesting a preview", async () => {
    const { calls } = mockApi([edgeRoute]);
    mount();
    const { user, dialog } = await open();
    await user.type(within(dialog).getByLabelText("Sample answer (optional)"), "not a record");
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    await waitFor(() => expect(within(dialog).getAllByRole("alert")[0]).toHaveTextContent("previewed"));
    expect(calls.filter((c) => c.path === "/preview")).toHaveLength(0);
    expect(sampleRecords("a.test A 192.0.2.1 60\n \n b.test A 192.0.2.2 60")).toHaveLength(2);
    expect(sampleRecords("example.org A 192.0.2.5 60")).toEqual([{ name: "example.org", type: "A", data: "192.0.2.5", ttl: 60 }]);
  });
});

describe("preview form state regressions", () => {
  it("invalidates an earlier result when the listener profile changes", async () => {
    const { calls } = mockApi([edgeRoute, { method: "POST", path: "/preview", body: { name: "example.org", qtype: "A", source, before: result(), after: null } }]);
    const view = mount();
    const { user, dialog } = await open();
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    await within(dialog).findByText("Provider reputation verdict is unknown");
    view.rerenderPreview({ profile: "next-profile" });
    expect(within(dialog).queryByText("Provider reputation verdict is unknown")).not.toBeInTheDocument();
    expect(within(dialog).getByText(/Through profile next-profile's listener endpoint/)).toBeVisible();
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    await within(dialog).findByText("Provider reputation verdict is unknown");
    const requests = calls.filter((c) => c.path === "/preview");
    expect(requests).toHaveLength(2);
    expect(requests[0]!.body).not.toHaveProperty("profile");
    expect(requests[1]!.body).toMatchObject({ profile: "next-profile" });
  });

  it.each(["bundle", "client"] as const)("compares a pending %s edit with serving policy", async (kind) => {
    const change = { kind, op: "put" as const, id: "pending", body: { name: "Pending edit" } };
    const { calls } = mockApi([edgeRoute, { method: "POST", path: "/preview", body: { name: "example.org", qtype: "A", source, before: result(), after: result("proposed") } }]);
    mount({ compact: true, proposedChange: change });
    const { user, dialog } = await open();
    expect(within(dialog).getByLabelText("Compare with")).toHaveTextContent("Pending change");
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    await within(dialog).findByText("Proposed policy", { exact: false });
    expect(calls.find((c) => c.path === "/preview")?.body).toMatchObject({ policy: "serving", after: "proposed", proposed_change: change });
  });

  it("reports policy_not_ready without overwrite controls", async () => {
    const { calls } = mockApi([edgeRoute, { method: "POST", path: "/preview", status: 409, body: { error: { code: "policy_not_ready", message: "No configuration has been published for this edge" } } }]);
    mount();
    const { user, dialog } = await open();
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    const alert = await within(dialog).findByRole("alert");
    expect(alert).toHaveTextContent("Preview failed");
    expect(alert).toHaveTextContent("No configuration has been published");
    expect(within(dialog).queryByRole("button", { name: "Save mine over it" })).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: "Load the latest" })).not.toBeInTheDocument();
    expect(calls.filter((c) => c.path === "/preview")).toHaveLength(1);
  });

  it("keeps typed input on a prop refresh without creating a save conflict", async () => {
    mockApi([edgeRoute]);
    const view = mount();
    const { dialog } = await open();
    view.rerenderPreview({ address: "192.0.2.30" });
    expect(within(dialog).getByLabelText("Name")).toHaveValue("example.org");
    expect(within(dialog).queryByRole("alert")).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: "Save mine over it" })).not.toBeInTheDocument();
  });

  it("uses serving policy when the pending profile draft disappears", async () => {
    const { calls } = mockApi([edgeRoute, { method: "POST", path: "/preview", body: (c: Call) => {
      const b = c.body as { after?: unknown; proposed_change?: unknown };
      if (b.after === "proposed" && !b.proposed_change) return reply(400, { error: { code: "bad_request", message: "proposed_change is required" } });
      return { name: "example.org", qtype: "A", source, before: result(), after: b.after ? result("proposed") : null };
    } }]);
    const view = mount({ profile: "default", proposedChange: { kind: "profile", id: "default", op: "put", body: { id: "default", block: [] } } });
    const { user, dialog } = await open();
    await user.click(within(dialog).getByRole("combobox", { name: "Compare with" }));
    await user.click(await screen.findByRole("option", { name: "Pending change" }));
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    await within(dialog).findByText("Proposed policy", { exact: false });
    view.rerenderPreview({ profile: "default" });
    expect(within(dialog).getByLabelText("Compare with")).toHaveTextContent("Serving policy only");
    await user.click(within(dialog).getByRole("button", { name: "Preview query" }));
    await within(dialog).findByText("Provider reputation verdict is unknown");
    const writes = calls.filter((c) => c.path === "/preview");
    expect(writes).toHaveLength(2);
    expect(writes[1]!.body).not.toHaveProperty("after");
    expect(writes[1]!.body).not.toHaveProperty("proposed_change");
    expect(within(dialog).queryByRole("alert")).not.toBeInTheDocument();
  });
});
