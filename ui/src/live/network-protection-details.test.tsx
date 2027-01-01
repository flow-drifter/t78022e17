// How a network's DNS is protected is on its page only while something isn't proven or has something to add.
import { act, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply } from "@/test/mock-api";
import { LiveApp } from "./app";

const AT = 1_766_145_600;
const verified = { key: "k", generation: "g1", family: "ipv4", state: "verified", rule_description: "Picket: Home", at: AT };
const v4 = { family: "ipv4", dns: "redirect", destination: "off" };
const v6 = { family: "ipv6", dns: "reject", destination: "off" };
const status = { network: "lan", generation: "g1", redirect: true, destination: "off", interface: "br10", families: [v4, v6] };
const healthy = {
  edge: "e1",
  network: "lan",
  name: "Home",
  generation: "g1",
  policy: { network: "lan", destination: "off", add_entries: true, granularity: "per_device", on_full: "reply_anyway", confirm_before_answer: false },
  redirect: true,
  suspended: null,
  status,
  status_at: "2026-12-19T12:00:00Z",
  nat: [verified],
  editable: true,
  off_only: false,
};
const enforce = { ...healthy.policy, destination: "enforce" };
const families = (a: object, b: object = {}, over: object = {}) => ({
  status: { ...status, ...over, families: [{ ...v4, ...a }, { ...v6, ...b }] },
});
const cleanup = (code: string, marker: string | null) => ({
  redirect: false,
  status: null,
  status_at: null,
  nat: [{ ...verified, state: "cleanup_pending", marker, error: { code, detail: `cleanup is ${code}` } }],
});
const unavailable = reply(503, { error: { code: "unavailable", message: "Core is busy" } });

interface Shown {
  policies?: unknown;
  edges?: unknown;
  unifi?: unknown;
  networks?: unknown;
}

function open(path: string, { policies = [healthy], edges, unifi, networks }: Shown = {}) {
  mockApi([
    {
      method: "GET",
      path: "/unifi/networks",
      body: () => networks ?? [{ edge: "e1", generation: "g1", id: "lan", name: "Home", purpose: "corporate", enabled: true, vlan: 10, subnets: [], ipv6_pd: false, bindings: [] }],
    },
    {
      method: "GET",
      path: "/unifi/bindings",
      body: () => [{ id: "b1", edge: "e1", object: "lan", profile: "home", additional: false, name: "Home", name_at_bind: "Home", renamed: false, state: "active", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }],
    },
    { method: "GET", path: "/unifi/network-policies", body: () => (typeof policies === "function" ? (policies as () => unknown)() : policies) },
    { method: "GET", path: "/unifi/status", body: () => unifi ?? { edges: [] } },
    { method: "GET", path: "/edges", body: () => edges ?? { items: [{ id: "e1", name: "Gateway", status: { online: true } }], next_cursor: null } },
    { method: "GET", path: "/profiles", body: { items: [{ id: "home", name: "Family" }], next_cursor: null } },
    { method: "GET", path: "/unifi/clients", body: [] },
    { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
  ]);
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

const PANEL = "/networks/e1%3Alan";
const fact = () => screen.queryByText("Redirect verification", { selector: "dt" });
const details = () => screen.queryByRole("heading", { name: "Gateway helper verification" });
const rules = () => screen.queryByRole("heading", { name: "UniFi controller NAT rules" });

/** Waits for the panel, and for every read its facts rest on. */
async function panel() {
  await screen.findByRole("heading", { name: "Network details" });
  await waitFor(() => expect(screen.queryByText("Loading verification…")).not.toBeInTheDocument());
}

describe("a network's page", () => {
  it.each([
    ["without a firewall mode", healthy],
    ["with Enforce", { ...healthy, policy: enforce, ...families({ destination: "active" }, { destination: "active" }, { destination: "enforce" }) }],
  ])("says nothing of how DNS is protected while all of it is proven, %s", async (_, row) => {
    open(PANEL, { policies: [row] });
    await panel();
    expect(fact()).not.toBeInTheDocument();
    expect(details()).not.toBeInTheDocument();
    expect(rules()).not.toBeInTheDocument();
  });

  // Per state: what Core reports over the healthy network, what the panel calls it, and the detail it gives.
  it.each<[string, object, string, string | RegExp]>([
    ["a rule that is missing", { nat: [{ ...verified, state: "missing" }] }, "Missing", "Missing"],
    ["no rule on record", { nat: [] }, "Pending", /Missing verified|Verified interface/],
    ["a rule UniFi accepted but doesn't show", { nat: [{ ...verified, state: "accepted", error: { code: "mismatch", detail: "the read-back doesn't show it" } }] }, "Accepted (unverified)", /the read-back doesn't show it/],
    ["a rule changed outside Picket", { nat: [{ ...verified, drift: true }] }, "Verified", "Controller rule drifted"],
    ["another rule in the way", { nat: [{ ...verified, state: "conflict", conflicts: ["admin-nat-1"] }] }, "Conflict", "admin-nat-1"],
    ["a conflict beside a verified rule", { nat: [{ ...verified, conflicts: ["admin-nat-2"] }] }, "Verified", "admin-nat-2"],
    ["a write that failed", { nat: [{ ...verified, state: "failed", error: { code: "forbidden", detail: "no permission" } }] }, "Failed", /no permission/],
    ["an error beside a verified rule", { nat: [{ ...verified, error: { code: "busy", detail: "try later" } }] }, "Verified", /try later/],
    ["a controller without NAT rules", { nat: [{ ...verified, state: "unsupported" }] }, "Unsupported", "Unsupported"],
    ["no proven listener", { nat: [{ ...verified, state: "no_target" }] }, "No target", "No target"],
    ["a rule left behind that Picket removes", cleanup("remove_pending", "m1"), "Cleanup pending", "Removing automatically"],
    ["a rule that isn't proven Picket's", cleanup("unproven", "m1"), "Cleanup pending", "Dismiss cleanup rule"],
    ["a rule taken over by an administrator", cleanup("released", null), "Cleanup pending", "Manual cleanup"],
    ["a repair that isn't verified yet", { nat: [{ ...verified, repaired: { detected_at: "2026-12-19T11:00:00Z", fully_verified: false, uninterrupted_protection: false } }] }, "Pending", "Redirect repair unverified"],
    ["a repair after a gap", { nat: [{ ...verified, repaired: { detected_at: "2026-12-19T11:00:00Z", fully_verified: true, uninterrupted_protection: false } }] }, "Verified", /could not be verified during the gap/],
    ["no check yet", { status: null, status_at: null }, "Awaiting helper", /No helper verification report matches/],
    ["a check without its time", { status_at: null }, "Verified", "Verified interface"],
    ["no interface", { status: { ...status, interface: null, ingress_reason: "no interface holds its address" } }, "Helper failed", "no interface holds its address"],
    ["an unreachable helper", families({ dns: "unavailable", dns_reason: "the firewall helper is unreachable" }, { dns: "unavailable" }), "Helper failed", "the firewall helper is unreachable"],
    ["IPv4 that isn't redirected", families({ dns: "missing", dns_reason: "DNAT jump missing" }), "Helper failed", /Missing rule · DNAT jump missing/],
    ["IPv6 that isn't rejected", families({}, { dns: "off" }), "IPv6 unverified", /instead of rejected at the gateway/],
    ["a family without proof", { status: { ...status, families: [v4] } }, "IPv6 unverified", /did not report IPv6/],
    ["a proven redirect that some clients miss", families({ dns_reason: "some clients may not reach Picket" }), "Partly verified", /some clients may not reach Picket/],
    ["guests UniFi answers", families({ dns: "redirect_after_sign_in" }), "Verified after sign-in", "Redirected to Picket after sign-in"],
    ["Enforce without a block", { policy: enforce, ...families({ destination: "no_block", destination_reason: "no block found" }, { destination: "active" }) }, "Firewall unverified", "no block found"],
    ["Enforce that isn't in force", { policy: enforce, ...families({ destination: "off" }, { destination: "active" }) }, "Verified", "Verified interface"],
    ["a firewall state this console doesn't know", { policy: enforce, ...families({ destination: "half_open" }, { destination: "active" }) }, "Verified", "half_open"],
    ["a suspended policy", { policy: enforce, suspended: "Confirm it again." }, "Verified", "Network policy suspended"],
  ])("shows %s with its details", async (_, over, label, detail) => {
    open(PANEL, { policies: [{ ...healthy, ...over }] });
    await panel();
    expect(fact()!.nextElementSibling).toHaveTextContent(label);
    expect(details() ?? rules()).toBeInTheDocument();
    expect(screen.getAllByText(detail).length).toBeGreaterThan(0);
  });

  it("calls the redirect off on a network without a profile", async () => {
    open(PANEL, { policies: [{ ...healthy, redirect: false, status: null, status_at: null, nat: [] }] });
    await panel();
    expect(fact()!.nextElementSibling).toHaveTextContent("Off");
    expect(details()).not.toBeInTheDocument();
  });

  it("says when the gateway is offline, also where only the firewall is on", async () => {
    const edges = { items: [{ id: "e1", name: "Gateway", status: { online: false } }], next_cursor: null };
    const view = open(PANEL, { edges });
    await panel();
    expect(fact()!.nextElementSibling).toHaveTextContent("Verified (gateway offline)");
    expect(details()).toBeInTheDocument();
    view.unmount();

    const firewallOnly = { redirect: false, nat: [], policy: enforce, ...families({ dns: "off", destination: "active" }, { dns: "off", destination: "active" }) };
    open(PANEL, { edges, policies: [{ ...healthy, ...firewallOnly }] });
    await panel();
    expect(fact()!.nextElementSibling).toHaveTextContent("Firewall unverified (gateway offline)");
    expect(details()).toBeInTheDocument();
  });

  it("never takes a failed or a missing read for a healthy network", async () => {
    let view = open(PANEL, { policies: unavailable });
    await panel();
    expect(fact()!.nextElementSibling).toHaveTextContent("Unavailable");
    expect(screen.getAllByText("Could not load network policy")[0]).toBeInTheDocument();
    view.unmount();

    // Whether the gateway is offline isn't known.
    view = open(PANEL, { edges: unavailable });
    await panel();
    expect(fact()!.nextElementSibling).toHaveTextContent("Verified (stale)");
    expect(details()).toBeInTheDocument();
    expect(screen.getAllByText("Could not load gateway state")[0]).toBeInTheDocument();
    view.unmount();

    view = open(PANEL, { unifi: unavailable });
    await panel();
    expect((await screen.findAllByText("Could not load assignment state"))[0]).toBeInTheDocument();
    view.unmount();

    view = open(PANEL, { policies: [] });
    await panel();
    expect(fact()!.nextElementSibling).toHaveTextContent("Not reported");
    view.unmount();

    // A network of the WAN has no DNS that Picket could redirect.
    open(PANEL, { policies: [], networks: [{ edge: "e1", generation: "g1", id: "lan", name: "Home", purpose: "wan", enabled: true, subnets: [], ipv6_pd: false, bindings: [] }] });
    await panel();
    expect(fact()).not.toBeInTheDocument();
  });

  it("brings the details back when a healthy network's next read fails", async () => {
    let failed = false;
    const { qc } = open(PANEL, { policies: () => (failed ? unavailable : [healthy]) });
    await panel();
    expect(details()).not.toBeInTheDocument();
    failed = true;
    await act(() => qc.refetchQueries({ queryKey: ["unifi", "network-policies"] }));
    expect(await screen.findByText("Verified (stale)", { selector: "dd *" })).toBeInTheDocument();
    expect(details()).toBeInTheDocument();
  });

  it.each(["policies", "edges"] as const)("claims nothing while the %s load", async (pending) => {
    open(PANEL, { [pending]: new Promise(() => {}) });
    expect(await screen.findByText("Loading verification…")).toBeInTheDocument();
    expect(details()).not.toBeInTheDocument();
  });
});

describe("the Networks list", () => {
  it("doesn't call a redirect verified while nobody knows whether its gateway is offline", async () => {
    open("/networks", { edges: unavailable });
    const row = (await screen.findByText(/^Home/)).closest("tr")!;
    expect(await within(row).findByText("Verified (stale)")).toBeInTheDocument();
  });

  it("lists a network under Needs attention while its redirect misses some clients", async () => {
    const partly = { ...healthy, ...families({ dns_reason: "some clients may not reach Picket" }) };
    open("/networks?state=attention", { policies: [partly] });
    const row = (await screen.findByText(/^Home/)).closest("tr")!;
    expect(await within(row).findByText("Partly verified")).toBeInTheDocument();
  });
});
