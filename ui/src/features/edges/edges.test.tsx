// Edges (DESIGN §11 area 4): the collection says of each edge whether it is connected, what it
// reports wrong and whether it runs what core published; a waiting key is approved only after it
// was compared; an edge's page shows its listeners and versions, its measurements, its settings
// with where each value comes from, and its history in words.
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { qk } from "@/api/queries";
import type { ChartLine, EdgeDef, EdgeStatusView, EdgeView, ListenerDef } from "@/api/types";
import { mutations, reply, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { clearFollows } from "@/features/rollout/follow";
import { edgeView } from "@/test/local-core";
import { CONFIG, EDGE, EDGE_B, EDGE_ID, LISTENER, STATUS, edgeStatus, networkCore, page, releaseState } from "@/features/network/testing";
import { inventoryWords } from "@/features/network/interface-inventory";
import { cpuPercent, firewallFill, spoolAge } from "./charts";
import { KEY_RE, conditionTone, conditionWords, conditionsOf, connectionWords, detailText, diagLogWords, eventWords, overlayDefault, verdictTotal } from "./facts";
import { parseEdgeSearch, parseEdgesSearch, parseNewEdgeSearch } from "./search";
import { EDGE_LAYERS, edgeProvenance, redirectCovered, validateEdge, withFirewallInterfaces, withoutUnchangedUnifi } from "./settings";
import { mergeIntents, overlapsOf } from "@/features/lists/inherit";

const T = { timeout: 8000 };
afterEach(() => clearFollows());

const NAME = "gw <img src=x onerror=alert(1)>";
const FAILED = { kind: "listener_failed", key: "doh-lan", since: "2026-11-23T10:41:10Z", detail: "bind 192.168.1.1:443: Address already in use (os error 98)" };
const KEY_B = `SHA256:${"B".repeat(43)}`;

/**
 * Core's `POST /edges/{id}/update` (edges/requests.rs `install_now`) for the captured edge in the
 * release state `statuses` holds: an edge that runs a newer release than the offered one is
 * refused (409) unless the request asks for the downgrade. `before` runs first, for an edge that
 * changed since the page read it.
 */
function updateRoute(statuses: Record<string, EdgeStatusView>, before?: () => void): Route {
  return {
    method: "POST",
    path: `/edges/${EDGE_ID}/update`,
    refuses: true,
    body: (c: Call) => {
      before?.();
      const rs = statuses[EDGE_ID]!.release_state;
      if (rs.relation === "edge_newer" && (c.body as { downgrade?: boolean } | null)?.downgrade !== true) {
        return reply(409, { error: { code: "would_downgrade", message: `the edge runs ${rs.running}, newer than the release core offers (${rs.offered}); installing the older release is a downgrade and must be asked for as one (downgrade: true)` } });
      }
      return { request_id: "u1" };
    },
  };
}
/** A current report of one bridge, as core serves it (`EdgeStatusView.interfaces`). */
const INTERFACES_OK = { state: "ok", reported_at: "2026-11-23T10:41:30Z", since: null, truncated: false, items: [{ name: "br0", index: 3, up: true, carrier: true, kind: "bridge", mac: null, addresses: ["192.168.1.1/24"] }] };
const WAITING = { key: "SHA256:abc+def/ghiABCDEFGHIJKLMNOPQRSTUVWXYZ0123456", key_path: "abc-def_ghiABCDEFGHIJKLMNOPQRSTUVWXYZ0123456", claimed_name: "ucg-attic", addr: "192.168.1.77:41234", first_seen: "2026-11-23T10:00:00Z", last_seen: "2026-11-23T10:30:00Z" };

describe("what an edge's status says, in words", () => {
  it("reads the open conditions whatever the list holds, with the edge's own words", () => {
    expect(conditionsOf(undefined)).toEqual([]);
    expect(conditionsOf([null, { key: "x" }, FAILED])).toEqual([{ kind: "listener_failed", key: "doh-lan", since: FAILED.since, detail: FAILED.detail }]);
    const w = conditionWords(conditionsOf([FAILED])[0]!);
    expect(w.title).toBe("A listener failed: doh-lan");
    expect(w.effect).toBe("The listener is not serving on this edge. Devices that use it get no answers from it. The edge says: bind 192.168.1.1:443: Address already in use (os error 98)");
    expect(conditionTone("listener_failed")).toBe("critical");
    expect(conditionTone("memory_low")).toBe("attention");
    // A structured detail is said as its fields, never as raw JSON.
    expect(detailText({ set_name: "v4", fill: 0.97 })).toBe("set name: v4; fill: 0.97");
    expect(detailText(null)).toBeNull();
  });

  it("tells never connected from offline", () => {
    expect(connectionWords(true, "2026-11-23T10:00:00Z")).toEqual({ tone: "ok", word: "Online" });
    expect(connectionWords(false, "2026-11-23T10:00:00Z")).toEqual({ tone: "critical", word: "Offline" });
    expect(connectionWords(false, null)).toEqual({ tone: "attention", word: "Never connected" });
  });

  it("says where the edge's diagnostics go, why not its SSD, and what was lost", () => {
    expect(diagLogWords(null)).toBeNull();
    expect(diagLogWords({ destination: "ssd", reason: null, lost: 0 })).toEqual({ tone: "ok", text: "On its SSD" });
    expect(diagLogWords({ destination: "journal", reason: "not_configured", lost: 0 })!.tone).toBe("neutral");
    expect(diagLogWords({ destination: "journal", reason: "not_configured", lost: 2 })!.tone).toBe("attention");
    expect(diagLogWords({ destination: "journal", reason: "dir_refused", lost: 0 })).toEqual({ tone: "attention", text: "In the system journal: the logs directory's owner or permissions are refused" });
    expect(diagLogWords({ destination: "journal", reason: "some_new_code", lost: 1 })!.text).toBe("In the system journal: some new code · 1 line lost since it started (the journal refused them too)");
    expect(diagLogWords({ destination: "ssd", reason: null, lost: 3 })).toEqual({ tone: "attention", text: "On its SSD · 3 lines lost since it started (the journal refused them too)" });
  });

  it("says each kind of event as a sentence", () => {
    expect(eventWords("condition", { kind: "listener_failed", key: "doh-lan", change: "appeared", detail: "port in use" })).toEqual({ title: "Condition opened", text: "A listener failed (doh-lan). The edge said: port in use" });
    expect(eventWords("condition", { kind: "memory_low", change: "cleared" })).toEqual({ title: "Condition cleared", text: "Memory is low" });
    expect(eventWords("activation_failed", { bundle: "block-common", head: "853ad822f1864f39", stage: "budget", reason: "over the bundle budget" }).text).toBe(
      'Could not apply bundle block-common, version 853ad822f1864f39, at the step "budget": over the bundle budget. Its rollout status shows what it serves now.',
    );
    expect(eventWords("listener_rejected", { listener: "doh-lan", bind: "192.168.1.1:443" }).text).toBe("The listener doh-lan on 192.168.1.1:443: the edge's own configuration does not permit that address.");
    // A kind this UI has no sentence for still shows what the edge sent.
    expect(eventWords("panic", { task: "dns", message: "boom" })).toEqual({ title: "Internal error", text: "task: dns; message: boom" });
  });

  it("totals the lookup providers checked before answering, and knows each platform's overlay default", () => {
    const profiles = [{ id: "a", lookup_providers: [{ provider: "q9", timing: "before_answer" }, { provider: "slow", timing: "after_answer" }] }, { id: "b", lookup_providers: [{ provider: "q9" }, { provider: "other" }] }];
    const providers = [{ id: "q9", cache: { max_mib: 8 } }, { id: "slow", cache: { max_mib: 64 } }, { id: "other" }];
    expect(verdictTotal(profiles as never, providers as never)).toBe(10);
    expect(verdictTotal(undefined, providers as never)).toBeNull();
    expect(overlayDefault("unifi")).toBe(16);
    expect(overlayDefault("debian")).toBe(4);
    expect(KEY_RE.test(KEY_B)).toBe(true);
    expect(KEY_RE.test("SHA256:short")).toBe(false);
  });

  it("derives the charts' lines: processor share, spool age and firewall set fill", () => {
    const line = (name: string, points: [number, number | null][]): ChartLine => ({ name, labels: {}, points });
    expect(cpuPercent([line("cpu_ms.edge", [[0, 150], [30, 300]])])[0]!.points).toEqual([[0, 0.5], [30, 1]]);
    expect(spoolAge([line("spool.oldest_ts", [[1000, 400], [1030, 0]])])[0]!.points).toEqual([[1000, 600], [1030, null]]);
    expect(firewallFill([line("fw.entries", [[0, 50]]), line("fw.max", [[0, 200]])])[0]!.points).toEqual([[0, 0.25]]);
    expect(firewallFill([line("fw.entries", [[0, 50]])])).toEqual([]);
  });
});

describe("the edge pages' addresses", () => {
  it("reads the old page's tabs as the tabs that hold their content now", () => {
    expect(parseEdgeSearch({ tab: "system" }).tab).toBe("traffic");
    expect(parseEdgeSearch({ tab: "events" }).tab).toBe("history");
    expect(parseEdgeSearch({ tab: "config" }).tab).toBe("advanced");
    expect(parseEdgeSearch({ tab: "listeners" }).tab).toBeUndefined();
    expect(parseEdgeSearch({ tab: "settings", window: "6h", edge: "other" })).toEqual({ tab: "settings", range: "6h", from: undefined, to: undefined, tz: undefined });
    expect(parseEdgeSearch({ tab: "nonsense" }).tab).toBeUndefined();
    expect(parseEdgesSearch({ tab: "pending" })).toEqual({ tab: "waiting" });
    expect(parseNewEdgeSearch({ pending: WAITING.key_path })).toEqual({ pending: WAITING.key_path });
  });
});

describe("an edge's settings, checked before saving", () => {
  const base = { ...(EDGE as unknown as EdgeView) };
  const values = (over: Record<string, unknown> = {}) =>
    ({
      $overrides: [],
      name: "gw",
      key: base.key ?? "",
      platform: "unifi",
      auto_update: true,
      bundle_budget_mib: "384",
      overlay_budget_mib: "",
      verdict_budget_mib: "16",
      "firewall.interfaces": [],
      "firewall.ack_wait_ms": "20",
      "unifi.site": null,
      gateway: undefined,
      networks: undefined,
      redirect: false,
      "unifi.redirect.interfaces": [],
      redirect_ipv6: true,
      "cache.size_mib": "8",
      "cache.stale_ttl_s": "30",
      "cache.stale_max_s": "86400",
      "cache.prefetch_min_hits": "3",
      "logging.query_waterfall": false,
      "logging.spool_after_s": "5",
      "logging.spool_max_mib": "256",
      "logging.ssd_spool_max_mib": "",
      "logging.batch_max": "1000",
      "limits.client_qps": "100",
      "limits.client_inflight": "64",
      "limits.max_rrset_records": "256",
      ...over,
    }) as Parameters<typeof validateEdge>[0];
  const dns = { id: "lan-dns", proto: "dns", edges: [EDGE_ID], interfaces: ["br0", "br20"] } as ListenerDef;

  it("accepts the captured edge and names each range core checks", () => {
    expect(validateEdge(values(), EDGE_ID, [])).toEqual({});
    const bad = validateEdge(values({ bundle_budget_mib: "8", overlay_budget_mib: "0", "firewall.ack_wait_ms": "2001", "logging.batch_max": "1001", "limits.client_qps": "0", "cache.size_mib": "x", key: "nope", name: " " }), EDGE_ID, []);
    expect(bad.bundle_budget_mib).toBe("A whole number from 16 to 65,536 MiB.");
    expect(bad.overlay_budget_mib).toBe("A whole number from 1 to 4,096 MiB. Leave it empty for the platform's default.");
    expect(bad["firewall.ack_wait_ms"]).toBe("A whole number from 0 to 2,000 ms.");
    expect(bad["logging.batch_max"]).toBe("A whole number from 1 to 1,000 records.");
    expect(Object.keys(bad).sort()).toEqual(["bundle_budget_mib", "cache.size_mib", "firewall.ack_wait_ms", "key", "limits.client_qps", "logging.batch_max", "name", "overlay_budget_mib"]);
    expect(validateEdge(values({ "firewall.interfaces": [{ name: "br0", mode: "enforce" }, { name: "br0", mode: "off" }] }), EDGE_ID, [])["firewall.interfaces"]).toBe("An interface is listed twice.");
  });

  it("the port-53 redirect check needs a firewall network and a plain-DNS listener that accepts its networks", () => {
    expect(redirectCovered(EDGE_ID, ["br0"], [dns])).toBe(true);
    expect(redirectCovered(EDGE_ID, ["br0", "br30"], [dns])).toBe(false);
    expect(redirectCovered("e-other", ["br0"], [dns])).toBe(false);
    const on = { redirect: true, "unifi.redirect.interfaces": ["br0"] };
    expect(validateEdge(values(on), EDGE_ID, [dns])["unifi.redirect"]).toMatch(/^The check is made by the edge's firewall helper/);
    const withFw = { ...on, "firewall.interfaces": [{ name: "br0", mode: "off" }] };
    expect(validateEdge(values(withFw), EDGE_ID, [dns])).toEqual({});
    expect(validateEdge(values({ ...withFw, "unifi.redirect.interfaces": ["br30"] }), EDGE_ID, [dns])["unifi.redirect.interfaces"]).toMatch(/^One plain-DNS listener on this edge must accept queries from all of these networks/);
    expect(validateEdge(values({ ...withFw, "unifi.redirect.interfaces": [] }), EDGE_ID, [dns])["unifi.redirect.interfaces"]).toBe("List the networks whose port-53 traffic the gateway redirects to this edge.");
    // On Debian the check does not exist, so nothing about it is checked (or sent).
    expect(validateEdge(values({ ...on, platform: "debian" }), EDGE_ID, [])).toEqual({});
  });

  it("says Default, From preset or Set here by the edge's intent (#71), with what it inherits", () => {
    const at = (platform: "unifi" | "debian", $overrides: string[] = []) => ({ platform, $overrides });
    const view = { inherited: { bundle_budget_mib: 384, auto_update: true, logging: { ssd_spool_max_mib: null } } };
    expect(edgeProvenance("bundle_budget_mib", at("unifi"), view)).toEqual({ source: "default" });
    // Set here, even at the value it inherits.
    expect(edgeProvenance("bundle_budget_mib", at("unifi", ["bundle_budget_mib"]), view)).toEqual({ source: "override", inherited: "384 MiB" });
    // The overlay budget comes from the platform, the preset layer.
    expect(edgeProvenance("overlay_budget_mib", at("debian"), view)).toEqual({ source: "preset", preset: "Debian", id: "debian" });
    expect(edgeProvenance("overlay_budget_mib", at("debian", ["overlay_budget_mib"]), view)).toEqual({ source: "override", inherited: "4 MiB", inheritedFrom: "The Debian default" });
    expect(edgeProvenance("overlay_budget_mib", at("unifi", ["overlay_budget_mib"]), view)).toMatchObject({ inherited: "16 MiB", inheritedFrom: "The UniFi gateway default" });
    expect(edgeProvenance("logging.ssd_spool_max_mib", at("unifi"), view)).toEqual({ source: "default" });
    expect(edgeProvenance("auto_update", at("unifi", ["auto_update"]), view)).toEqual({ source: "override", inherited: "on" });
  });
});

describe("the Edges page", () => {
  it("says of each edge whether it is connected and runs what core published, its name shown as text", async () => {
    networkCore();
    const { container } = renderApp("/edges");
    // #139: the concept is explained where it is first met.
    expect(await screen.findByText(/^A network edge answers DNS queries for the devices on a network/, undefined, T)).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Edges" }, T);
    const row = within(table).getByRole("link", { name: NAME }).closest("tr") as HTMLElement;
    expect(container.querySelector("img[src='x']")).toBeNull();
    expect(within(row).getByText("Never connected")).toBeInTheDocument();
    await waitFor(() => expect(within(row).getByText("Offline, not applied yet")).toBeInTheDocument(), T);
    expect(within(row).getByRole("link", { name: "DoH LAN" })).toHaveAttribute("href", "/listeners/doh-lan");
    // The platform as a paired badge: the value never stands without its field.
    expect(within(row).getByText("Platform").parentElement).toHaveTextContent("Platform: UniFi gateway");
    expect(screen.getByRole("link", { name: "Add edge" })).toHaveAttribute("href", "/new/edge");
  });

  it("names an online edge's open conditions and its software version", async () => {
    const online = { ...EDGE, status: { edge: EDGE_ID, online: true, last_seen: "2026-11-23T10:41:30Z", conditions: [FAILED, { kind: "memory_low" }, { kind: "fw_drift" }] } };
    networkCore({ edges: [online], statuses: { [EDGE_ID]: edgeStatus({ conditions: [FAILED] }) } });
    renderApp("/edges");
    const table = await screen.findByRole("table", { name: "Edges" }, T);
    const row = within(table).getByRole("link", { name: NAME }).closest("tr") as HTMLElement;
    expect(within(row).getByText("Online")).toBeInTheDocument();
    expect(within(row).getByText("A listener failed; Memory is low and 1 more")).toBeInTheDocument();
    await waitFor(() => expect(within(row).getByText("Applied")).toBeInTheDocument(), T);
    expect(within(row).getByText("0.1.0")).toBeInTheDocument();
  });

  it("lists the keys waiting for approval whole, as claims, and forgets one on request", async () => {
    const user = userEvent.setup();
    let waiting = [WAITING];
    const { calls } = networkCore({}, [
      { method: "GET", path: "/edges/pending", body: () => page(waiting) },
      {
        method: "DELETE",
        path: /^\/edges\/pending\/[^/]+$/,
        body: () => {
          waiting = [];
          return {};
        },
      },
    ]);
    renderApp("/edges?tab=waiting");
    const table = await screen.findByRole("table", { name: "Keys waiting for approval" }, T);
    // The whole fingerprint: it is compared character by character.
    expect(within(table).getByText(WAITING.key)).toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: "Name it claims" })).toBeInTheDocument();
    expect(within(table).getByRole("button", { name: `Copy the key fingerprint ${WAITING.key}` })).toBeInTheDocument();
    expect(within(table).getByRole("link", { name: `Review and approve key ${WAITING.key}` })).toHaveAttribute("href", `/new/edge?pending=${WAITING.key_path}`);
    expect(screen.getByRole("tab", { name: /Waiting for approval/ })).toHaveTextContent("1");
    await user.click(within(table).getByRole("button", { name: `Forget key ${WAITING.key}` }));
    await user.click(within(await screen.findByRole("alertdialog", { name: "Forget this key?" }, T)).getByRole("button", { name: "Forget the key" }));
    await waitFor(() => expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual([`DELETE /edges/pending/${WAITING.key_path}`]), T);
    expect(await screen.findByText("No key is waiting.", undefined, T)).toBeInTheDocument();
  });
});

describe("a new edge", () => {
  it("is added by the key its machine printed, with core's own fingerprint to compare on the edge", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({}, [{ method: "POST", path: "/edges", status: 201, body: { id: "e-2", warnings: [] } }]);
    const { router } = renderApp("/new/edge");
    const form = await screen.findByRole("form", { name: "New edge" }, T);
    // Core's identity, whole.
    expect(await screen.findByText("SHA256:pkPxy81t28AJItfPCK+UKSmlBhqHAqb9NNFsN6vJTu4", undefined, T)).toBeInTheDocument();
    await user.type(within(form).getByLabelText(/^Name/), "lab");
    await user.type(within(form).getByLabelText(/^Key fingerprint/), "SHA256:tooshort");
    await user.click(within(form).getByRole("button", { name: "Add edge" }));
    expect(await within(form).findByText("Not a key fingerprint: SHA256: followed by 43 letters, digits, + or /.", { selector: "p[role=alert]" }, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.clear(within(form).getByLabelText(/^Key fingerprint/));
    await user.type(within(form).getByLabelText(/^Key fingerprint/), KEY_B);
    await user.click(within(form).getByRole("button", { name: "Add edge" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.path).toBe("/edges");
    expect(mutations(calls)[0]!.body).toEqual({ name: "lab", key: KEY_B, platform: "unifi" });
    await waitFor(() => expect(router.state.location.pathname).toBe("/edges/e-2"), T);
  });

  it("a waiting key is approved only after it was compared, and its claimed name is never filled in by itself", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({}, [
      { method: "GET", path: "/edges/pending", body: page([WAITING]) },
      { method: "POST", path: /^\/edges\/pending\/[^/]+\/approve$/, status: 201, body: { id: "e-3", warnings: [] } },
    ]);
    const { router } = renderApp(`/new/edge?pending=${encodeURIComponent(WAITING.key_path)}`);
    const form = await screen.findByRole("form", { name: "Approve the key" }, T);
    expect(screen.getByText(WAITING.key)).toBeInTheDocument();
    expect(screen.getByText(/compare it, character by character, with what picket-edge key prints/i)).toBeInTheDocument();
    expect(screen.getByText("(not verified: whoever holds the key chose it)")).toBeInTheDocument();
    expect(screen.getByText("(not verified: an address proves nothing about who connected)")).toBeInTheDocument();
    // A claim is not a default.
    expect(within(form).getByLabelText(/^Name/)).toHaveValue("");
    await user.click(within(form).getByRole("button", { name: "Use the claimed name" }));
    expect(within(form).getByLabelText(/^Name/)).toHaveValue("ucg-attic");
    await user.click(within(form).getByRole("button", { name: "Approve and add the edge" }));
    expect(await within(form).findByText("Compare the fingerprint with the edge first, then tick this.", { selector: "p[role=alert]" }, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.click(within(form).getByRole("checkbox", { name: /I compared the fingerprint above/ }));
    await user.click(within(form).getByRole("button", { name: "Approve and add the edge" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.path).toBe(`/edges/pending/${WAITING.key_path}/approve`);
    expect(mutations(calls)[0]!.body).toEqual({ name: "ucg-attic", platform: "unifi" });
    await waitFor(() => expect(router.state.location.pathname).toBe("/edges/e-3"), T);
  });

  it("a link to a key that is not waiting approves nothing", async () => {
    networkCore();
    renderApp("/new/edge?pending=gone");
    expect(await screen.findByText("This key is not waiting any more.", undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("form")).toBeNull();
    expect(screen.getByRole("link", { name: "See the keys that are waiting" })).toHaveAttribute("href", "/edges?tab=waiting");
  });
});

describe("an edge's page", () => {
  it("explains when an edge needs a manual update", async () => {
    const message = "Edge release 1.0.0 is below the upgrade floor 1.2.0. Reinstall a supported release on the device.";
    networkCore({ statuses: { [EDGE_ID]: edgeStatus({ config_held: { reason: "unsupported_release", message } }) } });
    renderApp(`/edges/${EDGE_ID}`);
    const attention = await screen.findByRole("group", { name: "What needs attention on this edge" }, T);
    expect(within(attention).getByText(message)).toBeInTheDocument();
  });

  it("shows what needs attention, its listeners with what it reports, and what it runs of what core published", async () => {
    networkCore({ statuses: { [EDGE_ID]: edgeStatus({ conditions: [FAILED] }) } });
    renderApp(`/edges/${EDGE_ID}`);
    const attention = await screen.findByRole("group", { name: "What needs attention on this edge" }, T);
    expect(within(attention).getByText("A listener failed: doh-lan")).toBeInTheDocument();
    expect(within(attention).getByText(/The edge says: bind 192\.168\.1\.1:443: Address already in use/)).toBeInTheDocument();
    expect(within(attention).getByRole("link", { name: /Open the listener/ })).toHaveAttribute("href", "/listeners/doh-lan");
    const listeners = await screen.findByRole("list", { name: "Listeners on this edge" }, T);
    expect(within(listeners).getByRole("link", { name: "DoH LAN" })).toHaveAttribute("href", "/listeners/doh-lan");
    expect(within(listeners).getByText("Failed to open")).toBeInTheDocument();
    const versions = screen.getByRole("list", { name: "Versions core published to this edge" });
    expect(within(versions).getAllByText("Applied")).toHaveLength(3);
    expect(within(versions).getByRole("link", { name: "block-common" })).toHaveAttribute("href", "/bundles/block-common");
    expect(screen.getByRole("link", { name: /New listener on this edge/ })).toHaveAttribute("href", `/new/listener?edge=${EDGE_ID}`);
    // Its defining facts as paired badges.
    expect(screen.getByRole("group", { name: "This edge" })).toHaveTextContent(/Connection: Online.*Platform: UniFi gateway.*Version: 0\.1\.0/);
  });

  it("says its listeners are being read, or could not be read, never that none is assigned (#149)", async () => {
    let resolveListeners!: (v: unknown) => void;
    networkCore({}, [{ method: "GET", path: "/listeners", body: () => new Promise((r) => (resolveListeners = r)) }]);
    const view = renderApp(`/edges/${EDGE_ID}`);
    expect(await screen.findByText("Checking which listeners are assigned to this edge…", undefined, T)).toBeInTheDocument();
    expect(screen.queryByText(/No listener is assigned to this edge/)).toBeNull();
    resolveListeners(page([]));
    expect(await screen.findByText(/No listener is assigned to this edge, so it answers no queries/, undefined, T)).toBeInTheDocument();
    view.unmount();
    networkCore({}, [{ method: "GET", path: "/listeners", body: () => reply(500, { error: { code: "internal", message: "boom" } }) }]);
    renderApp(`/edges/${EDGE_ID}`);
    expect(await screen.findByText("Which listeners are assigned to this edge is not known: the listeners could not be read.", undefined, T)).toBeInTheDocument();
    expect(screen.queryByText(/No listener is assigned to this edge/)).toBeNull();
  });

  it("says when a refresh of its listeners failed while it shows the last read, with Retry (#409)", async () => {
    const user = userEvent.setup();
    let failing = false;
    networkCore({ statuses: { [EDGE_ID]: edgeStatus({ interfaces: INTERFACES_OK }) } }, [
      { method: "GET", path: "/listeners", body: () => (failing ? reply(503, { error: { code: "busy", message: "core is busy" } }) : page([])) },
    ]);
    const { queryClient } = renderApp(`/edges/${EDGE_ID}`);
    const panel = (title: string) => screen.getByRole("region", { name: title });
    expect(await screen.findByText(/No listener is assigned to this edge/, undefined, T)).toBeInTheDocument();
    await screen.findByRole("table", { name: "Interfaces the edge reports" }, T);
    expect(screen.queryByTestId("refetch-error")).toBeNull();
    failing = true;
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: qk.config("listeners") });
    });
    await waitFor(() => expect(screen.getAllByTestId("refetch-error")).toHaveLength(2), T);
    // The last read stays, each panel that uses it says it may be out of date.
    expect(within(panel("Listeners")).getByTestId("refetch-error")).toHaveTextContent("Couldn't refresh the listeners: core is busy.");
    expect(within(panel("Listeners")).getByText(/No listener is assigned to this edge/)).toBeInTheDocument();
    expect(within(panel("Network interfaces")).getByTestId("refetch-error")).toHaveTextContent("Couldn't refresh the listeners: core is busy.");
    failing = false;
    await user.click(within(within(panel("Listeners")).getByTestId("refetch-error")).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.queryByTestId("refetch-error")).toBeNull(), T);
  });

  it("lists the interfaces the edge reports, with each one's link, kind and addresses, and how current the report is (#7)", async () => {
    const interfaces = {
      state: "ok",
      reported_at: "2026-11-23T10:41:30Z",
      since: "2026-11-23T10:00:00Z",
      truncated: false,
      items: [
        { name: "br0", index: 3, up: true, carrier: true, kind: "bridge", mac: "02:00:00:00:00:01", addresses: ["192.168.1.1/24", "fd00::1/64"] },
        { name: "eth8", index: 8, up: true, carrier: false, kind: "ethernet", mac: "02:00:00:00:00:08", addresses: [] },
      ],
    };
    // The saved listener names an interface the edge does not have: core's check of it says so beside it.
    networkCore({
      listeners: [{ ...LISTENER, interfaces: ["br7"] }],
      statuses: { [EDGE_ID]: edgeStatus({ interfaces, listeners: [{ id: "doh-lan", bind: "192.168.1.1:443", allowed: true, fit: { state: "problem", inventory: "ok", problems: [{ code: "interface_missing", detail: "br7" }] } }] }) },
    });
    renderApp(`/edges/${EDGE_ID}`);
    const table = await screen.findByRole("table", { name: "Interfaces the edge reports" }, T);
    const br0 = within(table).getByText("br0").closest("tr") as HTMLElement;
    expect(within(br0).getByText("Up")).toBeInTheDocument();
    expect(within(br0).getByText("bridge")).toBeInTheDocument();
    expect(within(br0).getByText("192.168.1.1/24")).toBeInTheDocument();
    expect(within(br0).getByText("fd00::1/64")).toBeInTheDocument();
    const eth8 = within(table).getByText("eth8").closest("tr") as HTMLElement;
    expect(within(eth8).getByText("Up, no carrier")).toBeInTheDocument();
    expect(within(eth8).getByText("Addresses: None")).toBeInTheDocument();
    // On a phone the kind and the hardware address are in the row's disclosure.
    expect(within(table).getByRole("button", { name: "More about eth8" })).toBeInTheDocument();
    const fresh = screen.getByRole("list", { name: "How current the interface report is" });
    expect(within(fresh).getByText("Current")).toBeInTheDocument();
    expect(within(fresh).getByText(/^What the edge reports now \(last heard from .+\), unchanged since .+\.$/)).toBeInTheDocument();
    const listeners = screen.getByRole("list", { name: "Listeners on this edge" });
    expect(within(listeners).getByText("The edge reports no interface named br7, so this listener accepts nothing from it there.")).toBeInTheDocument();
  });

  it("says an offline edge's interfaces are its last report, and an edge without one says why (#7)", async () => {
    const last = { state: "stale", reported_at: "2026-11-23T08:00:00Z", since: null, truncated: true, items: [{ name: "br0", index: 3, up: true, carrier: true, kind: "bridge", mac: null, addresses: ["192.168.1.1/24"] }] };
    networkCore({ statuses: { [EDGE_ID]: edgeStatus({ online: false, interfaces: last }) } });
    const view = renderApp(`/edges/${EDGE_ID}`);
    const table = await screen.findByRole("table", { name: "Interfaces the edge reports" }, T);
    expect(within(table).getByRole("columnheader", { name: "Link when last reported" })).toBeInTheDocument();
    expect(within(table).getByText("Up").closest("[data-tone]")).toHaveAttribute("data-tone", "neutral");
    const fresh = screen.getByRole("list", { name: "How current the interface report is" });
    expect(within(fresh).getByText("Last report")).toBeInTheDocument();
    expect(within(fresh).getByText(/^The edge is offline\. This is what it reported when core last heard from it, .+ ago: it may no longer hold, and an interface not listed is not known to be gone\.$/)).toBeInTheDocument();
    expect(within(fresh).getByText("Cut short")).toBeInTheDocument();
    view.unmount();
    // The captured edge never reported any.
    networkCore();
    renderApp(`/edges/${EDGE_ID}`);
    const none = await screen.findByRole("list", { name: "How current the interface report is" }, T);
    expect(within(none).getByText("Not reported yet")).toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "Interfaces the edge reports" })).toBeNull();
  });

  it("keeps an edge's last read when it cannot list its interfaces, and words an empty, a partial or an unconfirmed report as such (#7)", () => {
    const at = Date.parse("2026-11-23T13:41:30Z");
    const item = { name: "br0", up: true, carrier: true, kind: "bridge", mac: null, addresses: [] };
    const last = { reportedAt: "2026-11-23T10:41:30Z", since: null, truncated: false };
    expect(inventoryWords({ state: "unavailable", ...last, since: "2026-11-23T10:00:00Z", items: [item] }, true, at)[0]).toMatchObject({
      tone: "attention",
      word: "Cannot be listed",
      text: expect.stringMatching(/^The edge says it cannot read its interfaces now \(last heard from 3\.0 h ago\), so none are checked\. The interfaces below are from its last read, as they had been since .+, and may no longer hold\.$/) as string,
    });
    expect(inventoryWords({ state: "unavailable", ...last, reportedAt: "not a time", items: [] }, true, at)[0]!.text).toBe("The edge says it cannot read its interfaces now, so none are checked.");
    expect(inventoryWords({ state: "stale", ...last, items: [] }, false, at)[0]!.text).toBe("The edge is offline. This is what it reported when core last heard from it, 3.0 h ago: it lists no interfaces, and it may no longer hold.");
    // Core can count an edge online after a restart before it hears from it: not called offline.
    expect(inventoryWords({ state: "stale", ...last, items: [item] }, true, at)[0]!.text).toMatch(/^Core has not heard from the edge recently\. This is its last report, 3\.0 h ago: /);
    expect(inventoryWords({ state: "ok", ...last, reportedAt: "2026-11-23T13:41:00Z", items: [] }, true, at)[0]!.text).toBe("What the edge reports now (last heard from 30 s ago). It lists no interfaces.");
    // A status this page cannot read an inventory from says so, rather than "none reported".
    expect(inventoryWords({ state: "unread" }, true, at)).toEqual([{ tone: "attention", word: "Not read", text: "The edge's status holds no interface report this page can read." }]);
  });

  it("shows an edge's last read when it cannot list its interfaces now, with each one's link and hardware address (#7)", async () => {
    const kept = {
      state: "unavailable",
      reported_at: "2026-11-23T10:41:30Z",
      since: "2026-11-23T10:00:00Z",
      truncated: false,
      items: [
        { name: "br0", index: 3, up: true, carrier: true, kind: "bridge", mac: "02:00:00:00:00:01", addresses: ["192.168.1.1/24"] },
        { name: "wg0", index: 10, up: false, carrier: false, kind: "wireguard", mac: null, addresses: [] },
      ],
    };
    networkCore({ statuses: { [EDGE_ID]: edgeStatus({ interfaces: kept }) } });
    renderApp(`/edges/${EDGE_ID}`);
    const table = await screen.findByRole("table", { name: "Interfaces the edge reports" }, T);
    expect(within(screen.getByRole("list", { name: "How current the interface report is" })).getByText("Cannot be listed")).toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: "Link when last reported" })).toBeInTheDocument();
    const wg0 = within(table).getByText("wg0").closest("tr") as HTMLElement;
    expect(within(wg0).getByText("Down")).toBeInTheDocument();
    expect(within(table).getByText("02:00:00:00:00:01")).toBeInTheDocument();
    // An interface the edge gave no hardware address for: the cell is empty, not invented.
    expect(within(wg0).getAllByRole("cell")[3]).toHaveTextContent("—");
  });

  it("a report cut short says an interface's addresses were not reported rather than that it has none (#7)", async () => {
    const cut = { state: "ok", reported_at: "2026-11-23T10:41:30Z", since: null, truncated: true, items: [{ name: "br9", index: 9, up: true, carrier: true, kind: "vlan", mac: null, addresses: [] }] };
    networkCore({ statuses: { [EDGE_ID]: edgeStatus({ interfaces: cut }) } });
    renderApp(`/edges/${EDGE_ID}`);
    const table = await screen.findByRole("table", { name: "Interfaces the edge reports" }, T);
    expect(within(table).getByText("Addresses: None reported")).toBeInTheDocument();
  });

  it("says what uses each interface the edge reports, and names its settings' networks the report does not list (#7)", async () => {
    const interfaces = {
      state: "ok",
      reported_at: "2026-11-23T10:41:30Z",
      since: null,
      truncated: false,
      items: [
        { name: "br0", index: 3, up: true, carrier: true, kind: "bridge", mac: null, addresses: ["192.168.1.1/24"] },
        { name: "eth8", index: 8, up: true, carrier: true, kind: "ethernet", mac: null, addresses: ["203.0.113.24/24"] },
      ],
    };
    // The edge's own settings cover br0, and two networks it does not report (br40, br41).
    const edge = {
      ...EDGE,
      firewall: { ack_wait_ms: 20, interfaces: [{ name: "br0", mode: "enforce" }, { name: "br40", mode: "monitor" }] },
      unifi: { redirect: { interfaces: ["br0", "br41"], ipv6: true } },
    };
    const bound = { ...LISTENER, id: "by-ip", name: "Bound DNS", bind: "[2001:0db8::2]:53", interfaces: [] };
    interfaces.items[1]!.addresses.push("2001:db8::2/64");
    networkCore({ edges: [edge], listeners: [
      { ...LISTENER, interfaces: ["br0"] }, bound, { ...bound, id: "other", name: "Other edge", edges: ["elsewhere"] },
      { ...bound, id: "wild", name: "Wildcard", bind: "[::]:53" },
    ], statuses: { [EDGE_ID]: edgeStatus({ interfaces }) } });
    renderApp(`/edges/${EDGE_ID}`);
    const table = await screen.findByRole("table", { name: "Interfaces the edge reports" }, T);
    const br0 = within(table).getByText("br0").closest("tr") as HTMLElement;
    const uses = within(br0).getByRole("list", { name: "What uses br0" });
    expect(within(uses).getByRole("link", { name: "DoH LAN" })).toHaveAttribute("href", "/listeners/doh-lan");
    expect(uses).toHaveTextContent(/Listener\s*DoH LAN\s*listens on 192\.168\.1\.1:443 and accepts queries from it/);
    expect(uses).toHaveTextContent(/Setting\s*Destination firewall\s*lets devices on it connect only to addresses a DNS answer gave them/);
    expect(uses).toHaveTextContent(/Setting\s*Port-53 redirect check/);
    // A specific-IP listener counts even when its accepted interface list is empty.
    const eth8 = within(table).getByText("eth8").closest("tr") as HTMLElement;
    const boundUses = within(eth8).getByRole("list", { name: "What uses eth8" });
    expect(within(boundUses).getAllByRole("listitem")).toHaveLength(1);
    expect(boundUses).toHaveTextContent("listens on [2001:0db8::2]:53");
    // A name only the settings have is not a row here: discovered and configured stay apart.
    expect(within(table).queryByText("br40")).toBeNull();
    const missingLine = await screen.findByText(/^This edge's own settings name interfaces its current report does not list, so those settings do nothing for them on this edge\./);
    expect(missingLine).toHaveTextContent(/Check the names in Settings, or whether those networks are still there\.$/);
    expect(within(missingLine).getByRole("link", { name: "Settings" })).toHaveAttribute("href", `/edges/${EDGE_ID}?tab=settings`);
    const named = screen.getByRole("list", { name: "Interfaces the edge's settings name that it does not report" });
    expect(within(named).getAllByRole("listitem").map((li) => li.textContent)).toEqual(["br40 — Destination firewall", "br41 — Port-53 redirect check"]);
  });

  it("uses singular wording when one settings interface is unreported, and keeps known edge settings visible while listeners load or fail (#7)", async () => {
    const interfaces = {
      ...INTERFACES_OK,
      items: [
        ...INTERFACES_OK.items,
        { name: "eth8", index: 8, up: true, carrier: true, kind: "ethernet", mac: null, addresses: ["203.0.113.24/24"] },
      ],
    };
    const edge = {
      ...EDGE,
      firewall: { ack_wait_ms: 20, interfaces: [{ name: "br0", mode: "off" }, { name: "br40", mode: "monitor" }] },
      unifi: { redirect: null },
    };
    let resolveListeners!: (v: unknown) => void;
    networkCore(
      { edges: [edge], statuses: { [EDGE_ID]: edgeStatus({ interfaces }) } },
      [{ method: "GET", path: "/listeners", body: () => new Promise((r) => (resolveListeners = r)) }],
    );
    const view = renderApp(`/edges/${EDGE_ID}`);
    const table = await screen.findByRole("table", { name: "Interfaces the edge reports" }, T);
    const br0 = within(table).getByText("br0").closest("tr") as HTMLElement;
    const eth8 = within(table).getByText("eth8").closest("tr") as HTMLElement;
    // Edge settings already loaded stay visible beside the pending listener check; an unused row waits instead of showing "—".
    expect(within(br0).getAllByRole("cell")[4]).toHaveTextContent(/Destination firewall.*names it, with the firewall turned off on it/);
    expect(within(br0).getAllByRole("cell")[4]).toHaveTextContent("Checking whether any listener uses it…");
    expect(within(eth8).getAllByRole("cell")[4]).toHaveTextContent("Checking what uses it…");
    const singular = await screen.findByText(/^This edge's own settings name an interface its current report does not list, so those settings do nothing for it on this edge\./);
    expect(singular).toHaveTextContent(/Check the name in Settings, or whether the network is still there\.$/);
    resolveListeners(page([]));
    await waitFor(() => expect(within(eth8).getAllByRole("cell")[4]).toHaveTextContent("—"), T);
    expect(within(br0).getAllByRole("cell")[4]).not.toHaveTextContent("Checking whether any listener uses it…");
    view.unmount();
    networkCore(
      { edges: [edge], statuses: { [EDGE_ID]: edgeStatus({ interfaces }) } },
      [{ method: "GET", path: "/listeners", body: () => reply(500, { error: { code: "internal", message: "boom" } }) }],
    );
    renderApp(`/edges/${EDGE_ID}`);
    const retryTable = await screen.findByRole("table", { name: "Interfaces the edge reports" }, T);
    const retryBr0 = within(retryTable).getByText("br0").closest("tr") as HTMLElement;
    const retryEth8 = within(retryTable).getByText("eth8").closest("tr") as HTMLElement;
    await waitFor(() => expect(within(retryEth8).getAllByRole("cell")[4]).toHaveTextContent("What uses it is not known: the listeners could not be read."), T);
    expect(within(retryBr0).getAllByRole("cell")[4]).toHaveTextContent(/Destination firewall/);
    expect(within(retryBr0).getAllByRole("cell")[4]).toHaveTextContent("Listeners could not be read.");
  });

  it("includes the raw interface report on the Advanced tab (#7)", async () => {
    networkCore({ statuses: { [EDGE_ID]: edgeStatus({ interfaces: INTERFACES_OK }) } });
    renderApp(`/edges/${EDGE_ID}?tab=advanced`);
    const panel = await screen.findByRole("region", { name: "The edge's reports as received" }, T);
    await waitFor(() => expect(panel).toHaveTextContent(/"interfaces":\s*\{/), T);
    expect(panel).toHaveTextContent(/"name":\s*"br0"/);
  });

  it("does not call a settings network missing when the report is stale or cut short (#7)", async () => {
    const edge = { ...EDGE, firewall: { ack_wait_ms: 20, interfaces: [{ name: "br40", mode: "monitor" }] }, unifi: { redirect: null } };
    const cut = { ...INTERFACES_OK, truncated: true };
    networkCore({ edges: [edge], statuses: { [EDGE_ID]: edgeStatus({ interfaces: cut }) } });
    const view = renderApp(`/edges/${EDGE_ID}`);
    await screen.findByRole("table", { name: "Interfaces the edge reports" }, T);
    expect(await screen.findByText(/The report was cut short. Core could not verify/, {}, T)).toHaveTextContent("br40");
    expect(screen.queryByRole("list", { name: "Interfaces the edge's settings name that it does not report" })).toBeNull();
    view.unmount();
    networkCore({ edges: [edge], statuses: { [EDGE_ID]: edgeStatus({ online: false, interfaces: { ...INTERFACES_OK, state: "stale" } }) } });
    renderApp(`/edges/${EDGE_ID}`);
    await screen.findByRole("table", { name: "Interfaces the edge reports" }, T);
    expect(screen.queryByRole("list", { name: "Interfaces the edge's settings name that it does not report" })).toBeNull();
  });

  it("offers the interfaces the edge reports in its own settings, where typing a name is asked for first (#7)", async () => {
    const user = userEvent.setup();
    networkCore({ statuses: { [EDGE_ID]: edgeStatus({ interfaces: INTERFACES_OK }) } });
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    const picker = await within(form).findByRole("group", { name: /^Networks the destination firewall covers/ }, T);
    const offered = within(picker).getByRole("list", { name: "Interfaces the edges report" });
    const br0 = within(offered).getByRole("checkbox", { name: "br0" });
    // One edge: its report is not labelled with the edge's name, and nothing is said of other edges.
    expect(br0.closest("li")).toHaveTextContent(/^br0Up\s*· bridge\s*· 192\.168\.1\.1\/24$/);
    expect(within(picker).getByText(/^gw <img src=x onerror=alert\(1\)> reports these now \(last heard from .+\)\.$/)).toBeInTheDocument();
    // The free-text field is behind a button inside the named group until it is wanted, with no dangling aria-controls.
    expect(within(picker).queryByPlaceholderText("br0")).toBeNull();
    const ask = within(picker).getByRole("button", { name: "Add a planned or unlisted interface" });
    expect(ask).not.toHaveAttribute("aria-controls");
    expect(ask).not.toHaveAttribute("aria-expanded");
    // Ticking a reported interface adds it with its mode, and nothing is typed to do it.
    await user.click(br0);
    const modes = await within(form).findByRole("group", { name: "Mode of each network" }, T);
    expect(within(modes).getByRole("combobox", { name: "br0" })).toHaveTextContent("Monitor");
    // Turning on the port-53 redirect check renders a second picker distinguished by its own group label and flags invalid state on save.
    await user.click(within(form).getByRole("checkbox", { name: /Check that the gateway redirects port 53/ }));
    const redirectPicker = within(form).getByRole("group", { name: /^Networks the redirect covers/ });
    expect(within(redirectPicker).getByRole("button", { name: "Add a planned or unlisted interface" })).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    expect(redirectPicker).toHaveAttribute("aria-invalid", "true");
  });

  it("uses core's answer for each draft field even when the displayed report differs", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus({ interfaces: INTERFACES_OK }) } }, [{
      method: "POST", path: `/edges/${EDGE_ID}/interface-checks`,
      body: { inventory: "ok", names: { br0: "problem" } },
    }]);
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    await user.click(within(form).getByRole("checkbox", { name: /Check that the gateway redirects port 53/ }));
    for (const name of [/^Networks the destination firewall covers/, /^Networks the redirect covers/]) {
      const picker = await within(form).findByRole("group", { name }, T);
      await user.click(within(picker).getByRole("checkbox", { name: "br0" }));
      await waitFor(() => expect(picker).toHaveTextContent("Named but not reported: br0"), T);
    }
    expect(calls.some((c) => c.path.endsWith("/interface-checks") && JSON.stringify(c.body) === JSON.stringify({ names: ["br0"] }))).toBe(true);
  });

  it("updates its check of a draft firewall name when the report changes", async () => {
    const user = userEvent.setup();
    const { state } = networkCore({ statuses: { [EDGE_ID]: edgeStatus({ interfaces: INTERFACES_OK }) } });
    const { queryClient } = renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    const picker = await within(form).findByRole("group", { name: /^Networks the destination firewall covers/ }, T);
    await user.click(within(picker).getByRole("checkbox", { name: "br0" }));
    state.statuses[EDGE_ID] = edgeStatus({ interfaces: { ...INTERFACES_OK, items: [] } });
    await act(() => queryClient.invalidateQueries({ queryKey: qk.edgeStatus(EDGE_ID) }));
    expect(await within(form).findByText(/Named but not reported/, {}, T)).toHaveTextContent("br0");
    state.statuses[EDGE_ID] = edgeStatus({ interfaces: { ...INTERFACES_OK, items: [], truncated: true } });
    await act(() => queryClient.invalidateQueries({ queryKey: qk.edgeStatus(EDGE_ID) }));
    expect(await within(form).findByText(/The report was cut short. Core could not verify/, {}, T)).toHaveTextContent("br0");
    expect(within(form).queryByText(/Named but not reported/)).toBeNull();
  });

  it("can retry an unavailable interface check and save a planned interface", async () => {
    const user = userEvent.setup();
    let failed = true;
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus({ interfaces: INTERFACES_OK }) } }, [{
      method: "POST", path: `/edges/${EDGE_ID}/interface-checks`,
      body: () => failed ? reply(500, { error: { code: "internal", message: "temporarily unavailable" } }) : { inventory: "ok", names: { br40: "problem" } },
    }]);
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    const picker = await within(form).findByRole("group", { name: /^Networks the destination firewall covers/ }, T);
    await user.click(within(picker).getByRole("button", { name: "Add a planned or unlisted interface" }));
    await user.type(within(picker).getByLabelText("Planned or unlisted interfaces"), "br40{Enter}");
    const retry = await within(picker).findByRole("button", { name: "Retry interface check" }, T);
    failed = false;
    await user.click(retry);
    await waitFor(() => expect(picker).toHaveTextContent("Named but not reported: br40"), T);
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(mutations(calls)[0]?.body).toMatchObject({ firewall: { interfaces: [{ name: "br40", mode: "monitor" }] } }), T);
  });

  it("shows an unknown result when core's check is newer than the displayed report", async () => {
    const edge = { ...EDGE, firewall: { ...(EDGE.firewall as object), interfaces: [{ name: "br40", mode: "monitor" }] } };
    networkCore({ edges: [edge], statuses: { [EDGE_ID]: edgeStatus({ interfaces: INTERFACES_OK }) } }, [{
      method: "POST", path: `/edges/${EDGE_ID}/interface-checks`,
      body: { inventory: "stale", names: { br40: "unknown" } },
    }]);
    renderApp(`/edges/${EDGE_ID}`);
    expect(await screen.findByText(/Core has no current report to verify/, {}, T)).toHaveTextContent("br40");
    expect(screen.queryByText("Named but not reported")).toBeNull();
  });

  it("says status is being read on Edge settings while status is loading, keeps the unlisted input open after removing a saved planned interface, and preserves an in-progress draft when status lands (#7)", async () => {
    const user = userEvent.setup();
    const edge = {
      ...EDGE,
      firewall: { ack_wait_ms: 20, interfaces: [{ name: "br40", mode: "monitor" }] },
      unifi: { redirect: null },
    };
    let resolveStatus!: (v: unknown) => void;
    networkCore(
      { edges: [edge] },
      [{ method: "GET", path: `/edges/${EDGE_ID}/status`, body: () => new Promise((r) => (resolveStatus = r)) }],
    );
    const view = renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    expect(within(form).getByText(/^Reading what gw <img src=x onerror=alert\(1\)> reports…$/)).toBeInTheDocument();
    expect(within(form).queryByText(/status that could not be read/)).toBeNull();
    resolveStatus(edgeStatus({ interfaces: INTERFACES_OK }));
    const picker = await within(form).findByRole("group", { name: /^Networks the destination firewall covers/ }, T);
    // Saved unlisted interface br40 opens the field automatically without stealing focus, and removing it keeps the field open.
    const unlisted = within(picker).getByLabelText("Planned or unlisted interfaces");
    expect(unlisted).not.toHaveFocus();
    await user.click(within(picker).getByRole("button", { name: "Remove br40" }));
    expect(within(picker).getByPlaceholderText("A planned or unlisted name")).toBeInTheDocument();
    expect(within(picker).queryByRole("button", { name: "Add a planned or unlisted interface" })).toBeNull();
    view.unmount();

    // Typing an uncommitted draft while status is still loading keeps the input mounted and text intact once status lands.
    let resolveSecond!: (v: unknown) => void;
    networkCore(
      { edges: [{ ...EDGE, firewall: { ack_wait_ms: 20, interfaces: [] }, unifi: { redirect: null } }] },
      [{ method: "GET", path: `/edges/${EDGE_ID}/status`, body: () => new Promise((r) => (resolveSecond = r)) }],
    );
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const secondForm = await screen.findByRole("form", { name: "Edge settings" }, T);
    const rawInput = within(secondForm).getByLabelText(/^Networks the destination firewall covers/);
    await user.type(rawInput, "br99");
    resolveSecond(edgeStatus({ interfaces: INTERFACES_OK }));
    const secondPicker = await within(secondForm).findByRole("group", { name: /^Networks the destination firewall covers/ }, T);
    const stillTyping = within(secondPicker).getByLabelText("Planned or unlisted interfaces");
    expect(stillTyping).toHaveValue("br99");
    expect(stillTyping).toHaveFocus();
  });

  it("reads the edge's status again when core stops counting its report as current, which core sends no event for (#7)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const heard = new Date(Date.now() - 85_000).toISOString();
      const { calls, state } = networkCore({ statuses: { [EDGE_ID]: edgeStatus({ last_seen: heard, interfaces: { ...INTERFACES_OK, reported_at: heard } }) } });
      renderApp(`/edges/${EDGE_ID}`);
      const fresh = await screen.findByRole("list", { name: "How current the interface report is" }, T);
      expect(within(fresh).getByText("Current")).toBeInTheDocument();
      const reads = () => calls.filter((c) => c.method === "GET" && c.path === `/edges/${EDGE_ID}/status`).length;
      const before = reads();
      state.statuses[EDGE_ID] = edgeStatus({ online: false, last_seen: heard, interfaces: { ...INTERFACES_OK, state: "stale", reported_at: heard } });
      await act(() => vi.advanceTimersByTimeAsync(7_000));
      await waitFor(() => expect(reads()).toBeGreaterThan(before), T);
      await waitFor(() => expect(within(screen.getByRole("list", { name: "How current the interface report is" })).getByText("Last report")).toBeInTheDocument(), T);
    } finally {
      vi.useRealTimers();
    }
  });

  it("an edge that never connected is said to be so, and nothing is shown as applied", async () => {
    networkCore();
    renderApp(`/edges/${EDGE_ID}`);
    const versions = await screen.findByRole("list", { name: "Versions core published to this edge" }, T);
    expect(within(versions).queryByText("Applied")).toBeNull();
    expect(within(versions).getAllByText("Offline, not applied yet")).toHaveLength(3);
    expect(screen.getByRole("group", { name: "This edge" })).toHaveTextContent("Connection: Never connected");
    const listeners = screen.getByRole("list", { name: "Listeners on this edge" });
    expect(within(listeners).getByText("Offline, not applied yet")).toBeInTheDocument();
  });

  it("asks the edge to flush its answer cache and shows the request waiting until the edge did it", async () => {
    const user = userEvent.setup();
    let flushed = false;
    const { calls } = networkCore({}, [
      {
        method: "POST",
        path: `/edges/${EDGE_ID}/flush`,
        body: () => {
          flushed = true;
          return { request_id: "r1" };
        },
      },
      { method: "GET", path: `/edges/${EDGE_ID}/status`, body: () => (flushed ? { ...STATUS, requests: [{ kind: "flush_dns", request_id: "r1", requested_at: "2026-11-23T10:00:00Z", pending: true, state: "pending" }] } : STATUS) },
    ]);
    renderApp(`/edges/${EDGE_ID}`);
    await user.click(await screen.findByRole("button", { name: "Flush answer cache" }, T));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === `/edges/${EDGE_ID}/flush`)).toBe(true), T);
    const post = mutations(calls).find((c) => c.path === `/edges/${EDGE_ID}/flush`)!;
    expect(post.body).toEqual({});
    expect(post.headers.get("x-picket-ui")).toBe("1");
    expect(await screen.findByRole("button", { name: "Flush waiting for the edge" }, T)).toBeDisabled();
    // The outcome stays on the page: nothing flashes by in a toast.
    expect(screen.getByText(/^Flush requested\. It shows as waiting until the edge reports it done\./)).toBeInTheDocument();
  });

  it("a flush core refuses says so where it was asked, with core's reason", async () => {
    const user = userEvent.setup();
    networkCore({}, [{ method: "POST", path: `/edges/${EDGE_ID}/flush`, status: 409, body: { error: { code: "conflict", message: "the edge is offline" } } }]);
    renderApp(`/edges/${EDGE_ID}`);
    await user.click(await screen.findByRole("button", { name: "Flush answer cache" }, T));
    const failed = await screen.findByText("The flush was not requested", undefined, T);
    expect(failed.closest("[role=alert]")).toHaveTextContent("the edge is offline");
  });

  it("offers an update only when core says one is next, and says what happens to the offered release otherwise", async () => {
    const user = userEvent.setup();
    const statuses = { [EDGE_ID]: edgeStatus({ release: { version: "0.2.0" }, release_state: releaseState("0.1.0", "0.2.0", "update") }) };
    const { calls } = networkCore({ statuses }, [{ method: "POST", path: `/edges/${EDGE_ID}/update`, body: { request_id: "u1" } }]);
    const { queryClient } = renderApp(`/edges/${EDGE_ID}`);
    expect((await screen.findByText("Offered by core", undefined, T)).nextElementSibling).toHaveTextContent("0.2.0 · waits for Install update");
    await user.click(screen.getByRole("button", { name: "Install update 0.2.0" }));
    await waitFor(() => expect(mutations(calls).map((c) => c.path)).toEqual([`/edges/${EDGE_ID}/update`]), T);
    // An ordinary update is not asked for as a downgrade.
    expect(mutations(calls)[0]!.body).toEqual({});

    // The same release: nothing to install. Updates turned off on the device: no button, and why.
    statuses[EDGE_ID] = edgeStatus({ release: { version: "0.1.0" }, release_state: releaseState("0.1.0", "0.1.0", "none") });
    await act(() => queryClient.invalidateQueries({ queryKey: qk.edges }));
    await waitFor(() => expect(screen.queryByRole("button", { name: /^Install update/ })).toBeNull(), T);
    expect(screen.getByText("Offered by core").nextElementSibling?.textContent).toBe("0.1.0");
    statuses[EDGE_ID] = edgeStatus({ release: { version: "0.2.0" }, release_state: releaseState("0.1.0", "0.2.0", "updates_disabled") });
    await act(() => queryClient.invalidateQueries({ queryKey: qk.edges }));
    await waitFor(() => expect(screen.getByText("Offered by core").nextElementSibling).toHaveTextContent("0.2.0 · not installed: updates are turned off in the edge's own configuration file"), T);
    expect(screen.queryByRole("button", { name: /^(Install update|Downgrade)/ })).toBeNull();
  });

  it("an older release than the edge runs is installed only as a downgrade, after a confirmation that names it (#184)", async () => {
    const user = userEvent.setup();
    const statuses = { [EDGE_ID]: edgeStatus({ release: { version: "0.1.0" }, release_state: releaseState("0.2.0", "0.1.0", "downgrade") }, { name: "Gateway" }) };
    const { calls } = networkCore({ edges: [{ ...EDGE, name: "Gateway" }], statuses }, [updateRoute(statuses)]);
    renderApp(`/edges/${EDGE_ID}`);
    expect((await screen.findByText("Offered by core", undefined, T)).nextElementSibling).toHaveTextContent("0.1.0 · older than the release the edge runs; core never downgrades an edge by itself");
    // No "Install update": the action says what it is.
    expect(screen.queryByRole("button", { name: /^Install update/ })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Downgrade to 0.1.0…" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Downgrade Gateway to 0.1.0?" });
    expect(dialog).toHaveTextContent("This edge runs 0.2.0. Core offers 0.1.0, which is older, so installing it is a downgrade");
    expect(dialog).toHaveTextContent("Core never does this by itself.");
    // Cancel asks for nothing.
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(mutations(calls)).toHaveLength(0);

    await user.click(screen.getByRole("button", { name: "Downgrade to 0.1.0…" }));
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Downgrade to 0.1.0" }));
    await waitFor(() => expect(mutations(calls).map((c) => [c.path, c.body])).toEqual([[`/edges/${EDGE_ID}/update`, { downgrade: true }]]), T);
    expect(await screen.findByText(/^Downgrade requested\. It shows as waiting until the edge reports it installed\./, undefined, T)).toBeInTheDocument();
  });

  it("an update core refuses because the edge turned out to be newer asks for the downgrade instead of failing (409)", async () => {
    const user = userEvent.setup();
    // The page read the status while the edge ran 0.1.0; it reconnected on 0.3.0 since.
    const statuses = { [EDGE_ID]: edgeStatus({ release: { version: "0.2.0" }, release_state: releaseState("0.1.0", "0.2.0", "update") }, { name: "Gateway" }) };
    const { calls } = networkCore({ edges: [{ ...EDGE, name: "Gateway" }], statuses }, [
      updateRoute(statuses, () => {
        statuses[EDGE_ID] = edgeStatus({ release: { version: "0.2.0" }, release_state: releaseState("0.3.0", "0.2.0", "downgrade") }, { name: "Gateway" });
      }),
    ]);
    renderApp(`/edges/${EDGE_ID}`);
    await user.click(await screen.findByRole("button", { name: "Install update 0.2.0" }, T));
    const dialog = await screen.findByRole("alertdialog", { name: "Downgrade Gateway to 0.2.0?" }, T);
    expect(dialog).toHaveTextContent("Core did not request the update: the edge reported a newer release since this page last read it.");
    expect(dialog).toHaveTextContent("This edge runs 0.3.0. Core offers 0.2.0, which is older");
    // What happened stays on the page behind the question, and nothing was requested as a downgrade unasked.
    expect(mutations(calls).map((c) => c.body)).toEqual([{}]);
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    const failed = await screen.findByText("The update was not requested", undefined, T);
    expect(failed.closest("[role=alert]")).toHaveTextContent("installing it is a downgrade. Nothing was requested");
    expect(mutations(calls)).toHaveLength(1);
    // Confirmed, it is asked for as one.
    await user.click(screen.getByRole("button", { name: "Downgrade to 0.2.0…" }));
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Downgrade to 0.2.0" }));
    await waitFor(() => expect(mutations(calls).map((c) => c.body)).toEqual([{}, { downgrade: true }]), T);
  });

  it("another 409 for an update is core's refusal in its own words, with no question", async () => {
    const user = userEvent.setup();
    const statuses = { [EDGE_ID]: edgeStatus({ release: { version: "0.2.0" }, release_state: releaseState("0.1.0", "0.2.0", "update") }) };
    networkCore({ statuses }, [{ method: "POST", path: `/edges/${EDGE_ID}/update`, refuses: true, status: 409, body: { error: { code: "conflict", message: "core has no aarch64 release to offer" } } }]);
    renderApp(`/edges/${EDGE_ID}`);
    await user.click(await screen.findByRole("button", { name: "Install update 0.2.0" }, T));
    const failed = await screen.findByText("The update was not requested", undefined, T);
    expect(failed.closest("[role=alert]")).toHaveTextContent("core has no aarch64 release to offer");
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("opens the old page's tab addresses on the tab that holds their content", async () => {
    networkCore();
    const first = renderApp(`/edges/${EDGE_ID}?tab=system`);
    expect(await screen.findByRole("tab", { name: "Traffic", selected: true }, T)).toBeInTheDocument();
    expect(await screen.findByText("Rejected and refused queries", undefined, T)).toBeInTheDocument();
    // The range is the page's own: the shared bar, limited to what the metric reads take.
    expect(screen.getByRole("button", { name: /^Time range:/ })).toBeInTheDocument();
    first.unmount();
    const second = renderApp(`/edges/${EDGE_ID}?tab=events`);
    expect(await screen.findByRole("tab", { name: "History", selected: true }, T)).toBeInTheDocument();
    second.unmount();
    renderApp(`/edges/${EDGE_ID}?tab=config`);
    expect(await screen.findByRole("tab", { name: "Advanced", selected: true }, T)).toBeInTheDocument();
    expect(await screen.findByText("The configuration core serves it", undefined, T)).toBeInTheDocument();
  });

  it("shows the configuration core serves and why a newer one waits (#177)", async () => {
    const served = {
      id: "a".repeat(64),
      published_at: "2026-11-23T09:52:56Z",
      config: { edge: { id: EDGE_ID } },
      manifest_id: "d".repeat(64),
      manifest: { config: "a".repeat(64), secrets: null, bundles: { "block-common": "b".repeat(64) }, verdict_sets: {}, release: null, requests: {} },
      missing_heads: [],
      missing_secrets: [],
    };
    networkCore({}, [
      {
        method: "GET",
        path: `/edges/${EDGE_ID}/config`,
        body: {
          ...served,
          held: { reason: "over_budget", message: "Bundle block-common doesn't fit the edge's memory budgets, so core keeps serving the configuration it has; other changes to it wait too, while secrets and requests still go out" },
          kept_bundles: [{ bundle: "block-common", kept: "b".repeat(64), wanted: "c".repeat(64) }],
        },
      },
    ]);
    renderApp(`/edges/${EDGE_ID}?tab=advanced`);
    expect(await screen.findByText("A newer configuration does not fit this edge's memory budgets", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/Bundle block-common doesn't fit/)).toBeInTheDocument();
    expect(screen.getByText(/keep this bundle back/)).toHaveTextContent("block-common kept on the version it has");
    expect(screen.getByText(/· published/)).toBeInTheDocument();
    expect(screen.getByText("Manifest")).toBeInTheDocument();
  });

  it("says the edge's first configuration waits while core serves it none (#177)", async () => {
    networkCore({}, [
      {
        method: "GET",
        path: `/edges/${EDGE_ID}/config`,
        body: {
          id: null,
          published_at: null,
          config: null,
          manifest_id: null,
          manifest: null,
          missing_heads: [],
          missing_secrets: [],
          held: { reason: "missing_module", message: "The edge doesn't report lookup module http_json, which synchronous provider lp needs, so core holds the new configuration back" },
          kept_bundles: [],
        },
      },
    ]);
    renderApp(`/edges/${EDGE_ID}?tab=advanced`);
    expect(await screen.findByText("This edge's first configuration needs a lookup module the edge does not have", undefined, T)).toBeInTheDocument();
    expect(screen.queryByText(/A newer configuration/)).not.toBeInTheDocument();
    expect(screen.getByText("Core serves this edge no configuration yet.")).toBeInTheDocument();
  });

  it("draws a limit only where one is known: the unit's memory limits on UniFi, the spool's size from the edge's settings", async () => {
    const lines = (names: string[]) => ({ step_s: 300, series: names.map((name) => ({ name, labels: {}, edge: EDGE_ID, points: [[1763890000, 1], [1763890300, 2]] })) });
    networkCore({}, [{ method: "GET", path: "/metrics", body: (c: Call) => lines((c.query.get("series") ?? "").split(",")) }]);
    renderApp(`/edges/${EDGE_ID}?tab=traffic`);
    await waitFor(() => expect(screen.getAllByRole("list", { name: "Reference values" }).length).toBeGreaterThanOrEqual(3), T);
    const text = screen.getAllByRole("list", { name: "Reference values" }).map((l) => l.textContent).join("\n");
    expect(text).toMatch(/Limit: Memory the unit is stopped at \(MemoryMax\)/);
    expect(text).toMatch(/Limit: Disk space for waiting log records \(this edge's setting\)/);
    expect(text).toMatch(/Limit: The set is full/);
    // Nothing here is called an alert boundary: those come from core.
    expect(text).not.toMatch(/Alert boundary/);
  });

  it("charts host swap split by disk vs. zram alongside zram physical RAM", async () => {
    const now = Math.floor(Date.now() / 1000);
    const pt = (v: number): [number, number][] => [
      [now - 300, v],
      [now, v],
    ];
    networkCore({}, [
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => {
          const asked = (c.query.get("series") ?? "").split(",");
          const series: ChartLine[] = [];
          if (asked.includes("host_swap_used")) {
            series.push({ name: "host_swap_used", labels: { backing: "disk" }, edge: EDGE_ID, points: pt(1_100_000_000) });
            series.push({ name: "host_swap_used", labels: { backing: "zram" }, edge: EDGE_ID, points: pt(0) });
          }
          if (asked.includes("host_swap_size")) {
            series.push({ name: "host_swap_size", labels: { backing: "disk" }, edge: EDGE_ID, points: pt(2_000_000_000) });
            series.push({ name: "host_swap_size", labels: { backing: "zram" }, edge: EDGE_ID, points: pt(1_500_000_000) });
          }
          if (asked.includes("host_zram_mem_used")) {
            series.push({ name: "host_zram_mem_used", labels: {}, edge: EDGE_ID, points: pt(12_288) });
          }
          return { step_s: 300, series };
        },
      },
    ]);
    renderApp(`/edges/${EDGE_ID}?tab=traffic`);
    const heading = await screen.findByRole("heading", { name: "Swap of the machine" }, T);
    const panel = heading.closest("section, [data-slot=card]") as HTMLElement;
    const legend = await within(panel).findByRole("list", { name: "Series" }, T);
    expect(within(legend).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "disk used",
      "zram used",
      "disk size",
      "zram size",
      "zram RAM",
    ]);
  });

  it("History says what happened in words, newest first", async () => {
    const events = [
      { at: "2026-11-23T10:41:10Z", kind: "condition", detail: { kind: "listener_failed", key: "doh-lan", change: "appeared", time: "2026-11-23T10:41:10Z", detail: "port in use" } },
      { at: "2026-11-23T10:45:00Z", kind: "activation_failed", detail: { bundle: "block-common", head: "853ad822f1864f39", stage: "budget", reason: "over the bundle budget" } },
    ];
    const requests = [
      { kind: "flush_dns", request_id: "r1", requested_at: "2026-11-23T10:00:00Z", pending: false, state: "applied" },
      // #154: a flush of a lookup provider detached from the edge before it applied it.
      { kind: "flush_lookups", provider: "q9", request_id: "r2", requested_at: "2026-11-23T10:05:00Z", pending: false, state: "retired", retired_at: "2026-11-23T10:06:00Z", retired_reason: "provider_not_on_edge" },
    ];
    networkCore({ statuses: { [EDGE_ID]: edgeStatus({ events, requests }) } });
    renderApp(`/edges/${EDGE_ID}?tab=history`);
    const list = await screen.findByRole("list", { name: "Events of this edge" }, T);
    const items = within(list).getAllByRole("listitem");
    expect(items[0]).toHaveTextContent("Could not apply a version");
    expect(items[0]).toHaveTextContent('Could not apply bundle block-common, version 853ad822f1864f39, at the step "budget": over the bundle budget.');
    expect(items[1]).toHaveTextContent("Condition opened");
    expect(items[1]).toHaveTextContent("A listener failed (doh-lan). The edge said: port in use");
    const list2 = screen.getByRole("list", { name: "Requests to this edge" });
    expect(within(list2).getByText("Flush the answer cache").closest("li")).toHaveTextContent("Done");
    const retired = within(list2).getByText("q9").closest("li");
    expect(retired).toHaveTextContent("No longer applies");
    expect(retired).toHaveTextContent("The lookup provider no longer runs on this edge.");
  });

  it("resets action outcomes and open downgrade confirmation when navigating between cached edges", async () => {
    const user = userEvent.setup();
    const statuses = {
      [EDGE_ID]: edgeStatus({ release: { version: "0.1.0" }, release_state: releaseState("0.2.0", "0.1.0", "downgrade") }, { name: "Gateway" }),
      "e-b": edgeStatus({ release: { version: "0.1.0" }, release_state: releaseState("0.1.0", "0.1.0", "none") }, { edge: "e-b", name: "Office" }),
    };
    networkCore({ edges: [{ ...EDGE, name: "Gateway" }, EDGE_B], statuses }, [
      { method: "POST", path: `/edges/${EDGE_ID}/flush`, refuses: true, status: 409, body: { error: { code: "conflict", message: "the edge is offline" } } },
    ]);
    const { router } = renderApp(`/edges/${EDGE_ID}`);
    await user.click(await screen.findByRole("button", { name: "Flush answer cache" }, T));
    const failed = await screen.findByText("The flush was not requested", undefined, T);
    expect(failed.closest("[data-slot=outcome]")).toHaveTextContent("the edge is offline");
    await user.click(screen.getByRole("button", { name: "Downgrade to 0.1.0…" }));
    expect(await screen.findByRole("alertdialog", { name: "Downgrade Gateway to 0.1.0?" }, T)).toBeInTheDocument();

    await act(() => router.navigate({ to: "/edges/$edgeId", params: { edgeId: "e-b" } }));
    expect(await screen.findByRole("heading", { level: 1, name: "Edge Office" }, T)).toBeInTheDocument();
    expect(document.querySelector("[data-slot=outcome]")).toBeNull();
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("says so when there is no such edge", async () => {
    networkCore();
    renderApp("/edges/e-gone");
    expect(await screen.findByText(/There is no edge with the id e-gone/, undefined, T)).toBeInTheDocument();
  });
});

describe("an edge's settings", () => {
  it("keep their draft while another tab shows, and say so", async () => {
    const user = userEvent.setup();
    networkCore();
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const name = await screen.findByLabelText(/^Name/, undefined, T);
    await user.clear(name);
    await user.type(name, "gw-renamed");
    await user.click(screen.getByRole("tab", { name: "History" }));
    await waitFor(() => expect(screen.getByRole("tab", { name: "History" })).toHaveAttribute("aria-selected", "true"), T);
    // No "Discard your changes?": another tab of the same edge is not leaving.
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(screen.getByText("Settings has unsaved changes. They are kept while you look at another tab.")).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Settings" }));
    expect(screen.getByLabelText(/^Name/)).toHaveValue("gw-renamed");
    // Leaving the edge does ask.
    await user.click(screen.getAllByRole("link", { name: "Edges" })[0]!);
    expect(await screen.findByRole("alertdialog", { name: "Discard your changes?" }, T)).toBeInTheDocument();
  });

  it("keep their draft when the page's refresh fails", async () => {
    const user = userEvent.setup();
    let failing = false;
    networkCore({}, [{ method: "GET", path: "/edges", body: () => (failing ? reply(503, { error: { code: "busy", message: "temporary failure" } }) : page([EDGE])) }]);
    const { queryClient } = renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const name = await screen.findByLabelText(/^Name/, undefined, T);
    await user.clear(name);
    await user.type(name, "Draft name");
    failing = true;
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: qk.edges, exact: true });
    });
    await waitFor(() => expect(queryClient.getQueryState(qk.edges)?.status).toBe("error"), T);
    expect(screen.queryByTestId("error-state")).toBeNull();
    expect(await screen.findByTestId("refetch-error", undefined, T)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Name/)).toHaveValue("Draft name");
  });

  it("show where each value comes from, what is managed, and only what applies to the platform", async () => {
    const user = userEvent.setup();
    networkCore({ edges: [EDGE, EDGE_B] });
    const first = renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    expect(within(form).getByText("Port-53 redirect check")).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: /Memory/ }));
    // The overlay budget's default is the platform's own.
    expect(within(form).getByText("16 MiB, the default on UniFi gateway.")).toBeInTheDocument();
    const bundle = within(form).getByLabelText(/^Memory for bundles/);
    expect(bundle).toHaveValue("384");
    expect(bundle.closest("[data-slot=field]")?.querySelector("[data-provenance]")).toHaveAttribute("data-provenance", "default");
    await user.clear(bundle);
    await user.type(bundle, "512");
    expect(bundle.closest("[data-slot=field]")?.querySelector("[data-provenance]")).toHaveAttribute("data-provenance", "override");
    expect(within(form).getByText("Default would be 384 MiB.")).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Reset Memory for bundles" }));
    expect(bundle).toHaveValue("384");
    // The log retention follows Settings: shown, with the reason, and not editable here.
    await user.click(within(form).getByRole("button", { name: /Query log delivery/ }));
    const managed = within(form).getByRole("group", { name: "Keep waiting records for" });
    expect(managed).toHaveTextContent("72 hours");
    expect(managed).toHaveTextContent("Follows the query log retention in Settings; it cannot be set per edge.");
    first.unmount();
    renderApp("/edges/e-b?tab=settings");
    const debian = await screen.findByRole("form", { name: "Edge settings" }, T);
    expect(within(debian).queryByText("Port-53 redirect check")).toBeNull();
    await user.click(within(debian).getByRole("button", { name: /Memory/ }));
    expect(within(debian).getByText("4 MiB, the default on Debian.")).toBeInTheDocument();
  });

  it("retains network policies on unrelated edits and prevents moving them to a different site", async () => {
    const user = userEvent.setup();
    const networks = [{ network: "office", redirect: "manage" as const, destination: "monitor" as const }];
    const { calls } = networkCore({ edges: [{ ...EDGE, unifi: { site: "campus-a", networks } }], statuses: { [EDGE_ID]: edgeStatus() } });
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = within(await screen.findByRole("form", { name: "Edge settings" }, T));
    await user.type(form.getByLabelText("Name"), " updated");
    await user.click(form.getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]?.body).toMatchObject({ unifi: { site: "campus-a", networks } });
    await user.type(await screen.findByLabelText("UniFi site ID"), "-other");
    await user.click(screen.getByRole("button", { name: "Save settings" }));
    expect((await screen.findAllByText(/Turn off redirection and destination access/)).length).toBeGreaterThan(0);
    expect(mutations(calls)).toHaveLength(1);
  });

  it("retains gateway protections when editing the name and blocks moving them to another site", async () => {
    const user = userEvent.setup();
    const gateway = { mode: "monitor", protect: [{ net: "192.0.2.7", port: 443, why: "Updates" }] };
    const { calls } = networkCore({ edges: [{ ...EDGE, unifi: { site: "campus-a", gateway } }], statuses: { [EDGE_ID]: edgeStatus() } });
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = within(await screen.findByRole("form", { name: "Edge settings" }, T));
    await user.type(form.getByLabelText("Name"), " updated");
    await user.click(form.getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]?.body).toMatchObject({ unifi: { site: "campus-a", gateway } });
    const site = await screen.findByLabelText("UniFi site ID");
    await user.clear(site);
    await user.type(site, "campus-b");
    await user.click(screen.getByRole("button", { name: "Save settings" }));
    expect((await screen.findAllByText(/Clear gateway destination settings/)).length).toBeGreaterThan(0);
    expect(mutations(calls)).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "Clear gateway settings" }));
    await user.click(screen.getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(2), T);
    expect(mutations(calls)[1]?.body).toMatchObject({ unifi: { site: "campus-b" } });
    expect(mutations(calls)[1]?.body).not.toHaveProperty("unifi.gateway");
  });

  it("accepts the first stable site ID before inventory is available and keeps it on unrelated edits", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } });
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = within(await screen.findByRole("form", { name: "Edge settings" }, T));
    const site = form.getByLabelText("UniFi site ID");
    expect(site).toHaveValue("");
    await user.type(site, "campus-a");
    expect(form.queryByText("Port-53 redirect check")).toBeNull();
    expect(form.queryByText("Networks the destination firewall covers")).toBeNull();
    expect(form.getByRole("link", { name: "Networks" }).getAttribute("href")).toContain("edge=" + EDGE_ID);
    await user.click(form.getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]?.body).toMatchObject({ unifi: { site: "campus-a" } });
    await waitFor(() => expect(screen.getByLabelText("UniFi site ID")).toHaveValue("campus-a"), T);
    await user.type(screen.getByLabelText("Name"), " updated");
    await user.click(screen.getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(2), T);
    expect(mutations(calls)[1]?.body).toMatchObject({ unifi: { site: "campus-a" } });
  });

  it("save what was changed and follow it to the edge", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } });
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    // The interfaces are typed and said to be unchecked: this edge has not reported its own yet.
    await user.type(within(form).getByLabelText(/^Networks the destination firewall covers/), "br0{Enter}");
    expect(within(form).getByText(/has not reported its interfaces yet, so the names are not checked there\./)).toBeInTheDocument();
    // A new network starts in Monitor: nothing is blocked until it is set to Enforce.
    const mode = within(form).getByRole("combobox", { name: "br0" });
    expect(mode).toHaveTextContent("Monitor");
    await user.click(within(form).getByRole("button", { name: /Memory/ }));
    const bundle = within(form).getByLabelText(/^Memory for bundles/);
    await user.clear(bundle);
    await user.type(bundle, "8");
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    expect(await within(form).findByText("A whole number from 16 to 65,536 MiB.", { selector: "p[role=alert]" }, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.clear(bundle);
    await user.type(bundle, "512");
    const delivery = within(form).getByRole("button", { name: /Query log delivery/ });
    await user.click(delivery);
    await user.click(within(form).getByRole("checkbox", { name: /Record request waterfalls/ }));
    await user.click(delivery);
    expect(delivery).toHaveTextContent(/Request waterfalls.*On/);
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    const put = mutations(calls)[0]!;
    expect(`${put.method} ${put.path}`).toBe(`PUT /edges/${EDGE_ID}`);
    // The edge's intent (#71): what it is and covers, and the settings set here only.
    expect(put.body).toEqual({
      name: NAME,
      key: EDGE.key,
      platform: "unifi",
      bundle_budget_mib: 512,
      firewall: { interfaces: [{ name: "br0", mode: "monitor" }] },
      unifi: { redirect: null },
      logging: { query_waterfall: true },
    });
    // What the list adds for display is not sent back.
    expect(put.body).not.toHaveProperty("status");
    expect(put.body).not.toHaveProperty("listeners");
    const chain = await screen.findByRole("region", { name: "These settings' way to the edge" }, T);
    expect(within(chain).getByText("Edge settings saved")).toBeInTheDocument();
  });

  it("put a problem core names on its setting", async () => {
    const user = userEvent.setup();
    networkCore({}, [
      {
        method: "PUT",
        path: `/edges/${EDGE_ID}`,
        status: 422,
        body: { error: { code: "validation", message: "validation failed", issues: [{ severity: "error", entity: "edge", id: EDGE_ID, field: "name", code: "duplicate", message: 'edge "e-b" already has the name "Office"' }] } },
      },
    ]);
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    await user.clear(within(form).getByLabelText(/^Name/));
    await user.type(within(form).getByLabelText(/^Name/), "Office");
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    expect(await within(form).findByText('edge "e-b" already has the name "Office"', { selector: "p[role=alert]" }, T)).toBeInTheDocument();
    expect(within(form).getByLabelText(/^Name/)).toHaveValue("Office");
    // Nothing is followed: nothing was saved.
    expect(screen.queryByRole("region", { name: "These settings' way to the edge" })).toBeNull();
  });

  it("take the platform's budget from core's view, not from this page's own numbers (#71)", async () => {
    const user = userEvent.setup();
    // Core says this edge's platform gives 24 MiB.
    const view = edgeView(EDGE);
    const served = { ...view, inherited: { ...(view.inherited as object), overlay_budget_mib: 24 } };
    networkCore({ statuses: { [EDGE_ID]: edgeStatus() } }, [{ method: "GET", path: `/edges/${EDGE_ID}/resolved`, body: served }]);
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    await user.click(within(form).getByRole("button", { name: /^Memory/ }));
    const budget = within(form).getByLabelText(/^Memory for recent changes/);
    expect(budget).toHaveAttribute("placeholder", "24");
    expect(budget.closest("[data-slot=field]")).toHaveTextContent("24 MiB, the default");
    await user.type(budget, "8");
    expect(budget.closest("[data-slot=field]")).toHaveTextContent("24 MiB");
  });

  it("say on one snapshot what the memory and the log retention are: inherited, set to the platform's, set here (#71)", async () => {
    const user = userEvent.setup();
    // Core's view: the platform gives 24 MiB, the overlay budget is set here to null (the
    // platform's), and core keeps query logs 48 hours. The list's read of the edge is older (72).
    const view = edgeView(EDGE);
    const served = {
      ...view,
      stored: { ...view.stored, overlay_budget_mib: null, bundle_budget_mib: 512 },
      inherited: { ...(view.inherited as object), overlay_budget_mib: 24 },
      effective: { ...view.effective, overlay_budget_mib: null, bundle_budget_mib: 512, logging: { ...(view.effective.logging as object), retention_h: 48 } },
    };
    networkCore({ statuses: { [EDGE_ID]: edgeStatus() } }, [{ method: "GET", path: `/edges/${EDGE_ID}/resolved`, body: served }]);
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    // Collapsed: what is set here, in words; the null budget is the platform's, not "no limit".
    const memory = within(form).getByRole("button", { name: /^Memory/ });
    expect(memory).toHaveTextContent("Memory for recent changes 24 MiB, the default on UniFi gateway");
    expect(memory).toHaveTextContent("Memory for bundles 512 MiB");
    expect(memory).not.toHaveTextContent("no limit");
    await user.click(memory);
    const budget = within(form).getByLabelText(/^Memory for recent changes/);
    const field = budget.closest("[data-slot=field]") as HTMLElement;
    expect(field.querySelector("[data-provenance]")).toHaveTextContent("Set here");
    expect(field).toHaveTextContent("24 MiB, the default");
    expect(within(form).getByLabelText(/^Memory planned for lookup verdicts/).closest("[data-slot=field]")?.querySelector("[data-provenance]")).toHaveTextContent("Default");
    await user.click(within(form).getByRole("button", { name: /^Query log delivery/ }));
    expect(form).toHaveTextContent("48 hours");
    expect(form).not.toHaveTextContent("72 hours");
    // Only the value core runs with: not the settings' retention, which may be read at another time.
    expect(form).not.toHaveTextContent("3d");
  });

  it("say in a closed section what is set here, a value pinned at what it would inherit apart from one changed (#71)", async () => {
    const user = userEvent.setup();
    // Set here: the bundle budget at its default 384, request waterfalls explicitly off, and the
    // answer cache at 32 MiB. The rest inherits.
    const view = edgeView(EDGE);
    const stored = { ...view.stored, bundle_budget_mib: 384, cache: { size_mib: 32 }, logging: { ...(view.stored.logging as object), query_waterfall: false } };
    networkCore({ statuses: { [EDGE_ID]: edgeStatus() } }, [{ method: "GET", path: `/edges/${EDGE_ID}/resolved`, body: { ...view, stored, effective: { ...view.effective, cache: { ...(view.effective.cache as object), size_mib: 32 } } } }]);
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    const memory = within(form).getByRole("button", { name: /^Memory/ });
    expect(memory).toHaveTextContent("Set here: Memory for bundles 384 MiB, the same as it would inherit");
    expect(memory).not.toHaveTextContent("Memory planned for lookup verdicts");
    const cache = within(form).getByRole("button", { name: /^Answer cache/ });
    expect(cache).toHaveTextContent("Set here: Answer cache size 32 MiB");
    expect(cache).not.toHaveTextContent("the same as it would inherit");
    const delivery = within(form).getByRole("button", { name: /^Query log delivery/ });
    expect(delivery).toHaveTextContent("Request waterfalls Off, the same as it would inherit");
    // Nothing set here: says so.
    expect(within(form).getByRole("button", { name: /^Limits per device/ })).toHaveTextContent("Nothing here is set on this object: everything is inherited.");
    // Pinning a value at what it inherits, here, is set here too.
    await user.click(within(form).getByRole("button", { name: /^Limits per device/ }));
    const qps = within(form).getByLabelText(/^Queries a second per device/);
    await user.clear(qps);
    await user.type(qps, "100");
    await user.click(within(form).getByRole("button", { name: /^Limits per device/, expanded: true }));
    expect(within(form).getByRole("button", { name: /^Limits per device/ })).toHaveTextContent("Queries a second per device 100 queries a second, the same as it would inherit");
  });

  it("ask again when the other side's overlay budget goes from left out to null while the question is open (#71)", async () => {
    const user = userEvent.setup();
    // What the page starts from: the budget set here to 16.
    const base = edgeView(EDGE);
    let stored: Record<string, unknown> = { ...base.stored, overlay_budget_mib: 16 };
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } }, [
      { method: "GET", path: `/edges/${EDGE_ID}/resolved`, body: () => ({ ...base, stored, effective: { ...base.effective, overlay_budget_mib: stored.overlay_budget_mib ?? 16 } }) },
    ]);
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    await user.click(within(form).getByRole("button", { name: /^Memory/ }));
    const budget = within(form).getByLabelText(/^Memory for recent changes/);
    await user.clear(budget);
    await user.type(budget, "8");
    // Elsewhere, the budget is reset: left out.
    stored = Object.fromEntries(Object.entries(stored).filter(([k]) => k !== "overlay_budget_mib"));
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    await user.click(await within(form).findByRole("button", { name: "Save mine over it" }, T));
    const first = await screen.findByRole("alertdialog", { name: "Saving yours replaces a change made elsewhere" }, T);
    // While it is open, the other side sets it to null: a different change, asked about again.
    stored = { ...stored, overlay_budget_mib: null };
    await user.click(within(first).getByRole("button", { name: "Save mine over it" }));
    const again = await screen.findByRole("alertdialog", { name: "Saving yours replaces a change made elsewhere" }, T);
    expect(mutations(calls)).toHaveLength(0);
    await user.click(within(again).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ overlay_budget_mib: 8 });
  });

  it("take the platform and its UniFi redirect check from one side when both sides changed one of them (#71)", () => {
    const base = { name: "e", platform: "unifi", unifi: { redirect: false } };
    // Mine moves the edge to Debian; elsewhere the redirect check was turned on.
    const mine = { name: "e", platform: "debian" };
    const theirs = { name: "e", platform: "unifi", unifi: { redirect: true } };
    expect(overlapsOf(base, mine, theirs, EDGE_LAYERS)).toEqual(["platform", "unifi"]);
    expect(mergeIntents(base, mine, theirs, EDGE_LAYERS)).toEqual({ name: "e", platform: "debian" });
    // Only one side changed the pair: nothing to ask, that side's is taken.
    expect(overlapsOf(base, { ...base, name: "f" }, theirs, EDGE_LAYERS)).toEqual([]);
    expect(mergeIntents(base, { ...base, name: "f" }, theirs, EDGE_LAYERS)).toEqual({ name: "f", platform: "unifi", unifi: { redirect: true } });
    // One side drops the last firewall interface, the other turns the redirect on: asked about,
    // and saving mine takes the firewall and the redirect from mine, never one from each.
    // Both edits are valid on their own: the redirect starts off (null) with one firewall interface.
    const fw = { name: "e", platform: "unifi", firewall: { interfaces: [{ name: "br0", mode: "enforce" }] }, unifi: { redirect: null } };
    const dropped = { ...fw, firewall: { interfaces: [] } };
    const redirected = { ...fw, unifi: { redirect: { interfaces: ["br0"] } } };
    // Either side saving over the other is asked about, and keeps its own firewall and redirect.
    expect(overlapsOf(fw, dropped, redirected, EDGE_LAYERS)).toEqual(["firewall.interfaces", "unifi"]);
    expect(mergeIntents(fw, dropped, redirected, EDGE_LAYERS)).toEqual(dropped);
    expect(overlapsOf(fw, redirected, dropped, EDGE_LAYERS)).toEqual(["firewall.interfaces", "unifi"]);
    expect(mergeIntents(fw, redirected, dropped, EDGE_LAYERS)).toEqual(redirected);
    // Firewall lists a stored intent leaves out are the empty lists a save sends: a rename
    // elsewhere does not make a firewall change here an overlap.
    const sent = { name: "e", platform: "unifi", firewall: { interfaces: [] } };
    const acked = { ...sent, firewall: { ...sent.firewall, ack_wait_ms: 500 } };
    const renamed = withFirewallInterfaces({ name: "f", platform: "unifi" });
    expect(overlapsOf(sent, acked, renamed, EDGE_LAYERS)).toEqual([]);
    expect(mergeIntents(sent, acked, renamed, EDGE_LAYERS)).toEqual({ ...acked, name: "f" });
    // An edge stored without `unifi`: the form's `redirect: null` is not a change elsewhere.
    const stored = { name: "e", platform: "unifi" };
    const def = (x: object) => x as EdgeDef;
    const [ancestorU, mineU] = withoutUnchangedUnifi(def({ ...sent, unifi: { redirect: null } }), def({ ...acked, unifi: { redirect: null } }), stored);
    expect(overlapsOf(ancestorU, mineU, renamed, EDGE_LAYERS)).toEqual([]);
    expect(mergeIntents(ancestorU, mineU, renamed, EDGE_LAYERS)).not.toHaveProperty("unifi");
    // Turned on in the draft, it is the draft's change.
    const [, on] = withoutUnchangedUnifi(def({ ...sent, unifi: { redirect: null } }), def({ ...acked, unifi: { redirect: { interfaces: ["br0"] } } }), stored);
    expect(on.unifi).toEqual({ redirect: { interfaces: ["br0"] } });
  });

  /** Core's view of the edge with a revision that moves on every write, and a PUT refused on an older one, as core refuses it (#71). */
  const revisedCore = () => {
    const base = edgeView(EDGE);
    const st = { stored: { ...base.stored } as Record<string, unknown>, revision: 0, landing: null as null | (() => void) };
    const view = () => ({ ...base, stored: st.stored, revision: `r${st.revision}`, effective: { ...base.effective, overlay_budget_mib: st.stored.overlay_budget_mib ?? 16, auto_update: st.stored.auto_update ?? base.effective.auto_update } });
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } }, [
      { method: "GET", path: `/edges/${EDGE_ID}/resolved`, body: view },
      {
        method: "PUT",
        path: `/edges/${EDGE_ID}`,
        body: (c: Call) => {
          const land = st.landing;
          st.landing = null;
          land?.();
          if (c.query.get("base_revision") !== `r${st.revision}`) return reply(409, { error: { code: "intent_changed", message: "this edge changed since its settings were read" } });
          st.stored = c.body as Record<string, unknown>;
          st.revision += 1;
          return { id: EDGE_ID, entity: { ...EDGE, ...st.stored }, warnings: [] };
        },
      },
    ]);
    const elsewhere = (change: (s: Record<string, unknown>) => Record<string, unknown>) => {
      st.stored = change(st.stored);
      st.revision += 1;
    };
    return { calls, st, elsewhere };
  };

  it("do not write over a change that lands between the read a save composes from and its write (#71)", async () => {
    const user = userEvent.setup();
    const { calls, st, elsewhere } = revisedCore();
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    await user.clear(within(form).getByLabelText(/^Name/));
    await user.type(within(form).getByLabelText(/^Name/), "Mine");
    st.landing = () => elsewhere((s) => ({ ...s, overlay_budget_mib: 12 }));
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    expect(await within(form).findByText("Not saved: this was changed elsewhere after you opened it.", undefined, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(1);
    expect(mutations(calls)[0]!.query.get("base_revision")).toBe("r0");
    expect(st.stored).toMatchObject({ overlay_budget_mib: 12 });
    expect(st.stored).not.toMatchObject({ name: "Mine" });
  });

  it("compose again on what core has when a write lands under a save of mine over it (#71)", async () => {
    const user = userEvent.setup();
    const { calls, st, elsewhere } = revisedCore();
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    await user.clear(within(form).getByLabelText(/^Name/));
    await user.type(within(form).getByLabelText(/^Name/), "Mine");
    elsewhere((s) => ({ ...s, overlay_budget_mib: 12 }));
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    st.landing = () => elsewhere((s) => ({ ...s, auto_update: false }));
    await user.click(await within(form).findByRole("button", { name: "Save mine over it" }, T));
    await waitFor(() => expect(mutations(calls)).toHaveLength(2), T);
    expect(st.stored).toMatchObject({ name: "Mine", overlay_budget_mib: 12, auto_update: false });
  });

  it("leave nothing waiting when the page goes while the question is open (#71)", async () => {
    const user = userEvent.setup();
    const base = edgeView(EDGE);
    let stored: Record<string, unknown> = { ...base.stored };
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } }, [{ method: "GET", path: `/edges/${EDGE_ID}/resolved`, body: () => ({ ...base, stored, effective: { ...base.effective, overlay_budget_mib: stored.overlay_budget_mib ?? 16 } }) }]);
    const first = renderApp(`/edges/${EDGE_ID}?tab=settings`);
    let form = await screen.findByRole("form", { name: "Edge settings" }, T);
    await user.click(within(form).getByRole("button", { name: /^Memory/ }));
    await user.type(within(form).getByLabelText(/^Memory for recent changes/), "8");
    stored = { ...stored, overlay_budget_mib: 12 };
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    await user.click(await within(form).findByRole("button", { name: "Save mine over it" }, T));
    await screen.findByRole("alertdialog", undefined, T);
    first.unmount();
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    form = await screen.findByRole("form", { name: "Edge settings" }, T);
    await user.clear(within(form).getByLabelText(/^Name/));
    await user.type(within(form).getByLabelText(/^Name/), "Renamed");
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ name: "Renamed", overlay_budget_mib: 12 });
  });

  it("take their values from one read of core's view, not from an older read of the edges (#71)", async () => {
    const user = userEvent.setup();
    // Core's view: the cache set here to 32 MiB; the edges' list read is older (8 MiB).
    const newer = { ...EDGE, cache: { ...(EDGE.cache as object), size_mib: 32 } };
    const { calls } = networkCore({ edges: [newer], statuses: { [EDGE_ID]: edgeStatus() } }, [{ method: "GET", path: "/edges", body: page([EDGE]) }, { method: "GET", path: `/edges/${EDGE_ID}`, body: EDGE }]);
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    await user.clear(within(form).getByLabelText(/^Name/));
    await user.type(within(form).getByLabelText(/^Name/), "Renamed");
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ name: "Renamed", cache: { size_mib: 32 } });
  });

  it("keep an overlay budget set here to the platform's (null) through a rename (#71)", async () => {
    const user = userEvent.setup();
    const view = edgeView(EDGE);
    // Core runs it with the platform's number; the intent keeps null.
    const served = { ...view, stored: { ...view.stored, overlay_budget_mib: null }, effective: { ...view.effective, overlay_budget_mib: 16 } };
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } }, [{ method: "GET", path: `/edges/${EDGE_ID}/resolved`, body: served }]);
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    await user.clear(within(form).getByLabelText(/^Name/));
    await user.type(within(form).getByLabelText(/^Name/), "Renamed");
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ name: "Renamed", overlay_budget_mib: null });
  });

  it("are not written over a change made elsewhere: a save asks first, whether or not the page has read the change", async () => {
    const user = userEvent.setup();
    const { calls, state } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } });
    const { queryClient } = renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    await user.clear(within(form).getByLabelText(/^Name/));
    await user.type(within(form).getByLabelText(/^Name/), "Mine");
    // Elsewhere the edge's updates are turned off; the page has not read that yet.
    state.edges = state.edges.map((e) => ({ ...e, auto_update: false }));
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    expect(await within(form).findByText("Not saved: this was changed elsewhere after you opened it.", undefined, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    expect(screen.queryByRole("region", { name: "These settings' way to the edge" })).toBeNull();
    // The refused save is followed by a read of the edge; a save is still checked against what
    // the draft started from, so it asks again rather than passing against the latest read.
    await waitFor(() => expect(queryClient.getQueryData<EdgeView[]>(qk.edges)?.[0]?.auto_update).toBe(false), T);
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    // The save reads core's view of the edge again in its turn (#71).
    await waitFor(() => expect(calls.filter((c) => c.method === "GET" && c.path === `/edges/${EDGE_ID}/resolved`).length).toBeGreaterThanOrEqual(3), T);
    expect(mutations(calls)).toHaveLength(0);
    expect(within(form).getByText("Not saved: this was changed elsewhere after you opened it.")).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: `/edges/${EDGE_ID}`, body: { name: "Mine" } });
    await waitFor(() => expect(form.querySelector("[data-slot=form-conflict]")).toBeNull(), T);
  });

  it("are saved without a question when only the edge's status or listeners changed meanwhile", async () => {
    const user = userEvent.setup();
    const { calls, state } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } });
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    await user.clear(within(form).getByLabelText(/^Name/));
    await user.type(within(form).getByLabelText(/^Name/), "Mine");
    // The edge reported in and a listener was assigned to it: neither is a setting of the edge.
    state.edges = state.edges.map((e) => ({ ...e, status: { ...(e.status as object), last_seen: "2026-11-23T11:00:00Z", online: true } }));
    state.listeners = [...state.listeners, { ...LISTENER, id: "lan-dns", proto: "dns", bind: "192.168.1.1:53", tls: null, api: false, edges: [EDGE_ID] }];
    await user.click(within(form).getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ name: "Mine" });
    expect(form.querySelector("[data-slot=form-conflict]")).toBeNull();
  });

  it("can still be deleted while core can't read what the edge sets (#71)", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({}, [{ method: "GET", path: `/edges/${EDGE_ID}/resolved`, body: () => reply(409, { error: { code: "intent_unreadable", message: "this edge's stored intent can't be read" } }) }]);
    const { router } = renderApp(`/edges/${EDGE_ID}?tab=settings`);
    await user.click(await screen.findByRole("button", { name: "Delete edge" }, T));
    const dialog = await screen.findByRole("alertdialog", { name: `Delete the edge ${NAME}?` }, T);
    expect(await within(dialog).findByRole("list", { name: "Affected objects" }, T)).toHaveTextContent("DoH LAN");
    await user.click(within(dialog).getByRole("button", { name: "Delete edge" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/edges"), T);
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual([`DELETE /edges/${EDGE_ID}`]);
  });

  it("deleting says which listeners lose the edge, then deletes it", async () => {
    const user = userEvent.setup();
    const both = { ...LISTENER, id: "lan-dns", name: "LAN DNS", proto: "dns", bind: "192.168.1.1:53", tls: null, api: false, edges: [EDGE_ID, "e-b"] };
    const unifi = { site: "campus", networks: [{ network: "lab", redirect: "manage" as const }] };
    const { calls, state } = networkCore({ edges: [{ ...EDGE, unifi }, EDGE_B], listeners: [LISTENER, both] });
    const { router, queryClient } = renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    await user.click(within(form).getByRole("button", { name: "Delete edge" }));
    const dialog = await screen.findByRole("alertdialog", { name: `Delete the edge ${NAME}?` }, T);
    expect(dialog).toHaveTextContent("Managed redirects can still send DNS to this edge");
    expect(dialog).toHaveTextContent("Core forgets its key, so the machine can no longer connect");
    const affected = await within(dialog).findByRole("list", { name: "Affected objects" }, T);
    expect(within(affected).getByRole("link", { name: "DoH LAN" }).closest("li")).toHaveTextContent("no edge runs it afterwards");
    expect(within(affected).getByRole("link", { name: "LAN DNS" }).closest("li")).toHaveTextContent("stays on its other edges");
    await user.click(within(dialog).getByRole("button", { name: "Delete edge" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/edges"), T);
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual([`DELETE /edges/${EDGE_ID}`]);
    expect(state.listeners.find((l) => l.id === "doh-lan")?.edges).toEqual([]);
    // Core took the edge out of its listeners in the same change: the listeners the page holds
    // are read again, so none is shown still running on an edge that no longer exists.
    await waitFor(
      () => expect((queryClient.getQueryData<ListenerDef[]>(qk.config("listeners")) ?? []).map((l) => [l.id, l.edges])).toEqual([["doh-lan", []], ["lan-dns", ["e-b"]]]),
      T,
    );
  });

  it("warn when the lookup providers checked before answering may take more than the memory planned for them", async () => {
    const user = userEvent.setup();
    networkCore({}, [
      { method: "GET", path: "/profiles", body: page([{ id: "default", name: "Default", lookup_providers: [{ provider: "q9", timing: "before_answer" }] }]) },
      { method: "GET", path: "/lookup-providers", body: page([{ id: "q9", name: "Quad9", cache: { max_mib: 64 } }]) },
    ]);
    renderApp(`/edges/${EDGE_ID}?tab=settings`);
    const form = await screen.findByRole("form", { name: "Edge settings" }, T);
    // Said on the closed section too, so it is seen without opening it.
    expect(await within(form).findByText("Lookup providers checked before answering may take 64 MiB, above the 16 MiB planned here.", undefined, T)).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: /Memory/ }));
    expect(within(form).getByText(/They are allowed 64 MiB in total now\./)).toBeInTheDocument();
  });
});

describe("the configuration named by the captured status", () => {
  it("is the one the helpers call CONFIG", () => {
    expect((STATUS.named as { kind: string; id: string }[]).find((n) => n.kind === "config")?.id).toBe(CONFIG);
  });
});
