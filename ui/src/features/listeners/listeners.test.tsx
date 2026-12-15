// Listeners (DESIGN §11 area 4, journey 8): a listener's form says, for each edge chosen, what is
// known about whether that edge can open it, and what could not be checked; after the save each
// edge's own report is shown: opened, failed with the edge's reason, refused, or not reported.
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mutations } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { checkSchema } from "@/test/contract";
import doc from "@/api/openapi.json";
import { invalidateConfig } from "@/api/queries";
import { clearFollows } from "@/features/rollout/follow";
import type { EdgeStatusView, EdgeView, ListenerDef, ListenerEdgeFit } from "@/api/types";
import { hasInventory, inventoryOf, isInterfaceName, linkWords } from "@/features/network/inventory";
import { inventoryNote, reportWords } from "@/features/network/interface-picker";
import { EDGE, EDGE_B, EDGE_ID, LISTENER, edgeStatus, listenerFit, networkCore } from "@/features/network/testing";
import { rangeText, wholeNumber } from "@/features/network/unit-input";
import { bindPermitted, checkDraftOnEdge, fitLine, inventoryNeeds, listenerFailure, listenerOnEdge, permittedBinds, savedFit, type CoreFit } from "./checks";
import { bindOf } from "./listener-page";
import { certificateText } from "./listeners-page";

const T = { timeout: 8000 };
afterEach(() => {
  clearFollows();
  vi.useRealTimers();
});

/** An edge's interface report as core serves it (`EdgeStatusView.interfaces`): one bridge with the LAN's addresses. */
const INTERFACES = {
  state: "ok",
  reported_at: "2026-11-23T10:41:30Z",
  since: "2026-11-23T10:00:00Z",
  truncated: false,
  items: [{ name: "br0", index: 3, up: true, carrier: true, kind: "bridge", mac: "02:00:00:00:00:01", addresses: ["192.168.1.1/24", "fd00::1/64"] }],
};
/** Core's check of a draft on an edge with this status, as the page gets it. */
const fitOn = (d: { bind: string; interfaces: string[] }, status: EdgeStatusView | undefined, taken?: string): CoreFit => ({
  state: "read",
  fit: { edge: EDGE_ID, name: "gw", ...listenerFit(d, status, taken) } as ListenerEdgeFit,
});
const edge = EDGE as unknown as EdgeView;
const listener = LISTENER as unknown as ListenerDef;
const draft = { bind: "192.168.1.1:53", edges: [EDGE_ID], interfaces: [] };
const FAILED = { kind: "listener_failed", key: "doh-lan", since: "2026-11-23T10:41:10Z", detail: "bind 192.168.1.1:443: Address already in use (os error 98)" };

describe("what is known about a draft listener on an edge", () => {
  it("compares the address with what the edge permits as exact text, and offers the edge's own addresses", () => {
    expect(permittedBinds(edgeStatus({}, { binds: null }))).toBeNull();
    expect(bindPermitted(edgeStatus({}, { binds: ["*"] }), "10.0.0.1:53")).toBe(true);
    // The same address written another way is not the same text: the edge refuses it.
    expect(bindPermitted(edgeStatus({}, { binds: ["[::]:53"] }), "[0:0:0:0:0:0:0:0]:53")).toBe(false);
    expect(bindPermitted(edgeStatus({}, { binds: null }), "10.0.0.1:53")).toBeNull();
    const some = edgeStatus({}, { binds: ["192.168.1.1:5353", "[::]:53"] });
    const c = checkDraftOnEdge(draft, edge, some, fitOn(draft, some), []);
    expect(c.state).toBe("problem");
    expect(c.permits).toEqual(["192.168.1.1:5353", "[::]:53"]);
    expect(c.lines.find((l) => l.code === "bind_not_permitted")?.text).toBe("Its own configuration permits only 192.168.1.1:5353, [::]:53, so it would not open 192.168.1.1:53. The match is exact.");
    // The edge's own list says it before core's answer is in, matched the same way.
    expect(checkDraftOnEdge(draft, edge, some, { state: "checking" }, []).lines.map((l) => l.code)).toEqual(["bind_not_permitted", "inventory_unknown"]);
    const empty = edgeStatus({}, { binds: [] });
    const none = checkDraftOnEdge(draft, edge, empty, fitOn(draft, empty), []);
    expect(none.lines.find((l) => l.code === "bind_not_permitted")?.text).toMatch(/permits no listener address/);
  });

  it("never calls a permitted address working: what core could not check against the edge's interfaces stays not known, with why", () => {
    const named = { ...draft, interfaces: ["br0"] };
    const why = (status: EdgeStatusView | undefined) => checkDraftOnEdge(named, edge, status, fitOn(named, status), []);
    // The edge has reported no interfaces yet.
    const never = why(edgeStatus());
    expect(never.lines.map((l) => l.code)).toEqual(["permits", "inventory_unknown"]);
    expect(never.state).toBe("unknown");
    expect(never.lines[1]!.text).toBe("Not known whether the address 192.168.1.1 and the interfaces exist on it: it has not reported its interfaces yet.");
    // It cannot list them; it is offline, so its last report may not hold; its report is cut short.
    expect(why(edgeStatus({ interfaces: { ...INTERFACES, state: "unavailable", items: [] } })).lines[1]!.text).toMatch(/: this edge cannot list its interfaces\.$/);
    expect(why(edgeStatus({ online: false, interfaces: { ...INTERFACES, state: "stale" } })).lines[1]!.text).toMatch(/: it is offline, and its last report of interfaces may no longer hold\.$/);
    // A stale report of an edge core still counts online (core restarted and has not heard from it) is not called offline.
    expect(why(edgeStatus({ interfaces: { ...INTERFACES, state: "stale" } })).lines[1]!.text).toMatch(/: core has not heard from it recently, and its last report of interfaces may no longer hold\.$/);
    const cut = why(edgeStatus({ interfaces: { ...INTERFACES, truncated: true, items: [] } }));
    expect(cut.state).toBe("unknown");
    expect(cut.lines[1]!.text).toMatch(/: its report of interfaces is cut short, and what the listener names is not in the part core has\.$/);
    // An edge that has not connected has said nothing at all.
    const silent = checkDraftOnEdge(draft, edge, undefined, fitOn(draft, undefined), []);
    expect(silent.lines.map((l) => l.code)).toEqual(["permits_unknown", "inventory_unknown", "offline"]);
    expect(silent.state).toBe("unknown");
    // While core has not answered, or could not, the page says that and nothing of its own.
    expect(checkDraftOnEdge(named, edge, edgeStatus({ interfaces: INTERFACES }), { state: "checking" }, []).lines[1]!.text).toMatch(/: core is checking it against what the edge reports\.$/);
    const failed = checkDraftOnEdge(named, edge, edgeStatus({ interfaces: INTERFACES }), { state: "failed", reason: "HTTP 500" }, []);
    expect(failed.state).toBe("unknown");
    expect(failed.lines[1]!.text).toMatch(/: core could not check it \(HTTP 500\)\.$/);
  });

  it("says which interface or address core found the edge to lack, and 'nothing in the way' only for a current report that holds them (A-13)", () => {
    const reporting = edgeStatus({ interfaces: INTERFACES });
    const fine = { ...draft, interfaces: ["br0"] };
    const ok = checkDraftOnEdge(fine, edge, reporting, fitOn(fine, reporting), []);
    expect(ok.state).toBe("ok");
    expect(ok.lines.map((l) => l.text)).toEqual(["Its own configuration permits any address.", "The address and interfaces are among those it reports now."]);
    const wrong = { ...draft, bind: "10.9.9.9:53", interfaces: ["br7"] };
    const bad = checkDraftOnEdge(wrong, edge, reporting, fitOn(wrong, reporting), []);
    expect(bad.state).toBe("problem");
    expect(bad.lines.filter((l) => l.tone === "problem").map((l) => l.text)).toEqual([
      "It reports no interface named br7, so the listener would accept nothing from it.",
      "None of its interfaces has the address 10.9.9.9, so it could not open the listener there.",
    ]);
  });

  it("reads an edge's interfaces as core serves them, for the pickers, and says why names are not checked where there is no list", () => {
    // A status without the field, or with one in another shape, is not read as a report.
    expect(inventoryOf({ ...edgeStatus(), interfaces: undefined } as unknown as EdgeStatusView)).toEqual({ state: "unread" });
    expect(inventoryOf(undefined)).toEqual({ state: "unread" });
    // The captured edge never connected.
    expect(inventoryOf(edgeStatus())).toEqual({ state: "never" });
    const read = inventoryOf(edgeStatus({ interfaces: { ...INTERFACES, truncated: true } }));
    expect(read).toMatchObject({ state: "ok", truncated: true, reportedAt: "2026-11-23T10:41:30Z" });
    expect(hasInventory(read) && read.items.map((i) => [i.name, i.addresses])).toEqual([["br0", ["192.168.1.1/24", "fd00::1/64"]]]);
    expect(inventoryOf(edgeStatus({ interfaces: { state: "never", items: [], truncated: false } }))).toEqual({ state: "never" });
    expect(inventoryOf(edgeStatus({ interfaces: { state: "unavailable", items: [], truncated: false } }))).toMatchObject({ state: "unavailable", items: [] });
    // Core keeps an edge's last read when it cannot read again: kept, but never offered or checked against.
    const kept = inventoryOf(edgeStatus({ interfaces: { ...INTERFACES, state: "unavailable" } }));
    expect(kept).toMatchObject({ state: "unavailable", items: [{ name: "br0" }] });
    expect(hasInventory(kept)).toBe(false);
    // An offline edge whose last report lists nothing is that, not "cannot list".
    expect(inventoryOf(edgeStatus({ online: false, interfaces: { ...INTERFACES, state: "stale", items: [] } }))).toMatchObject({ state: "stale", items: [] });
    expect(inventoryNote([{ edge: EDGE_ID, name: "gw", inventory: { state: "never" } }])).toBe("gw has not reported its interfaces yet, so the names are not checked there.");
    expect(inventoryNote([{ edge: EDGE_ID, name: "gw", inventory: { state: "unavailable" } }])).toBe("gw cannot list its interfaces, so the names are not checked there. Write each name as the edge's system shows it, for example br0.");
    expect(inventoryNote([{ edge: EDGE_ID, name: "gw", inventory: read }])).toBeNull();
  });

  it("reads each interface's link and when the report was made, and calls an offline edge's report its last (#7)", () => {
    const read = inventoryOf(edgeStatus({ interfaces: { ...INTERFACES, items: [...INTERFACES.items, { name: "eth9", index: 9, up: true, carrier: false, kind: "ethernet", mac: null, addresses: [] }, { name: "wg0", index: 10, up: false, carrier: false, kind: "wireguard", mac: null, addresses: [] }] } }));
    expect(read).toMatchObject({ state: "ok", reportedAt: "2026-11-23T10:41:30Z", since: "2026-11-23T10:00:00Z" });
    expect(hasInventory(read) && read.items.map((i) => linkWords(i).word)).toEqual(["Up", "Up, no carrier", "Down"]);
    expect(linkWords({ up: null, carrier: null }).word).toBe("State not reported");
    const now = Date.parse("2026-11-23T10:42:00Z");
    const current = reportWords({ edge: EDGE_ID, name: "gw", inventory: read }, now);
    expect(current?.tone).toBe("neutral");
    expect(current?.text).toMatch(/^gw reports these now \(last heard from 30 s ago\), unchanged since .+\.$/);
    const stale = inventoryOf(edgeStatus({ online: false, interfaces: { ...INTERFACES, state: "stale" } }));
    expect(reportWords({ edge: EDGE_ID, name: "gw", inventory: stale, online: false }, Date.parse("2026-11-23T13:41:30Z"))).toEqual({ tone: "attention", text: "gw is offline: this is its last report, from 3.0 h ago, and it may no longer hold." });
    // "Offline" only where the edge's status says so.
    expect(reportWords({ edge: EDGE_ID, name: "gw", inventory: stale, online: true }, Date.parse("2026-11-23T13:41:30Z"))?.text).toBe("Core has not heard from gw recently: this is its last report, from 3.0 h ago, and it may no longer hold.");
    expect(reportWords({ edge: EDGE_ID, name: "gw", inventory: { ...stale, items: [] } as typeof stale, online: false }, Date.parse("2026-11-23T13:41:30Z"))?.text).toMatch(/, and it lists no interfaces\.$/);
    expect(reportWords({ edge: EDGE_ID, name: "gw", inventory: { state: "never" } })).toBeNull();
  });

  it("says what core's check of a saved listener found on an edge, only where the listener needs the report (#7)", () => {
    const named = { ...listener, bind: "[::]:53", interfaces: ["br0", "br7"] };
    const fit = (state: string, inventory: string, problems: { code: string; detail: string }[] = []) => edgeStatus({ listeners: [{ id: listener.id, bind: named.bind, allowed: true, fit: { state, inventory, problems } }] });
    // Core found a name the edge does not have.
    const missing = savedFit(named, fit("problem", "ok", [{ code: "interface_missing", detail: "br7" }]));
    expect(fitLine(named, missing)).toEqual({ tone: "problem", text: "The edge reports no interface named br7, so this listener accepts nothing from it there, only from the other networks it names." });
    // A missing address or a refused bind: it cannot open, so no other network is said to serve.
    const shut = savedFit(named, fit("problem", "ok", [{ code: "interface_missing", detail: "br7" }, { code: "bind_not_permitted", detail: named.bind }]));
    expect(fitLine(named, shut)?.text).toBe("The edge reports no interface named br7, so this listener accepts nothing from it there.");
    // Every name it gives is missing: nothing is said of other networks.
    expect(fitLine({ ...named, interfaces: ["br7"] }, missing)?.text).toBe("The edge reports no interface named br7, so this listener accepts nothing from it there.");
    // Several missing names are said as such ("them"), with the one it still serves.
    const two = { ...named, interfaces: ["br0", "br7", "br8"] };
    const pair = savedFit(two, fit("problem", "ok", [{ code: "interface_missing", detail: "br7" }, { code: "interface_missing", detail: "br8" }]));
    expect(fitLine(two, pair)?.text).toBe("The edge reports no interface named br7, br8, so this listener accepts nothing from them there, only from the other networks it names.");
    // A missing name the listener as held here does not name is from a check of another version of it (same bind): not said.
    expect(fitLine({ ...named, interfaces: ["br0"] }, missing)).toBeNull();
    const both = savedFit({ ...named, bind: "10.9.9.9:53" }, edgeStatus({ listeners: [{ id: listener.id, bind: "10.9.9.9:53", allowed: true, fit: { state: "problem", inventory: "ok", problems: [{ code: "interface_missing", detail: "br7" }, { code: "address_missing", detail: "10.9.9.9" }] } }] }));
    expect(fitLine({ ...named, bind: "10.9.9.9:53" }, both)?.text).toBe("The edge reports no interface named br7, so this listener accepts nothing from it there. None of the edge's interfaces has the address 10.9.9.9, so it cannot open this listener.");
    // An offline edge's last report decides nothing: not known, with why.
    expect(fitLine(named, savedFit(named, fit("unknown", "stale")), false)).toEqual({ tone: "unknown", text: "Not known whether the interfaces exist on it: it is offline, and its last report of interfaces may no longer hold." });
    expect(fitLine(named, savedFit(named, fit("unknown", "never")))?.text).toMatch(/: it has not reported its interfaces yet\.$/);
    // A wildcard listener that names no interface needs nothing of the report: nothing to say.
    const anywhere = { ...named, interfaces: [] };
    expect(fitLine(anywhere, savedFit(anywhere, fit("unknown", "stale")))).toBeNull();
    expect(fitLine(named, savedFit(named, fit("ok", "ok")))).toBeNull();
    // A check of another bind is of a version this page has not read; a status without `fit` has none.
    expect(savedFit({ ...named, bind: "[::]:853" }, fit("problem", "ok", [{ code: "interface_missing", detail: "br7" }]))).toBeNull();
    expect(savedFit(listener, edgeStatus())).toBeNull();
    // The same words before and after a save for what the report must hold.
    expect(inventoryNeeds("192.168.1.1:53", [])).toBe("the address 192.168.1.1 exists");
    expect(inventoryNeeds("127.0.0.1:53", [])).toBeNull();
    expect(inventoryNeeds("[::1]:53", ["br0"])).toBe("the interfaces exist");
    // Loopback and wildcard in any spelling, as core canonicalizes them; a bind that is no IP address names none.
    expect(inventoryNeeds("[0:0:0:0:0:0:0:1]:53", [])).toBeNull();
    expect(inventoryNeeds("[::ffff:127.0.0.1]:53", [])).toBeNull();
    expect(inventoryNeeds("[::ffff:0.0.0.0]:53", [])).toBeNull();
    expect(inventoryNeeds("[::ffff:192.168.1.1]:53", [])).toBe("the address ::ffff:192.168.1.1 exists");
    expect(inventoryNeeds("dns.home.arpa:53", [])).toBeNull();
    // The edge page and the listener's page carry it with the edge's state.
    expect(listenerOnEdge(named, edge, fit("problem", "ok", [{ code: "interface_missing", detail: "br7" }]), undefined).fit?.tone).toBe("problem");
  });

  it("an edge with some of the networks chosen is partly covered, not broken: the names apply on every edge (#7)", () => {
    // br0 on this edge, lan0 on another: core finds lan0 missing here.
    const both = { ...draft, bind: "[::]:53", interfaces: ["br0", "lan0"] };
    const st = edgeStatus({ interfaces: INTERFACES });
    const c = checkDraftOnEdge(both, edge, st, fitOn(both, st), []);
    expect(c.state).toBe("partial");
    expect(c.lines.find((l) => l.code === "interface_missing")).toEqual({ code: "interface_missing", tone: "partial", text: "It reports no interface named lan0, so the listener would accept nothing from it on this edge, only from the other networks chosen." });
    // None of the names chosen is there: it would accept nothing at all.
    const none = { ...both, interfaces: ["lan0"] };
    expect(checkDraftOnEdge(none, edge, st, fitOn(none, st), []).state).toBe("problem");
    // A bind the edge refuses is still a problem, whatever the names, and no other network is said to serve.
    const refusing = edgeStatus({ interfaces: INTERFACES }, { binds: ["192.168.1.1:53"] });
    const refused = checkDraftOnEdge(both, edge, refusing, fitOn(both, refusing), []);
    expect(refused.state).toBe("problem");
    expect(refused.lines.find((l) => l.code === "interface_missing")).toMatchObject({ tone: "problem", text: "It reports no interface named lan0, so the listener would accept nothing from it." });
    // Another listener on the same address of this edge: core refuses it, so no other network is said to serve either.
    const taken = checkDraftOnEdge(both, edge, st, fitOn(both, st, "other"), [{ ...listener, id: "other", bind: both.bind, edges: [EDGE_ID] }]);
    expect(taken.state).toBe("problem");
    expect(taken.lines.find((l) => l.code === "interface_missing")?.tone).toBe("problem");
  });

  it("a wildcard or loopback address naming no interface needs nothing of the report; a refused bind does not hide a report cut short (#7)", () => {
    const loop = { ...draft, bind: "127.0.0.1:53", interfaces: [] };
    const never = edgeStatus();
    const c = checkDraftOnEdge(loop, edge, never, fitOn(loop, never), []);
    expect(c.state).toBe("ok");
    expect(c.lines.find((l) => l.code === "inventory_ok")?.text).toBe("It needs nothing of the edge's interfaces: every edge holds this address, and it names none.");
    // Until core answers, another listener may have the address: nothing is called fine (#538).
    for (const core of [{ state: "checking" }, { state: "failed", reason: "HTTP 500" }] as CoreFit[]) {
      const unasked = checkDraftOnEdge(loop, edge, never, core, []);
      expect(unasked.state).toBe("unknown");
      expect(unasked.lines.at(-1)?.text).toMatch(/^Not known whether another listener already uses the address on it: core /);
    }
    // Core refuses the bind and the report is cut short: what the draft names may be in the part left out.
    const cut = edgeStatus({ interfaces: { ...INTERFACES, truncated: true } }, { binds: ["10.0.0.1:53"] });
    const br9 = { ...draft, interfaces: ["br9"] };
    const refused = checkDraftOnEdge(br9, edge, cut, { state: "read", fit: { edge: EDGE_ID, name: "gw", state: "problem", inventory: "ok", problems: [{ code: "bind_not_permitted", detail: br9.bind }] } }, []);
    expect(refused.lines.map((l) => l.code)).toEqual(["bind_not_permitted", "inventory_unknown"]);
    expect(refused.lines[1]!.text).toMatch(/its report of interfaces is cut short/);
    // A bind that is no IP address takes no short cut: core's failure is said, not "nothing in the way".
    const named = { ...draft, bind: "dns.home.arpa:53", interfaces: [] };
    const failed = checkDraftOnEdge(named, edge, never, { state: "failed", reason: "HTTP 500" }, []);
    expect(failed.lines.map((l) => l.code)).toEqual(["permits", "inventory_unknown"]);
    expect(failed.state).toBe("unknown");
    // Up with no word on a carrier is up.
    expect(linkWords({ up: true, carrier: null })).toEqual({ tone: "neutral", word: "Up" });
  });

  it("names the listener that already uses the address on the edge", () => {
    const st = edgeStatus();
    const taken = { ...draft, bind: "192.168.1.1:443" };
    const c = checkDraftOnEdge(taken, edge, st, fitOn(taken, st, "doh-lan"), [listener]);
    expect(c.lines[0]).toMatchObject({ code: "bind_conflict", tone: "problem" });
    expect(c.lines[0]!.text).toMatch(/^The listener DoH LAN already uses 192\.168\.1\.1:443 on this edge/);
    // Core found another spelling of the address: both are said.
    const mapped = { ...draft, bind: "[::ffff:192.168.1.1]:443" };
    expect(checkDraftOnEdge(mapped, edge, st, fitOn(mapped, st, "doh-lan"), [listener]).lines[0]!.text).toMatch(/already uses 192\.168\.1\.1:443 \(the same address as \[::ffff:192\.168\.1\.1\]:443\) on this edge/);
    // A wildcard that covers the address is another address: it overlaps, in either order.
    for (const [bind, saved] of [["[::]:443", "192.168.1.1:443"], ["192.168.1.1:443", "0.0.0.0:443"]] as const) {
      const wild = { ...draft, bind };
      expect(checkDraftOnEdge(wild, edge, st, fitOn(wild, st, "doh-lan"), [{ ...listener, bind: saved }]).lines[0]!.text).toBe(
        `The listener DoH LAN already uses ${saved} (which overlaps ${bind}) on this edge. Core refuses two listeners on one edge whose addresses overlap on the same port.`,
      );
    }
    // A listener the page has not read is named by its id.
    expect(checkDraftOnEdge(taken, edge, st, fitOn(taken, st, "fresh"), [listener]).lines[0]!.text).toMatch(/^The listener fresh already uses 192\.168\.1\.1:443 on this edge/);
    // Core decides: the page compares nothing with the listeners it holds.
    expect(checkDraftOnEdge(taken, edge, st, fitOn(taken, st), [listener]).lines.some((l) => l.code === "bind_conflict")).toBe(false);
  });
});

describe("what an edge reports about a saved listener", () => {
  const applied = { edge: EDGE_ID, name: "gw", state: "applied" as const };
  const pending = { edge: EDGE_ID, name: "gw", state: "pending" as const };

  it("opened only for an edge that applied the configuration and reports no failure", () => {
    expect(listenerOnEdge(listener, edge, edgeStatus(), applied)).toMatchObject({ state: "serving", detail: "The edge applied the configuration and reports no problem with this listener." });
    // Published and not confirmed is not opened.
    expect(listenerOnEdge(listener, edge, edgeStatus({}, { applied: false }), pending)).toMatchObject({ state: "pending", detail: "Core published the configuration; the edge has not confirmed it yet." });
    // No status read: said, not shown as working.
    expect(listenerOnEdge(listener, edge, undefined, undefined).state).toBe("unreported");
  });

  it("failed with the edge's own reason", () => {
    const st = edgeStatus({ conditions: [FAILED] });
    expect(listenerFailure(st, "doh-lan")?.reason).toBe(FAILED.detail);
    expect(listenerFailure(st, "other")).toBeNull();
    const r = listenerOnEdge(listener, edge, st, applied);
    expect(r.state).toBe("failed");
    expect(r.detail).toMatch(/^The edge could not open it \(since .*\): bind 192\.168\.1\.1:443: Address already in use \(os error 98\)\. It keeps trying\.$/);
  });

  it("refused when the edge's own configuration does not permit the address, whatever it applied", () => {
    const r = listenerOnEdge(listener, edge, edgeStatus({}, { binds: ["192.168.1.1:53"], applied: false }), pending);
    expect(r.state).toBe("refused");
    expect(r.detail).toBe(
      "The edge's own configuration does not permit 192.168.1.1:443 (it permits only 192.168.1.1:53), so the edge does not open this listener. Change the listener's address, or permit it in the edge's configuration file (allowed_binds).",
    );
  });

  it("an offline edge that has not applied it is pending and offline, with when it was last seen", () => {
    const r = listenerOnEdge(listener, edge, edgeStatus({ online: false }, { applied: false }), { ...pending, offline: true });
    expect(r).toMatchObject({ state: "pending", offline: true });
    expect(r.detail).toMatch(/^Offline, last seen .*: it opens the listener when it reconnects\.$/);
  });
});

describe("small parts", () => {
  it("writes the address as core does, and reads numbers with their range", () => {
    expect(bindOf({ where: "one", ip: " 192.168.1.1 ", wild: "", port: "53" })).toBe("192.168.1.1:53");
    expect(bindOf({ where: "one", ip: "fd00::1", wild: "::", port: "853" })).toBe("[fd00::1]:853");
    expect(bindOf({ where: "all", ip: "ignored", wild: "", port: "53" })).toBe("[::]:53");
    expect(bindOf({ where: "all4", ip: "", wild: "", port: "53" })).toBe("0.0.0.0:53");
    // Every address keeps the spelling saved or picked while it means the same choice.
    expect(bindOf({ where: "all", ip: "", wild: "0:0:0:0:0:0:0:0", port: "5353" })).toBe("[0:0:0:0:0:0:0:0]:5353");
    expect(bindOf({ where: "all4", ip: "", wild: "::ffff:0.0.0.0", port: "443" })).toBe("[::ffff:0.0.0.0]:443");
    expect(bindOf({ where: "all4", ip: "", wild: "0:0:0:0:0:0:0:0", port: "53" })).toBe("0.0.0.0:53");
    expect(wholeNumber(" 512 ", 1, 65_536)).toBe(512);
    expect(wholeNumber("0", 1, 65_536)).toBeNull();
    expect(wholeNumber("1e3", 1, 65_536)).toBeNull();
    expect(rangeText(1, 65_536, "MiB")).toBe("A whole number from 1 to 65,536 MiB.");
    expect(isInterfaceName("br0")).toBe(true);
    expect(isInterfaceName("eth0:1")).toBe(false);
    expect(isInterfaceName("a-name-that-is-too-long")).toBe(false);
    expect(certificateText(listener)).toBe("LAN CA, as dns.home.arpa");
    expect(certificateText({ proto: "dns" })).toBe("None: plain DNS is not encrypted");
  });
});

describe("the Listeners page", () => {
  it("lists each listener with what its edges report, in words", async () => {
    networkCore();
    renderApp("/listeners");
    const table = await screen.findByRole("table", { name: "Listeners" }, T);
    const row = within(table).getByRole("link", { name: "DoH LAN" }).closest("tr") as HTMLElement;
    expect(within(row).getByRole("link", { name: "DoH LAN" })).toHaveAttribute("href", "/listeners/doh-lan");
    expect(within(row).getByText("DNS over HTTPS")).toBeInTheDocument();
    expect(within(row).getByText("192.168.1.1:443")).toBeInTheDocument();
    // The captured edge never connected: said so, not shown as serving. Its name is shown literally.
    await waitFor(() => expect(within(row).getByText("Offline, not applied yet")).toBeInTheDocument(), T);
    expect(within(row).getByRole("link", { name: "gw <img src=x onerror=alert(1)>" })).toHaveAttribute("href", `/edges/${EDGE_ID}`);
    expect(screen.getByRole("link", { name: "New listener" })).toHaveAttribute("href", "/new/listener");
  });

  it("marks an edge whose report lacks what a listener names, ahead of the others (#7)", async () => {
    const edges = ["e-1", "e-2", "e-3", "e-4", "e-5"].map((id, i) => ({ ...EDGE_B, id, name: `Edge ${i + 1}` }));
    const flags = (state: string, problems: { code: string; detail: string }[]) => [{ id: "doh-lan", bind: "192.168.1.1:443", allowed: true, fit: { state, inventory: "ok", problems } }];
    const statuses = Object.fromEntries(edges.map((e) => [e.id, edgeStatus({ listeners: e.id === "e-5" ? flags("problem", [{ code: "address_missing", detail: "192.168.1.1" }]) : flags("ok", []) }, { edge: e.id, name: e.name })]));
    networkCore({ edges, listeners: [{ ...LISTENER, edges: edges.map((e) => e.id) }], statuses });
    renderApp("/listeners");
    const table = await screen.findByRole("table", { name: "Listeners" }, T);
    // The fifth edge is listed first, not folded into "and 1 more".
    await waitFor(() => expect(within(table).getByText("Names an interface or address the edge lacks")).toBeInTheDocument(), T);
    expect(within(table).getByRole("link", { name: "Edge 5" })).toBeInTheDocument();
    expect(within(table).getByText("and 1 more")).toBeInTheDocument();
  });

  it("shows a listener an edge failed to open as failed", async () => {
    networkCore({ statuses: { [EDGE_ID]: edgeStatus({ conditions: [FAILED] }) } });
    renderApp("/listeners");
    const table = await screen.findByRole("table", { name: "Listeners" }, T);
    await waitFor(() => expect(within(table).getByText("Failed to open")).toBeInTheDocument(), T);
  });
});

describe("a listener's page", () => {
  it("says per edge whether it opened the listener, with the edge's reason when it did not", async () => {
    networkCore({ edges: [EDGE, EDGE_B], listeners: [{ ...LISTENER, edges: [EDGE_ID, "e-b"] }], statuses: { [EDGE_ID]: edgeStatus({ conditions: [FAILED] }), "e-b": edgeStatus({}, { edge: "e-b", name: "Office" }) } });
    renderApp("/listeners/doh-lan");
    const list = await screen.findByRole("list", { name: "This listener on each edge" }, T);
    await waitFor(() => expect(within(list).getByText("Failed to open")).toBeInTheDocument(), T);
    expect(within(list).getByText(/Address already in use \(os error 98\)\. It keeps trying\./)).toBeInTheDocument();
    const office = within(list).getByRole("link", { name: "Office" }).closest("li") as HTMLElement;
    expect(within(office).getByText("Opened")).toBeInTheDocument();
    // How devices are pointed at it, whole and copyable.
    expect(screen.getByText("https://dns.home.arpa/dns-query")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy the DNS-over-HTTPS URL" })).toBeInTheDocument();
  });

  it("says per edge what core's check of the saved listener found in the edge's interfaces (#7)", async () => {
    const named = { ...LISTENER, bind: "[::]:53", proto: "dns", tls: null, api: false, interfaces: ["br0", "br7"] };
    const flags = (fit: Record<string, unknown>) => [{ id: "doh-lan", bind: "[::]:53", allowed: true, fit }];
    networkCore({
      edges: [EDGE, EDGE_B],
      listeners: [{ ...named, edges: [EDGE_ID, "e-b"] }],
      statuses: {
        [EDGE_ID]: edgeStatus({ interfaces: INTERFACES, listeners: flags({ state: "problem", inventory: "ok", problems: [{ code: "interface_missing", detail: "br7" }] }) }),
        "e-b": edgeStatus({ online: false, interfaces: { ...INTERFACES, state: "stale" }, listeners: flags({ state: "unknown", inventory: "stale", problems: [] }) }, { edge: "e-b", name: "Office" }),
      },
    });
    renderApp("/listeners/doh-lan");
    const list = await screen.findByRole("list", { name: "This listener on each edge" }, T);
    const gw = await waitFor(() => within(list).getByRole("link", { name: "gw <img src=x onerror=alert(1)>" }).closest("li") as HTMLElement, T);
    await waitFor(() => expect(within(gw).getByText("The edge reports no interface named br7, so this listener accepts nothing from it there, only from the other networks it names.")).toBeInTheDocument(), T);
    const office = within(list).getByRole("link", { name: "Office" }).closest("li") as HTMLElement;
    expect(within(office).getByText(/^Not known whether the interfaces exist on it: it is offline/)).toBeInTheDocument();
  });

  it("offers each edge's interfaces with their link and when they were reported, and an offline edge's last report decides nothing (#7)", async () => {
    const user = userEvent.setup();
    const office = { ...INTERFACES, state: "stale", reported_at: "2026-11-23T08:00:00Z", items: [{ name: "br0", index: 3, up: false, carrier: false, kind: "bridge", mac: null, addresses: ["10.0.0.1/24"] }] };
    networkCore({
      edges: [EDGE, EDGE_B],
      listeners: [{ ...LISTENER, edges: [EDGE_ID, "e-b"] }],
      statuses: { [EDGE_ID]: edgeStatus({ interfaces: INTERFACES }), "e-b": edgeStatus({ online: false, interfaces: office }, { edge: "e-b", name: "Office" }) },
    });
    renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    const offered = await within(form).findByRole("list", { name: "Interfaces the edges report" }, T);
    const br0 = within(offered).getByRole("checkbox", { name: /^br0/ });
    // One row per name, with each edge's link, kind and addresses; the offline edge's as last reported.
    const row = br0.closest("li") as HTMLElement;
    expect(row).toHaveTextContent(/gw <img src=x onerror=alert\(1\)>:\s*Up\s*· bridge\s*· 192\.168\.1\.1\/24, fd00::1\/64/);
    expect(row).toHaveTextContent(/Office:\s*Down when last reported\s*· bridge\s*· 10\.0\.0\.1\/24/);
    const when = within(form).getByRole("list", { name: "When the edges reported their interfaces" });
    expect(within(when).getByText(/^gw <img src=x onerror=alert\(1\)> reports these now \(last heard from .+\), unchanged since .+\.$/)).toBeInTheDocument();
    expect(within(when).getByText(/^Office is offline: this is its last report, from .+, and it may no longer hold\.$/)).toBeInTheDocument();
    // A typed name neither lists: missing from gw's current report, not known on the offline Office.
    const picker = within(form).getByRole("group", { name: /^Networks it accepts queries from/ });
    await user.click(within(picker).getByRole("button", { name: "Add a planned or unlisted interface" }));
    await user.type(within(picker).getByLabelText("Planned or unlisted interfaces"), "br7{Enter}");
    const flagged = within(form).getByRole("list", { name: "Interfaces an edge does not report" });
    const [onGw, onOffice] = within(flagged).getAllByRole("listitem");
    expect(onGw).toHaveTextContent("br7 is not among the interfaces gw <img src=x onerror=alert(1)> reports.");
    expect(within(onGw!).getByText("br7").closest("[data-tone]")).toHaveAttribute("data-tone", "attention");
    expect(onOffice).toHaveTextContent("br7 is not in the last report from Office, which is offline: not known whether it has it now.");
    expect(within(onOffice!).getByText("br7").closest("[data-tone]")).toHaveAttribute("data-tone", "neutral");
    await user.click(br0);
    expect(br0).toBeChecked();
  });

  it("says why nothing is offered before a name is typed, and asks core again only when an edge's interfaces change (#7)", async () => {
    const { calls, state } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } });
    const view = renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    // The edge has reported none: said before anything is typed.
    expect(await within(form).findByText(/has not reported its interfaces yet, so the names are not checked there\./, {}, T)).toBeInTheDocument();
    const asked = () => calls.filter((c) => c.method === "POST" && c.path === "/listener-checks").length;
    await waitFor(() => expect(asked()).toBe(1), T);
    const reads = () => calls.filter((c) => c.method === "GET" && c.path === `/edges/${EDGE_ID}/status`).length;
    const heartbeat = async (status: EdgeStatusView) => {
      const before = reads();
      state.statuses[EDGE_ID] = status;
      await act(() => view.queryClient.invalidateQueries({ queryKey: ["edges", EDGE_ID, "status"] }));
      await waitFor(() => expect(reads()).toBeGreaterThan(before), T);
    };
    // Its first report arrives: core is asked again.
    await heartbeat(edgeStatus({ interfaces: INTERFACES }));
    await waitFor(() => expect(asked()).toBe(2), T);
    // A heartbeat with the same interfaces asks nothing, however much later it was heard.
    await heartbeat(edgeStatus({ last_seen: "2026-11-23T10:42:30Z", interfaces: { ...INTERFACES, reported_at: "2026-11-23T10:42:30Z" } }));
    await act(() => new Promise((r) => setTimeout(r, 50)));
    expect(asked()).toBe(2);
    // A planned interface appears while the form is open: core is asked again.
    await heartbeat(edgeStatus({ interfaces: { ...INTERFACES, items: [...INTERFACES.items, { name: "br7", index: 7, up: true, carrier: true, kind: "vlan", mac: null, addresses: [] }] } }));
    await waitFor(() => expect(asked()).toBe(3), T);
  });

  it("asks before a name is typed by hand where interfaces are offered, excludes reported names from datalist suggestions, and shows only an interface's first addresses (#7)", async () => {
    const user = userEvent.setup();
    const many = {
      ...INTERFACES,
      items: [{ name: "br0", index: 3, up: true, carrier: true, kind: "bridge", mac: null, addresses: ["192.168.1.1/24", "192.168.2.1/24", "192.168.3.1/24", "192.168.4.1/24", "192.168.5.1/24", "fd00::1/64"] }],
    };
    const other = { ...LISTENER, id: "other-dns", name: "Other DNS", bind: "0.0.0.0:53", interfaces: ["br0", "br50"] };
    networkCore({ listeners: [LISTENER, other], statuses: { [EDGE_ID]: edgeStatus({ interfaces: many }) } });
    renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    const picker = await within(form).findByRole("group", { name: /^Networks it accepts queries from/ }, T);
    const offered = within(picker).getByRole("list", { name: "Interfaces the edges report" });
    expect(within(offered).getByRole("checkbox", { name: /^br0/ }).closest("li")).toHaveTextContent("192.168.1.1/24, 192.168.2.1/24, 192.168.3.1/24, 192.168.4.1/24 and 2 more");
    // Free text is a deliberate step behind a button inside the named group.
    const ask = within(picker).getByRole("button", { name: "Add a planned or unlisted interface" });
    expect(ask).not.toHaveAttribute("aria-controls");
    expect(ask).not.toHaveAttribute("aria-expanded");
    expect(within(picker).queryByPlaceholderText("A planned or unlisted name")).toBeNull();
    await user.click(ask);
    const typing = await waitFor(() => within(picker).getByLabelText("Planned or unlisted interfaces"), T);
    expect(typing).toHaveFocus();
    // Datalist suggests unlisted config names (br50) without repeating names already offered as checkboxes (br0).
    const listId = typing.getAttribute("list");
    const options = listId ? Array.from(document.getElementById(listId)?.querySelectorAll("option") ?? [], (o) => o.getAttribute("value")) : [];
    expect(options).toEqual(["br50"]);
    await user.keyboard("br7{Enter}");
    expect(within(picker).getByRole("list", { name: "Interfaces an edge does not report" })).toHaveTextContent("br7 is not among the interfaces gw <img src=x onerror=alert(1)> reports.");
    // Removing the typed name keeps the field open so another name can be typed.
    await user.click(within(picker).getByRole("button", { name: "Remove br7" }));
    expect(within(picker).getByPlaceholderText("A planned or unlisted name")).toBeInTheDocument();
    expect(within(picker).queryByRole("button", { name: "Add a planned or unlisted interface" })).toBeNull();
  });

  it("does not stick the unlisted input open when switching edges makes a chosen name temporarily unlisted (#7)", async () => {
    const user = userEvent.setup();
    const office = { ...INTERFACES, items: [{ name: "eth0", index: 4, up: true, carrier: true, kind: "ethernet", mac: null, addresses: ["10.0.0.1/24"] }] };
    networkCore({
      edges: [EDGE, EDGE_B],
      listeners: [{ ...LISTENER, interfaces: ["br0"], edges: [EDGE_ID] }],
      statuses: { [EDGE_ID]: edgeStatus({ interfaces: INTERFACES }), "e-b": edgeStatus({ interfaces: office }, { edge: "e-b", name: "Office" }) },
    });
    renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    const picker = await within(form).findByRole("group", { name: /^Networks it accepts queries from/ }, T);
    expect(within(picker).getByRole("button", { name: "Add a planned or unlisted interface" })).toBeInTheDocument();
    // Switch from gw (reports br0) to Office (reports eth0 only): br0 shows as unlisted while on Office.
    await user.click(within(form).getByRole("checkbox", { name: "Office" }));
    await user.click(within(form).getByRole("checkbox", { name: "gw <img src=x onerror=alert(1)>" }));
    expect(within(picker).getByLabelText("Planned or unlisted interfaces")).toBeInTheDocument();
    // Switch back to gw without touching the unlisted input: collapses cleanly back to the button.
    await user.click(within(form).getByRole("checkbox", { name: "gw <img src=x onerror=alert(1)>" }));
    await user.click(within(form).getByRole("checkbox", { name: "Office" }));
    expect(within(picker).getByRole("button", { name: "Add a planned or unlisted interface" })).toBeInTheDocument();
  });

  it("with edges whose names differ, says which edge lacks each name, keeps each name once, and offers the addresses they report (#7)", async () => {
    const user = userEvent.setup();
    const office = { ...INTERFACES, items: [{ name: "lan0", index: 4, up: true, carrier: true, kind: "bridge", mac: null, addresses: ["10.0.0.1/24", "fe80::1/64"] }] };
    const { calls } = networkCore({
      edges: [EDGE, EDGE_B],
      listeners: [{ ...LISTENER, edges: [EDGE_ID, "e-b"] }],
      statuses: { [EDGE_ID]: edgeStatus({ interfaces: INTERFACES }), "e-b": edgeStatus({ interfaces: office }, { edge: "e-b", name: "Office" }) },
    });
    renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    const offered = await within(form).findByRole("list", { name: "Interfaces the edges report" }, T);
    // Sorted by name; each row says which current edge does not report it, as the checkbox's description.
    const rows = within(offered).getAllByRole("checkbox");
    expect(rows.map((r) => r.getAttribute("id")?.split("-").pop())).toEqual(["br0", "lan0"]);
    const br0 = within(offered).getByRole("checkbox", { name: "br0" });
    expect(br0).toHaveAccessibleDescription(/Not reported by Office\.$/);
    expect(within(offered).getByRole("checkbox", { name: "lan0" })).toHaveAccessibleDescription(/Not reported by gw <img src=x onerror=alert\(1\)>\.$/);
    expect(within(form).getByText("The names chosen apply on every edge the listener is on: an edge without one accepts nothing from it.")).toBeInTheDocument();
    // Both chosen: gw serves br0, partly covered rather than broken (Office lacks the address as well, which is a problem).
    await user.click(br0);
    await user.click(within(offered).getByRole("checkbox", { name: "lan0" }));
    const gwBox = within(form).getByRole("checkbox", { name: "gw <img src=x onerror=alert(1)>" });
    await waitFor(() => expect(document.getElementById(gwBox.getAttribute("aria-describedby") ?? "")).toHaveAttribute("data-check", "partial"), T);
    expect(within(form).getByText("Some of its networks are not here")).toBeInTheDocument();
    // A name typed that is already ticked is kept once.
    const picker = within(form).getByRole("group", { name: /^Networks it accepts queries from/ });
    await user.click(within(picker).getByRole("button", { name: "Add a planned or unlisted interface" }));
    await user.type(within(picker).getByLabelText("Planned or unlisted interfaces"), "br0{Enter}");
    // The addresses the chosen edges report, link-local left out; choosing one sets the address only.
    const addresses = within(form).getByRole("list", { name: "Addresses the chosen edges report" });
    expect(within(addresses).queryByText("fe80::1")).toBeNull();
    await user.click(within(addresses).getByRole("button", { name: /^10\.0\.0\.1/ }));
    expect(within(form).getByLabelText(/^IP address/)).toHaveValue("10.0.0.1");
    await user.click(within(form).getByRole("button", { name: "Save listener" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ bind: "10.0.0.1:443", interfaces: ["br0", "lan0"] });
  });

  it("toggles reported device IPs alongside typed IPs and explains their use for the chosen protocol", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({
      listeners: [{ ...LISTENER, bind: "[::]:443", interfaces: ["br0"], ips: ["fd00:0:0:0:0:0:0:1"] }],
      statuses: { [EDGE_ID]: edgeStatus({ interfaces: INTERFACES }) },
    });
    renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    await user.click(within(form).getByRole("button", { name: /^Advanced/ }));
    const ips = within(form).getByRole("textbox", { name: "IP addresses devices reach it at" });
    expect(ips).toHaveAccessibleDescription(/Certificate → TLS name.*LAN CA/);
    const choices = await within(form).findByRole("list", { name: "Reported IP addresses for devices" }, T);
    const v6 = within(choices).getByRole("button", { name: /^fd00::1/ });
    expect(v6).toHaveAttribute("aria-pressed", "true");
    await user.click(v6);
    expect(v6).toHaveAttribute("aria-pressed", "false");
    await user.click(within(choices).getByRole("button", { name: /^192\.168\.1\.1/ }));
    await user.type(ips, "fd00:0::1{Enter}fd00::1{Enter}");
    expect(within(form).getAllByRole("button", { name: /^Remove fd00:/ })).toHaveLength(1);
    await user.click(v6);
    await user.type(ips, "dns.example{Enter}");
    expect(ips).toHaveAttribute("aria-invalid", "true");
    expect(ips).toHaveAccessibleDescription(/Check dns.example/);
    await user.click(within(form).getByRole("button", { name: "Remove dns.example" }));
    await user.type(ips, "198.51.100.9{Enter}");
    await user.click(within(form).getByRole("radio", { name: "DNS (UDP and TCP)" }));
    expect(ips).toHaveAccessibleDescription(/only the first IP address is used.*DNS server/);
    expect(ips).not.toHaveAccessibleDescription(/certificate/i);
    await user.click(within(form).getByRole("button", { name: "Save listener" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ bind: "[::]:53", interfaces: ["br0"], ips: ["192.168.1.1", "198.51.100.9"], tls: null });
  });

  it("copies a usable HTTPS URL for a file-backed listener reached at a reported IPv6 address", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({
      listeners: [{ ...LISTENER, tls: { cert_file: "/cert.pem", key_file: "/key.pem" }, ips: [] }],
      statuses: { [EDGE_ID]: edgeStatus({ interfaces: INTERFACES }) },
    });
    renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    await user.click(within(form).getByRole("button", { name: /^Advanced/ }));
    const ips = within(form).getByRole("textbox", { name: "IP addresses devices reach it at" });
    expect(ips).toHaveAccessibleDescription(/certificate files/);
    const choices = await within(form).findByRole("list", { name: "Reported IP addresses for devices" }, T);
    await user.click(within(choices).getByRole("button", { name: /^fd00::1/ }));
    await user.click(within(form).getByRole("button", { name: "Save listener" }));
    expect(await screen.findByText("https://[fd00::1]/dns-query", {}, T)).toBeInTheDocument();
    expect(mutations(calls)[0]?.body).toMatchObject({ bind: LISTENER.bind, ips: ["fd00::1"] });
  });

  it("shows a listener the edge's own configuration refuses as refused, and offers the edge's addresses in the form", async () => {
    const user = userEvent.setup();
    networkCore({ statuses: { [EDGE_ID]: edgeStatus({}, { binds: ["192.168.1.1:8443"] }) } });
    renderApp("/listeners/doh-lan");
    const list = await screen.findByRole("list", { name: "This listener on each edge" }, T);
    await waitFor(() => expect(within(list).getByText("Refused by the edge")).toBeInTheDocument(), T);
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    const box = within(form).getByRole("checkbox", { name: "gw <img src=x onerror=alert(1)>" });
    const check = document.getElementById(box.getAttribute("aria-describedby") ?? "") as HTMLElement;
    expect(check).toHaveAttribute("data-check", "problem");
    expect(within(check).getByText("Would not work as it is")).toBeInTheDocument();
    expect(within(check).getByText(/permits only 192\.168\.1\.1:8443, so it would not open 192\.168\.1\.1:443\. The match is exact\./)).toBeInTheDocument();
    await user.click(within(check).getByRole("button", { name: "192.168.1.1:8443" }));
    expect(within(form).getByLabelText(/^Port/)).toHaveValue("8443");
    await waitFor(() => expect(document.getElementById(box.getAttribute("aria-describedby") ?? "")).toHaveAttribute("data-check", "unknown"), T);
    // Permitted is not "will work": what could not be checked is said.
    expect(within(form).getByText("Cannot be fully checked")).toBeInTheDocument();
    expect(within(form).getByText(/Not known whether the address 192\.168\.1\.1 exists on it/)).toBeInTheDocument();
  });

  it("sends a permitted every-address bind in the spelling the edge permits", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus({}, { binds: ["[0:0:0:0:0:0:0:0]:443"] }) } });
    renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    const box = within(form).getByRole("checkbox", { name: "gw <img src=x onerror=alert(1)>" });
    const check = () => document.getElementById(box.getAttribute("aria-describedby") ?? "") as HTMLElement;
    await user.click(await within(check()).findByRole("button", { name: "[0:0:0:0:0:0:0:0]:443" }, T));
    expect(within(form).getByRole("radio", { name: "Every address of the edge (IPv4 and IPv6)" })).toBeChecked();
    expect(within(form).getByText("[0:0:0:0:0:0:0:0]:443", { selector: "code, span" })).toBeInTheDocument();
    await user.type(within(form).getByLabelText(/^Networks it accepts queries from/), "br0{Enter}");
    await user.click(within(form).getByRole("button", { name: "Save listener" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ bind: "[0:0:0:0:0:0:0:0]:443", interfaces: ["br0"] });
  });

  it("asks core to check the draft on its edges, once the address has stood: what the edge lacks, then nothing in the way", async () => {
    // A clock the test moves: the address is typed within the 300 ms the draft must stand.
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus({ interfaces: INTERFACES }) } });
    renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    const box = within(form).getByRole("checkbox", { name: "gw <img src=x onerror=alert(1)>" });
    const check = () => document.getElementById(box.getAttribute("aria-describedby") ?? "") as HTMLElement;
    // The saved listener's address is on the edge's bridge: core finds nothing wrong, and only then the page says so.
    await waitFor(() => expect(check()).toHaveAttribute("data-check", "ok"), T);
    expect(within(check()).getByText("Nothing in the way")).toBeInTheDocument();
    expect(within(check()).getByText("The address and interfaces are among those it reports now.")).toBeInTheDocument();
    const asked = () => calls.filter((c) => c.method === "POST" && c.path === "/listener-checks");
    expect(asked().at(-1)?.body).toEqual({ id: "doh-lan", bind: "192.168.1.1:443", interfaces: [], edges: [EDGE_ID] });
    const before = asked().length;
    // An address the edge does not hold: typed in one go, asked once, and core's finding is shown.
    const ip = within(form).getByLabelText(/^IP address/);
    await user.clear(ip);
    await user.type(ip, "10.9.9.9");
    await waitFor(() => expect(check()).toHaveAttribute("data-check", "problem"), T);
    expect(within(check()).getByText(/None of its interfaces has the address 10\.9\.9\.9, so it could not open the listener there\./)).toBeInTheDocument();
    // Typed in one go: one check, of the address that stood, none of the letters on the way.
    expect(asked().length - before).toBe(1);
    expect(asked().at(-1)?.body).toMatchObject({ bind: "10.9.9.9:443" });
    // A check is a read: nothing was changed by it.
    expect(mutations(calls)).toHaveLength(0);
  });

  it.each([
    ["[::]:53", "[0:0:0:0:0:0:0:0]:53", "the same address as"],
    ["0.0.0.0:53", "[::ffff:0.0.0.0]:53", "the same address as"],
    ["[fd00::1]:53", "[fd00:0::1]:53", "the same address as"],
    ["[::]:53", "[fd00::1]:53", "which overlaps"],
    ["192.168.1.1:53", "0.0.0.0:53", "which overlaps"],
  ])("says core's clash of %s with another listener's %s on an edge", async (bind, other, how) => {
    const status = edgeStatus({ interfaces: INTERFACES });
    const dns = { ...LISTENER, proto: "dns", tls: null, api: false, interfaces: ["br0"] };
    const mine = { ...dns, id: "mine", name: "Mine", bind, edges: [EDGE_ID, "e-b"] };
    const { calls, state } = networkCore({ edges: [EDGE, EDGE_B], listeners: [mine, { ...dns, id: "other", name: "Other", bind: other, edges: [EDGE_ID] }], statuses: { [EDGE_ID]: status, "e-b": { ...status, edge: "e-b" } } });
    const { queryClient } = renderApp("/listeners/mine");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    const check = (name: string) => document.getElementById(within(form).getByRole("checkbox", { name }).getAttribute("aria-describedby") ?? "") as HTMLElement;
    // The other listener is on this edge only; on neither is the edited one in its own way.
    await waitFor(() => expect(check("gw <img src=x onerror=alert(1)>")).toHaveTextContent(`The listener Other already uses ${other} (${how} ${bind}) on this edge.`), T);
    expect(check("gw <img src=x onerror=alert(1)>")).toHaveAttribute("data-check", "problem");
    expect(check("Office")).toHaveAttribute("data-check", "ok");
    expect(calls.filter((c) => c.method === "POST" && c.path === "/listener-checks").at(-1)?.body).toMatchObject({ id: "mine", bind });
    // The other listener goes away: core is asked again.
    state.listeners = [mine];
    act(() => invalidateConfig(queryClient, "listeners"));
    await waitFor(() => expect(check("gw <img src=x onerror=alert(1)>")).toHaveAttribute("data-check", "ok"), T);
  });

  it("says so when core cannot check the draft, and still lets it be saved", async () => {
    networkCore({ statuses: { [EDGE_ID]: edgeStatus({ interfaces: INTERFACES }) } }, [{ method: "POST", path: "/listener-checks", status: 500, body: { error: { code: "internal", message: "core could not read its configuration" } } }]);
    renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    const box = within(form).getByRole("checkbox", { name: "gw <img src=x onerror=alert(1)>" });
    await waitFor(() => expect(document.getElementById(box.getAttribute("aria-describedby") ?? "")).toHaveTextContent("core could not check it (core could not read its configuration)"), T);
    expect(document.getElementById(box.getAttribute("aria-describedby") ?? "")).toHaveAttribute("data-check", "unknown");
  });

  it("saves the listener and follows the change to the edges", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } });
    renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    await user.clear(within(form).getByLabelText(/^Port/));
    await user.type(within(form).getByLabelText(/^Port/), "8443");
    expect(within(form).getByText(/Devices still pointed at 192\.168\.1\.1:443 get no answers once the edges apply the change/)).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Save listener" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    const put = mutations(calls)[0]!;
    expect(put.method).toBe("PUT");
    expect(put.path).toBe("/listeners/doh-lan");
    expect(put.body).toMatchObject({ id: "doh-lan", bind: "192.168.1.1:8443", proto: "doh", api: true, tls: { managed: "dns.home.arpa" }, edges: [EDGE_ID] });
    // The shared rollout chain follows the save; the old configuration says nothing about it.
    const chain = await screen.findByRole("region", { name: "This listener's way to the edges" }, T);
    expect(within(chain).getByText("Listener saved")).toBeInTheDocument();
    const list = screen.getByRole("list", { name: "This listener on each edge" });
    await waitFor(() => expect(within(list).getByText("Not reported yet")).toBeInTheDocument(), T);
  });

  it("changed elsewhere under an edit, is not written over by a plain Save: the choice is asked first", async () => {
    const user = userEvent.setup();
    const { calls, state } = networkCore({ edges: [EDGE, EDGE_B], listeners: [{ ...LISTENER, edges: [EDGE_ID, "e-b"] }], statuses: { [EDGE_ID]: edgeStatus() } });
    const { queryClient } = renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    await user.clear(within(form).getByLabelText(/^Port/));
    await user.type(within(form).getByLabelText(/^Port/), "8443");
    // Elsewhere an edge it runs on is deleted: core takes the edge out of the listener.
    state.listeners = state.listeners.map((l) => ({ ...l, edges: [EDGE_ID] }));
    await act(() => queryClient.invalidateQueries({ queryKey: ["config", "listeners"] }));
    expect(await within(form).findByText("This was changed elsewhere while you were editing.", undefined, T)).toBeInTheDocument();
    // The page's latest read is the changed listener: a save checked against that would pass.
    await user.click(within(form).getByRole("button", { name: "Save listener" }));
    expect(await within(form).findByText("Not saved: this was changed elsewhere after you opened it.", undefined, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    // Nothing was saved, so nothing is followed to the edges.
    expect(screen.queryByRole("region", { name: "This listener's way to the edges" })).toBeNull();
    await user.click(within(form).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/listeners/doh-lan", body: { bind: "192.168.1.1:8443", edges: [EDGE_ID, "e-b"] } });
  });

  it("says status is being read while status is loading, keeps the unlisted input open after removing a saved planned interface, and preserves an in-progress draft when status lands (#7)", async () => {
    const user = userEvent.setup();
    let resolveStatus!: (v: unknown) => void;
    networkCore(
      { listeners: [{ ...LISTENER, interfaces: ["br40"] }] },
      [{ method: "GET", path: `/edges/${EDGE_ID}/status`, body: () => new Promise((r) => (resolveStatus = r)) }],
    );
    const view = renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    expect(within(form).getByText(/^Reading what gw <img src=x onerror=alert\(1\)> reports…$/)).toBeInTheDocument();
    expect(within(form).queryByText(/status that could not be read/)).toBeNull();
    resolveStatus(edgeStatus({ interfaces: INTERFACES }));
    const picker = await within(form).findByRole("group", { name: /^Networks it accepts queries from/ }, T);
    // Saved unlisted interface br40 opens the field automatically without stealing focus, and removing it keeps the field open.
    const unlisted = await waitFor(() => within(picker).getByLabelText("Planned or unlisted interfaces"), T);
    expect(unlisted).not.toHaveFocus();
    await user.click(within(picker).getByRole("button", { name: "Remove br40" }));
    expect(within(picker).getByPlaceholderText("A planned or unlisted name")).toBeInTheDocument();
    expect(within(picker).queryByRole("button", { name: "Add a planned or unlisted interface" })).toBeNull();
    view.unmount();

    // Typing an uncommitted draft while status is still loading keeps the input mounted and text intact once status lands.
    let resolveSecond!: (v: unknown) => void;
    networkCore(
      { listeners: [{ ...LISTENER, interfaces: [] }] },
      [{ method: "GET", path: `/edges/${EDGE_ID}/status`, body: () => new Promise((r) => (resolveSecond = r)) }],
    );
    renderApp("/listeners/doh-lan");
    const secondForm = await screen.findByRole("form", { name: "Edit listener" }, T);
    const rawInput = within(secondForm).getByLabelText(/^Networks it accepts queries from/);
    await user.type(rawInput, "br99");
    resolveSecond(edgeStatus({ interfaces: INTERFACES }));
    const secondPicker = await within(secondForm).findByRole("group", { name: /^Networks it accepts queries from/ }, T);
    const stillTyping = await waitFor(() => within(secondPicker).getByLabelText("Planned or unlisted interfaces"), T);
    expect(stillTyping).toHaveValue("br99");
    expect(stillTyping).toHaveFocus();
  });

  it("deletes a listener nothing depends on after saying which edges stop answering", async () => {
    const user = userEvent.setup();
    const spare = { ...LISTENER, id: "spare", name: "Spare", bind: "192.168.1.1:8443", api: false };
    const { calls } = networkCore({ listeners: [LISTENER, spare] });
    const { router } = renderApp("/listeners/spare");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    await waitFor(() => expect(within(form).getByRole("button", { name: "Delete listener" })).toBeEnabled(), T);
    await user.click(within(form).getByRole("button", { name: "Delete listener" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Delete the listener Spare?" }, T);
    expect(within(dialog).getByText(/It runs on gw <img src=x onerror=alert\(1\)>\. Devices that send their queries to 192\.168\.1\.1:8443 get no answers from it once that edge applies the change\./)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: /^Delete/ }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/listeners"), T);
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /listeners/spare"]);
  });
});

describe("a new listener", () => {
  it("shows only what applies to the protocol, and sends none of what does not", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } });
    const { router } = renderApp(`/new/listener?edge=${EDGE_ID}`);
    const form = await screen.findByRole("form", { name: "New listener" }, T);
    // Plain DNS: no certificate, no temporary-allow endpoint.
    expect(within(form).getByRole("radio", { name: "DNS (UDP and TCP)" })).toBeChecked();
    expect(within(form).queryByText("Where the certificate comes from")).toBeNull();
    expect(within(form).queryByText("Temporary-allow endpoint")).toBeNull();
    expect(within(form).getByLabelText(/^Port/)).toHaveValue("53");
    // The edge named in the address starts chosen, with its check.
    const box = await within(form).findByRole("checkbox", { name: /gw <img/ }, T);
    expect(box).toBeChecked();
    await user.type(within(form).getByLabelText(/^Name/), "LAN DNS");
    await user.type(within(form).getByLabelText(/^IP address/), "192.168.1.1");
    expect(within(form).getByText("192.168.1.1:53")).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Create listener" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ id: "lan-dns", name: "LAN DNS", proto: "dns", bind: "192.168.1.1:53", edges: [EDGE_ID], tls: null, api: false });
    await waitFor(() => expect(router.state.location.pathname).toBe("/listeners/lan-dns"), T);
  });

  it("a listener on every address must say which networks it serves", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } });
    renderApp(`/new/listener?edge=${EDGE_ID}`);
    const form = await screen.findByRole("form", { name: "New listener" }, T);
    await user.type(within(form).getByLabelText(/^Name/), "Everywhere");
    await user.click(within(form).getByRole("radio", { name: "Every address of the edge (IPv4 and IPv6)" }));
    expect(within(form).queryByLabelText(/^IP address/)).toBeNull();
    expect(within(form).getByText("[::]:53")).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Create listener" }));
    expect(await within(form).findByText(/A listener on every address must say which networks it accepts queries from, so it is never an open resolver/, { selector: "p[role=alert]" }, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    // The names are typed, and the form says they were not checked against the edge.
    await user.type(within(form).getByLabelText(/^Networks it accepts queries from/), "br0{Enter}");
    expect(within(form).getByText(/has not reported its interfaces yet, so the names are not checked there\./)).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Create listener" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ bind: "[::]:53", interfaces: ["br0"] });
  });

  it("an encrypted listener's LAN CA name must be under the LAN CA's zones", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } });
    renderApp("/new/listener");
    const form = await screen.findByRole("form", { name: "New listener" }, T);
    await user.type(within(form).getByLabelText(/^Name/), "DoT");
    await user.click(within(form).getByRole("radio", { name: "DNS over TLS" }));
    expect(within(form).getByLabelText(/^Port/)).toHaveValue("853");
    await user.type(within(form).getByLabelText(/^IP address/), "192.168.1.1");
    await user.type(within(form).getByLabelText(/^TLS name/), "dns.example.com");
    await user.click(within(form).getByRole("button", { name: "Create listener" }));
    expect(await within(form).findByText("The LAN CA signs names under home.arpa only. Use a name under it, or certificate files.", { selector: "p[role=alert]" }, T)).toBeInTheDocument();
    await user.clear(within(form).getByLabelText(/^TLS name/));
    await user.type(within(form).getByLabelText(/^TLS name/), "home.arpa");
    await user.click(within(form).getByRole("button", { name: "Create listener" }));
    expect(await within(form).findByText("home.arpa is a LAN CA zone itself: use a name under it, such as dns.home.arpa.", { selector: "p[role=alert]" }, T)).toBeInTheDocument();
    await user.clear(within(form).getByLabelText(/^TLS name/));
    await user.type(within(form).getByLabelText(/^TLS name/), "DoT.Home.Arpa");
    await user.click(within(form).getByRole("button", { name: "Create listener" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    // No edge chosen: saved, and nothing answers on it. DNS over TLS never serves the endpoint.
    expect(mutations(calls)[0]!.body).toMatchObject({ proto: "dot", bind: "192.168.1.1:853", tls: { managed: "dot.home.arpa" }, api: false, edges: [] });
  });

  it("puts a problem core names on its field", async () => {
    const user = userEvent.setup();
    networkCore({ statuses: { [EDGE_ID]: edgeStatus() } }, [
      { method: "POST", path: "/listeners", status: 422, body: { error: { code: "validation", message: "validation failed", issues: [{ severity: "error", entity: "listener", id: "lan-dns", field: "bind", code: "bind_conflict", message: 'listener "doh-lan" already binds 192.168.1.1:443 on edge "e-cacc845b"' }] } } },
    ]);
    renderApp(`/new/listener?edge=${EDGE_ID}`);
    const form = await screen.findByRole("form", { name: "New listener" }, T);
    await user.type(within(form).getByLabelText(/^Name/), "LAN DNS");
    await user.type(within(form).getByLabelText(/^IP address/), "192.168.1.1");
    await user.click(within(form).getByRole("button", { name: "Create listener" }));
    expect(await within(form).findByText(/listener "doh-lan" already binds 192\.168\.1\.1:443 on edge "e-cacc845b"/, { selector: "p[role=alert]" }, T)).toBeInTheDocument();
    // Nothing was lost: the draft is still there.
    expect(within(form).getByLabelText(/^Name/)).toHaveValue("LAN DNS");
  });
});

describe("a listener form's values across edits (#146)", () => {
  it("does not check the hidden UDP limit of an encrypted listener, and sends a usable one", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } });
    renderApp("/new/listener");
    const form = await screen.findByRole("form", { name: "New listener" }, T);
    await user.type(within(form).getByLabelText(/^Name/), "DoT");
    await user.type(within(form).getByLabelText(/^IP address/), "192.168.1.1");
    await user.click(within(form).getByRole("button", { name: /^Advanced/ }));
    await user.clear(within(form).getByLabelText(/^Largest UDP answer/));
    await user.type(within(form).getByLabelText(/^Largest UDP answer/), "99");
    await user.click(within(form).getByRole("radio", { name: "DNS over TLS" }));
    await user.type(within(form).getByLabelText(/^TLS name/), "dot.home.arpa");
    await user.click(within(form).getByRole("button", { name: "Create listener" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ proto: "dot", limits: { udp_payload: 1232 } });
  });

  it("clears core's problem with the address or the TLS name when either is edited, and its summary link reaches the field", async () => {
    const user = userEvent.setup();
    const issue = (field: string, message: string) => ({ severity: "error", entity: "listener", id: "dot", field, code: "x", message });
    networkCore({ statuses: { [EDGE_ID]: edgeStatus() } }, [
      { method: "POST", path: "/listeners", status: 422, body: { error: { code: "validation", message: "validation failed", issues: [issue("bind", "the address is taken"), issue("tls.managed", "the name is taken")] } } },
    ]);
    renderApp("/new/listener");
    const form = await screen.findByRole("form", { name: "New listener" }, T);
    await user.type(within(form).getByLabelText(/^Name/), "DoT");
    await user.click(within(form).getByRole("radio", { name: "DNS over TLS" }));
    await user.type(within(form).getByLabelText(/^IP address/), "192.168.1.1");
    await user.type(within(form).getByLabelText(/^TLS name/), "dot.home.arpa");
    await user.click(within(form).getByRole("button", { name: "Create listener" }));
    await waitFor(() => expect(form.querySelector("[data-slot=error-summary]")).toHaveTextContent("the name is taken"), T);
    await user.click(within(form.querySelector<HTMLElement>("[data-slot=error-summary]")!).getByRole("link", { name: "TLS name" }));
    expect(within(form).getByLabelText(/^TLS name/)).toHaveFocus();
    await user.type(within(form).getByLabelText(/^TLS name/), "x");
    expect(within(form).queryByText("the name is taken")).toBeNull();
    expect(within(form).getAllByText("the address is taken").length).toBeGreaterThan(0);
    await user.type(within(form).getByLabelText(/^IP address/), "0");
    expect(within(form).queryByText("the address is taken")).toBeNull();
  });

  it("lists an edge a link named that is not there, so it can be cleared", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({ statuses: { [EDGE_ID]: edgeStatus() } });
    renderApp("/new/listener?edge=e-gone");
    const form = await screen.findByRole("form", { name: "New listener" }, T);
    const gone = await within(form).findByRole("checkbox", { name: "e-gone" }, T);
    expect(gone).toBeChecked();
    await user.type(within(form).getByLabelText(/^Name/), "LAN DNS");
    await user.type(within(form).getByLabelText(/^IP address/), "192.168.1.1");
    await user.click(within(form).getByRole("checkbox", { name: /gw <img/ }));
    await user.click(within(form).getByRole("button", { name: "Create listener" }));
    expect(await within(form).findByText("No edge has the id e-gone: clear it.", { selector: "p[role=alert]" }, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.click(gone);
    expect(within(form).queryByRole("checkbox", { name: "e-gone" })).toBeNull();
    await user.click(within(form).getByRole("button", { name: "Create listener" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ edges: [EDGE_ID] });
  });

  it("reads the IPv4-mapped wildcard as every IPv4 address, as core does", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({ listeners: [{ ...LISTENER, bind: "[::ffff:0.0.0.0]:443", interfaces: ["br0"] }], statuses: { [EDGE_ID]: edgeStatus() } });
    renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    expect(within(form).getByRole("radio", { name: "Every IPv4 address of the edge" })).toBeChecked();
    await user.click(within(form).getByRole("radio", { name: "One address" }));
    await user.type(within(form).getByLabelText(/^IP address/), "::ffff:0.0.0.0");
    await user.click(within(form).getByRole("button", { name: "Save listener" }));
    expect(await within(form).findByText("0.0.0.0 and :: mean every address: choose that option instead.", { selector: "p[role=alert]" }, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
  });

  it("keeps a saved every-address bind's spelling on an unrelated edit, and writes its own once the address changes", async () => {
    const user = userEvent.setup();
    const { calls } = networkCore({ listeners: [{ ...LISTENER, bind: "[::ffff:0.0.0.0]:443", interfaces: ["br0"] }], statuses: { [EDGE_ID]: edgeStatus() } });
    renderApp("/listeners/doh-lan");
    const form = await screen.findByRole("form", { name: "Edit listener" }, T);
    await user.clear(within(form).getByLabelText(/^Name/));
    await user.type(within(form).getByLabelText(/^Name/), "Renamed");
    await user.click(within(form).getByRole("button", { name: "Save listener" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ name: "Renamed", bind: "[::ffff:0.0.0.0]:443" });
    await user.click(await within(form).findByRole("radio", { name: "Every address of the edge (IPv4 and IPv6)" }, T));
    await user.click(within(form).getByRole("button", { name: "Save listener" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(2), T);
    expect(mutations(calls)[1]!.body).toMatchObject({ bind: "[::]:443" });
  });
});

describe("the mock core's listener check against core's contract", () => {
  // The page's tests read the check from a copy of core's logic (network/testing.ts listenerFit).
  // Its answers are held to core's document here, and the page words every code core states, so
  // neither can drift from core without a test failing.
  const ProblemCodes = (doc as unknown as { components: { schemas: { ProblemCode: { oneOf: { const: string }[] } } } }).components.schemas.ProblemCode.oneOf.map((o) => o.const);

  it("the tests' interface reports and saved checks are in core's shape (#7)", () => {
    expect(checkSchema({ $ref: "#/components/schemas/InterfacesView" }, INTERFACES, "interfaces")).toEqual([]);
    expect(checkSchema({ $ref: "#/components/schemas/InterfacesView" }, { ...INTERFACES, state: "unavailable" }, "interfaces")).toEqual([]);
    const flag = { id: "doh-lan", bind: "[::]:53", allowed: true, fit: { state: "problem", inventory: "ok", problems: [{ code: "interface_missing", detail: "br7" }] } };
    expect(checkSchema({ $ref: "#/components/schemas/ListenerFlag" }, flag, "listener")).toEqual([]);
    // Every code core states but a refused bind (said as "Refused") and a clash (only a draft's) is worded for a saved listener.
    for (const code of ProblemCodes.filter((c) => c !== "bind_not_permitted" && c !== "bind_conflict")) {
      const l = { ...listener, bind: "10.9.9.9:53", interfaces: ["x"] };
      expect(fitLine(l, { state: "problem", inventory: "ok", problems: [{ code: code as "interface_missing", detail: code === "address_missing" ? "10.9.9.9" : "x" }] }), code).toMatchObject({ tone: "problem" });
    }
  });

  it("answers in core's shape for each kind of report, and the page words every problem code core states", () => {
    const reports = [undefined, edgeStatus({ interfaces: INTERFACES }), edgeStatus({ interfaces: { ...INTERFACES, truncated: true } }), edgeStatus({ interfaces: { state: "never", items: [] } }), edgeStatus({ interfaces: INTERFACES }, { binds: ["192.168.1.1:53"] })];
    const drafts = [
      { bind: "192.168.1.1:53", interfaces: [] },
      { bind: "10.9.9.9:53", interfaces: ["eth9"] },
      { bind: "0.0.0.0:853", interfaces: ["br0"] },
    ];
    for (const st of reports)
      for (const d of drafts) {
        const fit = { edge: EDGE_ID, name: "gw", ...listenerFit(d, st) };
        expect(checkSchema({ $ref: "#/components/schemas/ListenerEdgeFit" }, fit, "fit")).toEqual([]);
      }
    const st = edgeStatus({ interfaces: INTERFACES });
    for (const code of ProblemCodes) {
      const c = checkDraftOnEdge(draft, edge, st, { state: "read", fit: { edge: EDGE_ID, name: "gw", state: "problem", inventory: "ok", problems: [{ code, detail: "x" }] } as ListenerEdgeFit }, []);
      expect(c.state).toBe("problem");
      expect(c.lines.some((l) => l.code === code && l.tone === "problem"), code).toBe(true);
    }
    // Core refuses the bind while the edge's list as last read permits anything: core's answer is said, not that list.
    const anything = edgeStatus({ interfaces: INTERFACES }, { binds: ["*"] });
    const refused = checkDraftOnEdge(draft, edge, anything, { state: "read", fit: { edge: EDGE_ID, name: "gw", state: "problem", inventory: "ok", problems: [{ code: "bind_not_permitted", detail: "192.168.1.1:53" }] } }, []);
    expect(refused.lines.find((l) => l.code === "bind_not_permitted")?.text).toMatch(/^Core says its own configuration does not permit 192\.168\.1\.1:53, so it would not open it\./);
  });
});

