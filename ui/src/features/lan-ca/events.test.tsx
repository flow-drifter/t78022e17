// The edges' side of a rotation as the page follows it: what each listener with a LAN CA
// certificate serves (`lanca.listeners`), and core's `lanca` and `lanca_served` events that say
// when it changed. Core keeps no previous root (#160): nothing waits for the listeners.
import { describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient } from "@tanstack/react-query";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5, capturedEvent } from "@/test/core-w5";
import { checkSchema, eventViolations } from "@/test/contract";
import { applyEvent, lancaEventOf } from "@/api/events";
import { qk } from "@/api/queries";
import type { ListenerCertView, SettingsView, UiEventFrame } from "@/api/types";
import { listenersBehind, replacedRoot, servedSummary } from "./rotation";
import { FRESH, OFFLINE, ROTATED, ROTATING, T, bodyOf, gets, lancaEvent, lancaEvents, pause, settingsNow, socket, staleOf } from "./testing";

/** The Edge certificates panel, and a listener's row in it. */
const panel = () => screen.getByRole("region", { name: "Edge certificates" });
const rowOf = (listener: string) => within(panel()).getByRole("link", { name: listener }).closest("tr")!;

describe("the lanca event names the root a rotation replaced", () => {
  it("captured: rotated names the new root and the one it replaced; it is the one kind core sends", () => {
    expect(lancaEvents.map((f) => f.data.event)).toEqual(["rotated"]);
    const rotated = lancaEvent("rotated").data;
    expect([rotated.root, rotated.previous, rotated.current]).toEqual([ROTATED.lanca.fingerprint, FRESH.lanca.fingerprint, ROTATED.lanca.fingerprint]);
    expect(lancaEventOf(rotated)).toEqual(rotated);
    expect(lancaEventOf({ ...rotated, event: "rotate" })).toBeNull();
    // No previous root is kept, so core has no "dropped" to report: the UI reads no such event,
    // and a frame with it is not one of core's.
    expect(lancaEventOf({ ...rotated, event: "previous_dropped" })).toBeNull();
    expect(eventViolations({ type: "lanca", data: { ...rotated, event: "previous_dropped" } })).toEqual([expect.stringMatching(/matches no variant/)]);
    expect(lancaEventOf({ event: "rotated", root: rotated.root, current: rotated.current })).toBeNull();
    expect(lancaEventOf(null)).toBeNull();
    expect(replacedRoot(rotated, ROTATED.lanca.fingerprint)).toBe(FRESH.lanca.fingerprint);
    expect(replacedRoot(rotated, FRESH.lanca.fingerprint)).toBeNull();
    expect(replacedRoot(undefined, ROTATED.lanca.fingerprint)).toBeNull();
  });

  it("a dirty draft's notice names the root another tab's rotation replaced", async () => {
    const user = userEvent.setup();
    let state: SettingsView = FRESH;
    mockApi([{ method: "GET", path: "/settings", pure: true, body: () => state }]);
    renderApp("/lan-ca");
    await user.type(await screen.findByLabelText("Zones", undefined, T), "other.example{Enter}");
    act(() => socket().open());
    state = ROTATING;
    act(() => socket().emit(lancaEvent("rotated")));
    const moved = await screen.findByTestId("lanca-moved", undefined, T);
    expect(moved).toHaveTextContent(`It is now ${ROTATING.lanca.fingerprint} for home.arpa, lan.example, replacing root ${FRESH.lanca.fingerprint}.`);
  });

  it("this tab's rotation names the root it replaced; lanca_served then shows the listener on the new root, with no notice to wait for", async () => {
    const user = userEvent.setup();
    let state: SettingsView = FRESH;
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => state },
      {
        method: "PUT",
        path: "/settings",
        body: () => {
          state = ROTATING;
          return bodyOf("PUT /settings lanca.zones (rotation)");
        },
      },
    ]);
    const { queryClient } = renderApp("/lan-ca");
    await user.type(await screen.findByLabelText("Zones", undefined, T), "lan.example{Enter}");
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    await user.click(await screen.findByRole("button", { name: "Make a new root" }, T));
    const done = await screen.findByTestId("lanca-rotated", undefined, T);
    expect(done).toHaveTextContent(`replacing root ${FRESH.lanca.fingerprint}`);
    expect(done).toHaveTextContent("Core no longer trusts the old root.");
    await waitFor(() => expect(within(rowOf("lan-dot")).getByText("Another root")).toBeInTheDocument(), T);
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    act(() => socket().open());
    // The edge re-issued: its report changed.
    state = ROTATED;
    act(() => socket().emit(capturedEvent("lanca_served")));
    await waitFor(() => expect(within(rowOf("lan-dot")).getByText("Current root")).toBeInTheDocument(), T);
    expect(panel()).toHaveTextContent("The one listener with a LAN CA certificate serves it from the current root.");
    // The new root stays held on the page; nothing "finished" is announced, since nothing waited.
    expect(screen.getByTestId("lanca-rotated")).toBeInTheDocument();
    expect(screen.queryByTestId("lanca-finished")).toBeNull();
    expect(screen.queryByTestId("lanca-blocked")).toBeNull();
  });
});

describe("what each listener serves", () => {
  it("says each state in words with what happens next: current, another root with its fingerprint, no certificate, edge offline", async () => {
    const of = (listener: string, state: ListenerCertView["state"], root: string | null = null): ListenerCertView => ({ edge_id: "e-5fe9fbe4", edge_name: "e1", listener, state, root });
    const view: SettingsView = {
      ...ROTATED,
      lanca: {
        ...ROTATED.lanca,
        listeners: [of("lan-dot", "current", ROTATED.lanca.fingerprint), of("lan-doh", "other_root", FRESH.lanca.fingerprint), of("guest-dot", "none"), { ...of("cabin-dot", "offline"), edge_id: "e-cabin", edge_name: "Cabin" }],
      },
    };
    mockApi([{ method: "GET", path: "/settings", body: view }]);
    renderApp("/lan-ca");
    const table = await within(await screen.findByRole("region", { name: "Edge certificates" }, T)).findByRole("table", { name: "Listener certificates, by edge" }, T);
    expect(within(table).getAllByRole("row")).toHaveLength(5);
    expect(panel()).toHaveTextContent("1 of 4 listeners serve a certificate from the current root; 1 on another root, 1 without a certificate yet, 1 on an edge that is offline.");
    expect(within(rowOf("lan-dot")).getByText("Current root")).toBeInTheDocument();
    const other = rowOf("lan-doh");
    expect(within(other).getByText("Another root")).toBeInTheDocument();
    // In words beside it, not in a tooltip; the root it names is whole.
    expect(other).toHaveTextContent(FRESH.lanca.fingerprint);
    expect(other).toHaveTextContent(/Core cannot reach the listener meanwhile/);
    expect(within(rowOf("guest-dot")).getByText("No certificate yet")).toBeInTheDocument();
    const offline = rowOf("cabin-dot");
    expect(within(offline).getByText("Edge offline")).toBeInTheDocument();
    expect(offline).toHaveTextContent(/When the edge reconnects it gets a certificate from the root that is current at that time/);
    expect(within(offline).getByRole("link", { name: "Cabin" })).toHaveAttribute("href", "/edges/e-cabin");
    expect(within(offline).getByRole("link", { name: "cabin-dot" })).toHaveAttribute("href", "/listeners/cabin-dot");
    // The same counts as units.
    expect(listenersBehind(view.lanca.listeners).map((l) => l.listener)).toEqual(["lan-doh", "guest-dot", "cabin-dot"]);
    expect(servedSummary([])).toMatchObject({ ok: true });
    expect(servedSummary(view.lanca.listeners.slice(0, 1))).toEqual({ ok: true, text: "The one listener with a LAN CA certificate serves it from the current root." });
    expect(servedSummary([of("a", "current"), of("b", "current")]).text).toBe("All 2 listeners with a LAN CA certificate serve it from the current root.");
    // A state this version does not know (one core added since) is counted as not known, never an empty "; .".
    expect(servedSummary([of("a", "current"), of("b", "renewing" as never)]).text).toBe("1 of 2 listeners serve a certificate from the current root; 1 whose state is not known.");
  });

  it("an offline edge's listener is 'not known', and it does not keep the zones from changing", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "GET", path: "/settings", body: OFFLINE }]);
    renderApp("/lan-ca");
    await screen.findByRole("region", { name: "Edge certificates" }, T);
    const row = rowOf("lan-dot");
    expect(within(row).getByText("Edge offline")).toBeInTheDocument();
    expect(row).toHaveTextContent(/when the edge reconnects/i);
    expect(screen.queryByTestId("lanca-blocked")).toBeNull();
    await user.type(screen.getByLabelText("Zones"), "other.example{Enter}");
    expect(screen.getByRole("button", { name: /Change zones/ })).toBeEnabled();
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    expect(within(within(dialog).getByRole("list", { name: "Listeners not on the current root now" })).getByRole("listitem")).toHaveTextContent("lan-dot on e1: edge offline");
    expect(dialog).toHaveTextContent("an offline one when it reconnects");
  });

  it("the confirmation lists no listeners when every one is on the current root", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "GET", path: "/settings", body: ROTATED }]);
    renderApp("/lan-ca");
    await user.type(await screen.findByLabelText("Zones", undefined, T), "other.example{Enter}");
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    expect(within(dialog).queryByTestId("lanca-behind")).toBeNull();
  });

  it("lanca_served reads the LAN CA view again, so a listener's progress shows without polling; an edge's status events read nothing of it", async () => {
    const two: SettingsView = { ...ROTATING, lanca: { ...ROTATING.lanca, listeners: [...ROTATING.lanca.listeners, { ...ROTATING.lanca.listeners[0]!, listener: "lan-doh" }] } };
    let state: SettingsView = two;
    const { calls } = mockApi([{ method: "GET", path: "/settings", body: () => state }]);
    const { queryClient } = renderApp("/lan-ca");
    await screen.findByRole("region", { name: "Edge certificates" }, T);
    expect(within(rowOf("lan-doh")).getByText("Another root")).toBeInTheDocument();
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    act(() => socket().open());
    // The socket's first open reads the settings once more (events keep them fresh: keptByEvents).
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    const n = gets(calls, "/settings").length;
    // The edge's sessions and heartbeats change nothing here: core sends lanca_served for a
    // session that starts or ends, too.
    const frames = W5.events.edge_status as Extract<UiEventFrame, { type: "edge_status" }>[];
    for (const event of ["hello", "heartbeat", "session_ended"]) act(() => socket().emit(frames.find((f) => f.data.event === event)!));
    await pause(300);
    expect(gets(calls, "/settings")).toHaveLength(n);
    // The edge's lan-doh listener now serves a certificate from the current root.
    state = { ...two, lanca: { ...two.lanca, listeners: [two.lanca.listeners[0]!, { ...two.lanca.listeners[1]!, state: "current", root: two.lanca.fingerprint }] } };
    const frame = capturedEvent("lanca_served");
    expect(frame.data).toEqual({ edges: [ROTATING.lanca.listeners[0]!.edge_id], edges_truncated: false, reports: 1 });
    act(() => socket().emit(frame));
    await waitFor(() => expect(within(rowOf("lan-doh")).getByText("Current root")).toBeInTheDocument(), T);
    expect(within(rowOf("lan-dot")).getByText("Another root")).toBeInTheDocument();
    expect(gets(calls, "/settings")).toHaveLength(n + 1);
    // No timer reads the settings while listeners are behind (the clock is synchronised).
    const settings = queryClient.getQueryCache().find({ queryKey: qk.settings, exact: true })!;
    const interval = (settings.observers[0]!.options as { refetchInterval?: unknown }).refetchInterval;
    expect(typeof interval === "function" ? (interval as (q: unknown) => unknown)(settings) : interval).toBe(false);
    const qc = new QueryClient();
    const keys = [qk.settings, qk.identity, qk.edges, qk.dnssecQueue, ["alerts"]];
    for (const k of keys) qc.setQueryData(k, {});
    applyEvent(qc, frame);
    expect(staleOf(qc, keys)).toEqual(["settings"]);
    // An edge's status event marks the edges, never the settings.
    const other = new QueryClient();
    for (const k of keys) other.setQueryData(k, {});
    applyEvent(other, frames.find((f) => f.data.event === "session_ended")!);
    expect(staleOf(other, keys)).toEqual(["edges"]);
  });

  it("a lanca event reads the settings and the identity again, nothing else (unit)", () => {
    expect(lancaEvent("rotated").data.current).toBe(ROTATED.lanca.fingerprint);
    for (const f of lancaEvents) expect(checkSchema({ $ref: "#/components/schemas/UiEventFrame" }, f)).toEqual([]);
    const qc = new QueryClient();
    const keys = [qk.settings, qk.identity, qk.edges, ["alerts"], qk.config("listeners")];
    for (const k of keys) qc.setQueryData(k, {});
    applyEvent(qc, lancaEvent("rotated"));
    const stale = keys.filter((k) => qc.getQueryCache().find({ queryKey: k, exact: true })?.state.isInvalidated).map((k) => k.join("/"));
    expect(stale).toEqual(["settings", "identity"]);
  });

  it("a lanca_served during the first settings read isn't undone by that read's older answer (Codex)", async () => {
    let release: ((s: SettingsView) => void) | undefined;
    let n = 0;
    const { calls } = mockApi([{ method: "GET", path: "/settings", body: () => (++n === 1 ? new Promise<SettingsView>((r) => (release = r)) : ROTATED) }]);
    const { queryClient } = renderApp("/lan-ca");
    await waitFor(() => expect(release).toBeDefined(), T);
    act(() => socket().open());
    // The read's answer was made while the listener still served the old root; the edge's report
    // arrives while it is out.
    act(() => socket().emit(capturedEvent("lanca_served")));
    await act(async () => release!(ROTATING));
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    await pause(100);
    expect(gets(calls, "/settings").length).toBeGreaterThan(1);
    expect(settingsNow(queryClient)?.lanca.listeners.map((l) => l.state)).toEqual(["current"]);
    expect(within(rowOf("lan-dot")).getByText("Current root")).toBeInTheDocument();
  });
});
