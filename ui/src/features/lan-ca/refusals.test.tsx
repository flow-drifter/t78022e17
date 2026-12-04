// What core refuses of a zones change, each in words with its action: a root replaced meanwhile,
// names the zones would orphan, zones it won't take, and its clock. What the listeners serve is
// never a refusal (#160): core's `409 conflict` for a previous root in use is gone.
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import { contractViolations, refusalViolations } from "@/test/contract";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations, reply } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { captured } from "@/test/core-w5";
import { LANCA_ROOT_CHANGED, StaleRoot, qk } from "@/api/queries";
import { ApiError } from "@/api/errors";
import type { SettingsView } from "@/api/types";
import { CLOCK_POLL_MS, clockPoll, normalizeZones, rotationBlocked, sameZones, zonesRefusal } from "./rotation";
import { FRESH, OFFLINE, ROTATING, T, UNSYNCED, apiError, bodyOf, gets, intervalsOf, messageOf, polls, settingsNow } from "./testing";

describe("PUT settings' 409 for a replaced root, with its words and action", () => {
  it("captured: a replaced root is `lanca_root_changed`; core has no 409 for listeners that are behind", () => {
    expect(captured("PUT /settings lanca.zones (replaced root)")).toMatchObject({ status: 409, body: { error: { code: LANCA_ROOT_CHANGED } } });
    expect(captured("PUT /settings lanca.zones (stale rotate_from)")).toMatchObject({ status: 409, body: { error: { code: LANCA_ROOT_CHANGED } } });
    const err = (key: string) => {
      const b = bodyOf(key) as { error: { code: string; message: string } };
      return new ApiError(captured(key).status, b.error.code, b.error.message);
    };
    // Told apart by the code alone, not by the root core has now.
    expect(zonesRefusal(err("PUT /settings lanca.zones (replaced root)")).kind).toBe("stale");
    expect(zonesRefusal(new StaleRoot(err("PUT /settings lanca.zones (replaced root)"), null)).kind).toBe("stale");
    // A `409 conflict` is not one of core's answers to a zones change any more: it reads as any other refusal.
    expect(zonesRefusal(new ApiError(409, "conflict", "the previous LAN CA root is still in use")).kind).toBe("other");
    expect(zonesRefusal(new ApiError(409, "busy", "something else")).kind).toBe("other");
    // The mocks' contract: a change from a state whose listener is on another root, or offline, passes, and a mock answering `conflict` fails.
    const lookup = (view: SettingsView) => (p: string) => (p === "/settings" ? view : undefined);
    for (const view of [ROTATING, OFFLINE]) {
      expect(contractViolations("PUT", "/settings", new URLSearchParams(), { lanca: { zones: ["home.arpa"], rotate_from: view.lanca.fingerprint } }, lookup(view))).toEqual([]);
    }
    expect(refusalViolations("PUT", "/settings", 409, { error: { code: "conflict", message: "in use" } })).toEqual([expect.stringMatching(/core's 409 has code lanca_root_changed or settings_changed/)]);
  });

  it("lanca_root_changed: names the root core has now, once, and Reload settings puts the draft on it to decide again", async () => {
    const user = userEvent.setup();
    let state: SettingsView = FRESH;
    // After core's refusal: the read that tells the root core has now answers, the reads after it
    // wait until released (the page names the root from that first read at once).
    let afterRefusal = 0;
    let release: (() => void) | null = null;
    const { calls } = mockApi([
      {
        method: "GET",
        path: "/settings",
        body: () => (afterRefusal > 0 && afterRefusal++ > 1 && !release ? new Promise<SettingsView>((r) => (release = () => r(state))) : state),
      },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: () => {
          // Another tab's rotation committed between this page's read and its save.
          state = ROTATING;
          afterRefusal = 1;
          return reply(409, bodyOf("PUT /settings lanca.zones (replaced root)"));
        },
      },
    ]);
    renderApp("/lan-ca");
    const zones = await screen.findByLabelText("Zones", undefined, T);
    await user.type(zones, "other.example{Enter}");
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    await user.click(await screen.findByRole("button", { name: "Make a new root" }, T));
    const refusal = await screen.findByTestId("lanca-refusal", undefined, T);
    expect(refusal).toHaveTextContent("The LAN CA root changed since you started editing");
    expect(refusal).toHaveTextContent(messageOf("PUT /settings lanca.zones (replaced root)"));
    await waitFor(() => expect(refusal).toHaveTextContent(`now ${ROTATING.lanca.fingerprint} for home.arpa, lan.example`), T);
    // Named from the read right after the refusal, while the next one is still out.
    expect(release).not.toBeNull();
    await act(async () => release!());
    expect(screen.queryByTestId("lanca-moved")).toBeNull();
    expect(screen.getByRole("button", { name: /Change zones/ })).toBeDisabled();
    const reads = gets(calls, "/settings").length;
    await user.click(within(refusal).getByRole("button", { name: "Reload settings" }));
    await waitFor(() => expect(screen.queryByTestId("lanca-refusal")).toBeNull(), T);
    expect(gets(calls, "/settings").length).toBeGreaterThan(reads);
    // The draft is core's zones now, from the root core has: nothing to send until the admin decides.
    expect(within(zones.parentElement!).queryByText("other.example")).toBeNull();
    expect(within(zones.parentElement!).getByText("lan.example")).toBeInTheDocument();
    expect(screen.queryByTestId("lanca-moved")).toBeNull();
    expect(screen.getByRole("button", { name: /Change zones/ })).toBeDisabled();
    expect(mutations(calls)).toHaveLength(1);
  });

});

describe("Reload settings after a replaced root, when the settings can't be read", () => {
  it("keeps the refusal and says the reload failed; the draft stays off the replaced root; a later reload that reads them rebases", async () => {
    const user = userEvent.setup();
    let failing = false;
    let state: SettingsView = FRESH;
    const { calls } = mockApi([
      { method: "GET", path: "/settings", body: () => (failing ? Promise.reject(new TypeError("Failed to fetch")) : state) },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: () => {
          // Another tab's rotation committed; core can't be reached right after.
          state = ROTATING;
          failing = true;
          return reply(409, bodyOf("PUT /settings lanca.zones (replaced root)"));
        },
      },
    ]);
    const { queryClient } = renderApp("/lan-ca");
    const zones = await screen.findByLabelText("Zones", undefined, T);
    await user.type(zones, "other.example{Enter}");
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    await user.click(await screen.findByRole("button", { name: "Make a new root" }, T));
    const refusal = await screen.findByTestId("lanca-refusal", undefined, T);
    expect(refusal).toHaveTextContent("The LAN CA root changed since you started editing");
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    // The page still has the replaced root (nothing newer could be read).
    expect(settingsNow(queryClient)?.lanca.fingerprint).toBe(FRESH.lanca.fingerprint);
    const reads = gets(calls, "/settings").length;
    await user.click(within(refusal).getByRole("button", { name: "Reload settings" }));
    await waitFor(() => expect(gets(calls, "/settings").length).toBeGreaterThan(reads), T);
    await waitFor(() => expect(within(screen.getByTestId("lanca-refusal")).getByRole("button", { name: "Reload settings" })).toBeEnabled(), T);
    expect(screen.getByTestId("lanca-refusal")).toHaveTextContent("The LAN CA root changed since you started editing");
    expect(screen.getByTestId("lanca-refusal")).toHaveTextContent(/Couldn't read the settings: .*Try Reload settings again/);
    // The draft is the admin's still, and no change can go out from the replaced root.
    expect(within(zones.parentElement!).getByText("other.example")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Change zones/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Change zones/ })).toHaveAttribute("title", "Reload the settings first.");
    expect(mutations(calls)).toHaveLength(1);
    // Core is back: Reload settings puts the draft on the root core has now.
    failing = false;
    await user.click(within(screen.getByTestId("lanca-refusal")).getByRole("button", { name: "Reload settings" }));
    await waitFor(() => expect(screen.queryByTestId("lanca-refusal")).toBeNull(), T);
    expect(within(zones.parentElement!).queryByText("other.example")).toBeNull();
    expect(within(zones.parentElement!).getByText("lan.example")).toBeInTheDocument();
    expect(screen.queryByTestId("lanca-moved")).toBeNull();
  });
});

describe("core's refusals in words", () => {
  it("shows core's 409 for a root replaced meanwhile as 'changed elsewhere', with core's words and the root it has now", async () => {
    const user = userEvent.setup();
    let state: SettingsView = FRESH;
    const { calls } = mockApi([
      { method: "GET", path: "/settings", body: () => state },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: () => {
          // Another tab's rotation committed between this page's read and its save.
          state = ROTATING;
          return reply(409, bodyOf("PUT /settings lanca.zones (replaced root)"));
        },
      },
    ]);
    renderApp("/lan-ca");
    await user.type(await screen.findByLabelText("Zones", undefined, T), "other.example{Enter}");
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    await user.click(await screen.findByRole("button", { name: "Make a new root" }, T));
    const refusal = await screen.findByTestId("lanca-refusal", undefined, T);
    expect(refusal).toHaveTextContent("The LAN CA root changed since you started editing");
    expect(refusal).toHaveTextContent(messageOf("PUT /settings lanca.zones (replaced root)"));
    expect(refusal).toHaveTextContent(/Nothing was changed: reload the settings and decide again/);
    expect(refusal).not.toHaveTextContent("still in use");
    expect(mutations(calls)[0]!.body).toMatchObject({ lanca: { rotate_from: FRESH.lanca.fingerprint } });
    // The refusal names the root core has now (read right after) and says it once.
    await waitFor(() => expect(refusal).toHaveTextContent(ROTATING.lanca.fingerprint), T);
    expect(screen.queryByTestId("lanca-moved")).toBeNull();
  });

  it("shows core's 422 in words: the names to move first (with the two-step path), or zones core won't take", async () => {
    const user = userEvent.setup();
    let answer = "PUT /settings lanca.zones (orphans)";
    mockApi([
      { method: "GET", path: "/settings", body: FRESH },
      // The listeners can't be read, so the page doesn't know the names in use and offers the
      // change: core's refusal names them. (When it knows them it says so before the change:
      // features/lan-ca/lan-ca.test.tsx.)
      { method: "GET", path: "/listeners", status: 500, body: { error: { code: "internal", message: "the listeners can't be read" } } },
      { method: "PUT", path: "/settings", refuses: true, body: () => reply(422, bodyOf(answer)) },
    ]);
    renderApp("/lan-ca");
    const zones = await screen.findByLabelText("Zones", undefined, T);
    await user.click(within(zones.parentElement!).getByRole("button", { name: /home\.arpa/ }));
    await user.type(zones, "lan.example{Enter}");
    await waitFor(() => expect(screen.getByRole("button", { name: /Change zones/ })).toBeEnabled(), T);
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    await user.click(await screen.findByRole("button", { name: "Make a new root" }, T));
    let refusal = await screen.findByTestId("lanca-refusal", undefined, T);
    expect(refusal).toHaveTextContent("Names to move first");
    expect(refusal).toHaveTextContent("dns.home.arpa (listener lan-dot)");
    expect(refusal).toHaveTextContent(/add the new zone next to the old one, rename, then remove the old zone/);
    // The draft stays for another try.
    answer = "PUT /settings lanca.zones (public suffix)";
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    await user.click(await screen.findByRole("button", { name: "Make a new root" }, T));
    await waitFor(() => expect(screen.getByTestId("lanca-refusal")).toHaveTextContent("Core refused the zones"), T);
    refusal = screen.getByTestId("lanca-refusal");
    expect(refusal).toHaveTextContent(/is a public suffix/);
    expect(refusal).not.toHaveTextContent(/two steps|next to the old one/);
  });

  it("tells core's refusals apart: replaced root, clock, orphans, others; only the clock keeps a change from being offered (unit)", () => {
    expect(captured("PUT /settings lanca.zones (replaced root)").status).toBe(409);
    // A 409 is a replaced root only when the root core has now isn't the one named (useRotateLanca).
    expect(zonesRefusal(new StaleRoot(apiError("PUT /settings lanca.zones (replaced root)"), ROTATING)).kind).toBe("stale");
    expect(zonesRefusal(apiError("PUT /settings lanca.zones (clock not synchronised)")).kind).toBe("clock");
    expect(zonesRefusal(apiError("PUT /settings lanca.zones (orphans)")).kind).toBe("orphans");
    expect(zonesRefusal(apiError("PUT /settings lanca.zones (public suffix)")).kind).toBe("other");
    expect(zonesRefusal(apiError("PUT /settings lanca.zones (no rotate_from)")).kind).toBe("other");
    expect(rotationBlocked(FRESH.lanca)).toBeNull();
    // A listener on another root, or an offline edge, blocks nothing.
    expect(rotationBlocked(ROTATING.lanca)).toBeNull();
    expect(rotationBlocked(OFFLINE.lanca)).toBeNull();
    expect(rotationBlocked(UNSYNCED.lanca)).toBe("clock");
    expect(sameZones(["Home.Arpa."], ["home.arpa"])).toBe(true);
    expect(sameZones(["home.arpa"], ["home.arpa", "lan"])).toBe(false);
    expect(normalizeZones([" A.example. ", "a.example", ""])).toEqual(["a.example"]);
  });
});

describe("while core's clock isn't synchronised", () => {
  it("offers no change while core's clock isn't synchronised and says why; a 503 meanwhile shows core's words", async () => {
    const user = userEvent.setup();
    expect(UNSYNCED.lanca.clock_synced).toBe(false);
    mockApi([{ method: "GET", path: "/settings", body: UNSYNCED }]);
    const first = renderApp("/lan-ca");
    const clock = await screen.findByTestId("lanca-clock", undefined, T);
    expect(clock).toHaveTextContent("Core's clock isn't synchronised yet");
    expect(clock).toHaveTextContent(/NTP/);
    await user.type(screen.getByLabelText("Zones"), "lan.example{Enter}");
    expect(screen.getByRole("button", { name: /Change zones/ })).toBeDisabled();
    expect(screen.queryByTestId("lanca-blocked")).toBeNull();
    first.unmount();
    // Synchronised when the page read it, not by the save: core's 503.
    mockApi([
      { method: "GET", path: "/settings", body: FRESH },
      { method: "PUT", path: "/settings", refuses: true, body: () => reply(503, bodyOf("PUT /settings lanca.zones (clock not synchronised)")) },
    ]);
    renderApp("/lan-ca");
    await user.type(await screen.findByLabelText("Zones", undefined, T), "lan.example{Enter}");
    expect(screen.queryByTestId("lanca-clock")).toBeNull();
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    await user.click(await screen.findByRole("button", { name: "Make a new root" }, T));
    const refusal = await screen.findByTestId("lanca-refusal", undefined, T);
    expect(refusal).toHaveTextContent("Core's clock isn't synchronised yet");
    expect(refusal).toHaveTextContent(messageOf("PUT /settings lanca.zones (clock not synchronised)"));
  });

  it("polls while clock_synced is false and stops once it is; the change is offered then", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      let state: SettingsView = UNSYNCED;
      const { calls } = mockApi([{ method: "GET", path: "/settings", body: () => state }]);
      const { queryClient } = renderApp("/lan-ca");
      await screen.findByTestId("lanca-clock", undefined, T);
      await user.type(screen.getByLabelText("Zones"), "lan.example{Enter}");
      expect(screen.getByRole("button", { name: /Change zones/ })).toBeDisabled();
      expect(polls(queryClient, qk.settings)).toEqual([CLOCK_POLL_MS]);
      const n = gets(calls, "/settings").length;
      await act(() => vi.advanceTimersByTimeAsync(CLOCK_POLL_MS + 100));
      await waitFor(() => expect(gets(calls, "/settings").length).toBe(n + 1), T);
      expect(screen.getByTestId("lanca-clock")).toBeInTheDocument();
      state = { ...UNSYNCED, lanca: { ...UNSYNCED.lanca, clock_synced: true } };
      await act(() => vi.advanceTimersByTimeAsync(CLOCK_POLL_MS + 100));
      await waitFor(() => expect(screen.queryByTestId("lanca-clock")).toBeNull(), T);
      expect(screen.getByRole("button", { name: /Change zones/ })).toBeEnabled();
      expect(polls(queryClient, qk.settings)).toEqual([]);
      const m = gets(calls, "/settings").length;
      await act(() => vi.advanceTimersByTimeAsync(3 * CLOCK_POLL_MS));
      expect(gets(calls, "/settings").length).toBe(m);
    } finally {
      vi.useRealTimers();
    }
  });

  it("polls only for a view read that says the clock isn't synchronised (unit)", () => {
    expect(clockPoll(UNSYNCED)).toBe(CLOCK_POLL_MS);
    expect(clockPoll(FRESH)).toBe(false);
    // Nothing read yet (or no LAN CA view): no polling of its own.
    expect(clockPoll(undefined)).toBe(false);
    expect(clockPoll({ ...FRESH, lanca: undefined })).toBe(false);
  });

  it("doesn't poll a synchronised core's settings", async () => {
    mockApi([{ method: "GET", path: "/settings", body: FRESH }]);
    const { queryClient } = renderApp("/lan-ca");
    await screen.findByLabelText("Zones", undefined, T);
    expect(intervalsOf(queryClient, qk.settings).length).toBeGreaterThan(0);
    expect(polls(queryClient, qk.settings)).toEqual([]);
  });
});
