// A zones change on the LAN CA page: what is sent (the zones and the root they replace), what
// core's answer means, and what the page concludes when the answer is lost or the root changed
// under a draft.
import { describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations, reply } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { qk } from "@/api/queries";
import { ApiError } from "@/api/errors";
import type { SettingsView } from "@/api/types";
import { answerLost, rotationSteps, zonesRefusal } from "./rotation";
import { bootstrap, FRESH, ROTATED, ROTATING, T, bodyOf, lancaEvent, pause, rotate, settingsNow, socket, withWeb } from "./testing";

describe("the current root and a zones change", () => {
  it("shows the current root: fingerprint, zones, when it was made and its downloads", async () => {
    mockApi([{ method: "GET", path: "/settings", body: FRESH }]);
    renderApp("/lan-ca");
    const root = await screen.findByRole("region", { name: "Current root" }, T);
    expect(within(root).getByText(FRESH.lanca.fingerprint)).toBeInTheDocument();
    expect(within(root).getByText("home.arpa")).toBeInTheDocument();
    expect(within(root).getByRole("link", { name: /DER/ })).toHaveAttribute("href", "https://core.example:8444" + FRESH.lanca.download);
    expect(within(root).getByRole("link", { name: /PEM/ })).toHaveAttribute("href", "https://core.example:8444/lanca/ca.pem");
    expect(within(root).queryByText("—")).toBeNull();
    // The edge's DoT and DoH serve certificates from this root: nothing is behind.
    const edges = screen.getByRole("region", { name: "Edge certificates" });
    expect(edges).toHaveTextContent("Every edge serves its certificates from the current root.");
    const rows = within(edges).getAllByRole("link", { name: "e1" }).map((l) => l.closest("tr")!);
    expect(rows).toHaveLength(2);
    for (const row of rows) expect(within(row).getByText("Current root")).toBeInTheDocument();
  });

  it("changes the zones after a warning: one PUT of lanca.zones with the root it replaces, then the new root and what each edge serves; nothing holds up the next change", async () => {
    const user = userEvent.setup();
    let state: SettingsView = FRESH;
    const { calls } = mockApi([
      // The contract reads the LAN CA core has now from it (`pure`): rotate_from must name it.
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
    renderApp("/lan-ca");
    const button = await screen.findByRole("button", { name: /Change zones/ }, T);
    // Nothing to change yet; the same zones written otherwise are no change either.
    expect(button).toBeDisabled();
    const zones = screen.getByLabelText("Zones");
    await user.type(zones, "HOME.ARPA.{Enter}");
    expect(button).toBeDisabled();
    await user.type(zones, "lan.example{Enter}");
    await waitFor(() => expect(button).toBeEnabled(), T);
    // The warning says what a change does before it is made.
    const warning = screen.getByRole("list", { name: "What a zones change does" });
    for (const t of rotationSteps(FRESH.settings.web)) expect(within(warning).getByText(t)).toBeInTheDocument();
    await user.click(button);
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    expect(within(dialog).getByText(/a new CA root/i, { selector: "li" })).toBeInTheDocument();
    expect(within(dialog).getByText("home.arpa, lan.example")).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.click(within(dialog).getByRole("button", { name: "Make a new root" }));
    const done = await screen.findByTestId("lanca-rotated", undefined, T);
    const sent = mutations(calls).filter((c) => c.path === "/settings");
    expect(sent).toHaveLength(1);
    expect(sent[0]!.body).toEqual({ lanca: { zones: ["home.arpa", "lan.example"], rotate_from: FRESH.lanca.fingerprint } });
    expect(done).toHaveTextContent(ROTATING.lanca.fingerprint);
    expect(done).toHaveTextContent(/trust it on every device/);
    // The draft is now the zones as core keeps them.
    expect(within(zones.parentElement!).queryByText("HOME.ARPA.")).toBeNull();
    expect(within(zones.parentElement!).getByText("lan.example")).toBeInTheDocument();
    // The settings read again: the edge still serves certificates from the old root.
    const edges = screen.getByRole("region", { name: "Edge certificates" });
    const edge = ROTATING.lanca.listeners[0]!.edge_id;
    await waitFor(() => expect(within(edges).getAllByText("Another root")).toHaveLength(2), T);
    for (const link of within(edges).getAllByRole("link", { name: "e1" })) {
      expect(link).toHaveAttribute("href", `/new/edge/${edge}`);
      expect(within(link.closest("tr")!).getByText(FRESH.lanca.fingerprint)).toBeInTheDocument();
    }
    expect(edges).toHaveTextContent("0 of 2 certificates are from the current root; 2 on another root.");
    // Its own rotation is no change "elsewhere": the draft is based on the new root.
    expect(screen.queryByTestId("lanca-moved")).toBeNull();
    // An edge behind holds nothing up (#160): another change can be made at once, and its
    // confirmation names it without stopping it.
    await waitFor(() => expect(done).toHaveFocus(), T);
    await user.type(zones, "more.example{Enter}");
    await waitFor(() => expect(screen.getByRole("button", { name: /Change zones/ })).toBeEnabled(), T);
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    const again = await screen.findByRole("alertdialog", undefined, T);
    expect(within(again).getByText("home.arpa, lan.example, more.example")).toBeInTheDocument();
    const behind = within(again).getByRole("list", { name: "Certificates not from the current root now" });
    expect(within(behind).getAllByRole("listitem").map((li) => li.textContent)).toEqual(["DNS over HTTPS on e1: another root", "DNS over TLS on e1: another root"]);
    expect(again).toHaveTextContent("This does not hold the change up.");
    expect(within(again).getByRole("button", { name: "Make a new root" })).toBeEnabled();
  });
});

describe("a draft and the root it was edited against", () => {
  it("a dirty draft whose root another change replaced says so and sends nothing until Reload or Keep my zones", async () => {
    const user = userEvent.setup();
    let state: SettingsView = FRESH;
    const { calls } = mockApi([
      // The contract reads the LAN CA core has now from it (`pure`): rotate_from must name it.
      { method: "GET", path: "/settings", pure: true, body: () => state },
      // Core's answer: a new root for the zones sent (a root still the one named would be "kept"),
      // which is the root core has from then on.
      {
        method: "PUT",
        path: "/settings",
        body: () => {
          state = { ...ROTATED, lanca: { ...ROTATED.lanca, fingerprint: `SHA256:${"2".repeat(64)}`, zones: ["home.arpa", "other.example"] } };
          return state;
        },
      },
    ]);
    renderApp("/lan-ca");
    const zones = await screen.findByLabelText("Zones", undefined, T);
    await user.type(zones, "other.example{Enter}");
    // Another tab's rotation: core's `lanca` event reads the settings again.
    state = { ...ROTATED, lanca: { ...ROTATED.lanca } };
    act(() => socket().open());
    act(() => socket().emit(lancaEvent("rotated")));
    const moved = await screen.findByTestId("lanca-moved", undefined, T);
    expect(moved).toHaveTextContent(ROTATED.lanca.fingerprint);
    expect(moved).toHaveTextContent("home.arpa, lan.example");
    // The draft stays; no change is offered against a root the admin hasn't seen.
    expect(within(zones.parentElement!).getByText("other.example")).toBeInTheDocument();
    const button = screen.getByRole("button", { name: /Change zones/ });
    expect(button).toBeDisabled();
    await user.click(within(moved).getByRole("button", { name: "Keep my zones" }));
    expect(screen.queryByTestId("lanca-moved")).toBeNull();
    expect(within(zones.parentElement!).getByText("other.example")).toBeInTheDocument();
    expect(button).toBeEnabled();
    await user.click(button);
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    expect(dialog).toHaveTextContent(`replacing root ${ROTATED.lanca.fingerprint}`);
    await user.click(within(dialog).getByRole("button", { name: "Make a new root" }));
    await screen.findByTestId("lanca-rotated", undefined, T);
    expect(mutations(calls)).toHaveLength(1);
    expect(mutations(calls)[0]!.body).toEqual({ lanca: { zones: ["home.arpa", "other.example"], rotate_from: ROTATED.lanca.fingerprint } });
  });

  it("its own rotation shows at once from core's answer, before the settings are read again", async () => {
    const user = userEvent.setup();
    let release: (() => void) | null = null;
    let rotated = false;
    mockApi([
      {
        method: "GET",
        path: "/settings",
        pure: true,
        // After the rotation, the read is held: the page has only core's answer meanwhile.
        body: () => (rotated ? new Promise((ok) => (release = () => ok(ROTATING))) : FRESH),
      },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: () => {
          rotated = true;
          return bodyOf("PUT /settings lanca.zones (rotation)");
        },
      },
    ]);
    renderApp("/lan-ca");
    const zones = await screen.findByLabelText("Zones", undefined, T);
    await user.type(zones, "lan.example{Enter}");
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    await user.click(await screen.findByRole("button", { name: "Make a new root" }, T));
    await screen.findByTestId("lanca-rotated", undefined, T);
    await waitFor(() => expect(release).not.toBeNull(), T);
    const root = screen.getByRole("region", { name: "Current root" });
    expect(within(root).getByText(ROTATING.lanca.fingerprint)).toBeInTheDocument();
    expect(within(zones.parentElement!).getByText("lan.example")).toBeInTheDocument();
    expect(screen.queryByTestId("lanca-moved")).toBeNull();
    act(() => release!());
    expect(await within(screen.getByRole("region", { name: "Edge certificates" })).findAllByText("Another root", undefined, T)).toHaveLength(2);
    expect(within(zones.parentElement!).getByText("lan.example")).toBeInTheDocument();
  });

  it("Reload drops the draft for the zones of the root core has now; a clean form follows a new root by itself", async () => {
    const user = userEvent.setup();
    let state: SettingsView = FRESH;
    mockApi([{ method: "GET", path: "/settings", body: () => state }]);
    const { queryClient } = renderApp("/lan-ca");
    const zones = await screen.findByLabelText("Zones", undefined, T);
    // Clean: it follows.
    state = ROTATED;
    await act(() => queryClient.invalidateQueries({ queryKey: qk.settings }));
    await waitFor(() => expect(within(zones.parentElement!).getByText("lan.example")).toBeInTheDocument(), T);
    expect(screen.queryByTestId("lanca-moved")).toBeNull();
    // Dirty: it says so; Reload takes the current zones.
    await user.type(zones, "x.example{Enter}");
    state = { ...FRESH, lanca: { ...FRESH.lanca, fingerprint: "SHA256:" + "1".repeat(64), zones: ["home.arpa", "y.example"] } };
    await act(() => queryClient.invalidateQueries({ queryKey: qk.settings }));
    const moved = await screen.findByTestId("lanca-moved", undefined, T);
    await user.click(within(moved).getByRole("button", { name: "Reload" }));
    expect(screen.queryByTestId("lanca-moved")).toBeNull();
    expect(within(zones.parentElement!).getByText("y.example")).toBeInTheDocument();
    expect(within(zones.parentElement!).queryByText("x.example")).toBeNull();
    expect(screen.getByRole("button", { name: /Change zones/ })).toBeDisabled();
  });

  it("Undo after another change replaced the root drops the draft and its base: nothing is left unsaved", async () => {
    // #132: Undo took the zones core has now but kept the replaced root as the draft's base, so
    // the page still said the root changed under a draft and asked before it was left.
    const user = userEvent.setup();
    const file = { tls: "file", cert_file: "/etc/picket/web.crt", key_file: "/etc/picket/web.key" };
    let state: SettingsView = withWeb(FRESH, file);
    mockApi([{ method: "GET", path: "/settings", body: () => state }]);
    const { queryClient, router } = renderApp("/lan-ca");
    const zones = await screen.findByLabelText("Zones", undefined, T);
    await user.type(zones, "x.example{Enter}");
    state = withWeb(ROTATED, file);
    await act(() => queryClient.invalidateQueries({ queryKey: qk.settings }));
    await screen.findByTestId("lanca-moved", undefined, T);
    await user.click(screen.getByRole("button", { name: "Undo" }));
    expect(screen.queryByTestId("lanca-moved")).toBeNull();
    expect(within(zones.parentElement!).getByText("lan.example")).toBeInTheDocument();
    expect(within(zones.parentElement!).queryByText("x.example")).toBeNull();
    expect(screen.queryByRole("button", { name: "Undo" })).toBeNull();
    await user.click(screen.getByRole("link", { name: "UniFi Devices" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/unifi-devices"), T);
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("a root replaced while the confirmation is open: the change still names the root the admin decided on", async () => {
    const user = userEvent.setup();
    let state: SettingsView = FRESH;
    const { calls } = mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => state },
      { method: "PUT", path: "/settings", refuses: true, body: () => reply(409, bodyOf("PUT /settings lanca.zones (replaced root)")) },
    ]);
    const { queryClient } = renderApp("/lan-ca");
    await user.type(await screen.findByLabelText("Zones", undefined, T), "other.example{Enter}");
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    state = ROTATED;
    await act(() => queryClient.invalidateQueries({ queryKey: qk.settings }));
    await waitFor(() => expect(screen.getByTestId("lanca-moved")).toBeInTheDocument(), T);
    await user.click(within(dialog).getByRole("button", { name: "Make a new root" }));
    expect(await screen.findByTestId("lanca-refusal", undefined, T)).toHaveTextContent("The LAN CA root changed since you started editing");
    expect(mutations(calls)[0]!.body).toEqual({ lanca: { zones: ["home.arpa", "other.example"], rotate_from: FRESH.lanca.fingerprint } });
  });
});

describe("this page's rotation, its event and settings read first, then core's answer", () => {
  it("never says the root changed since editing while its own rotation is out", async () => {
    const user = userEvent.setup();
    let state: SettingsView = FRESH;
    let answer: (() => void) | null = null;
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => state },
      {
        method: "PUT",
        path: "/settings",
        body: () =>
          new Promise((r) => {
            // Core committed; its answer is still on the way.
            state = ROTATING;
            answer = () => r(bodyOf("PUT /settings lanca.zones (rotation)"));
          }),
      },
    ]);
    const { queryClient } = renderApp("/lan-ca");
    await user.type(await screen.findByLabelText("Zones", undefined, T), "lan.example{Enter}");
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    act(() => socket().open());
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    await user.click(await screen.findByRole("button", { name: "Make a new root" }, T));
    await waitFor(() => expect(answer).not.toBeNull(), T);
    // Core sends its `lanca rotated` event before the answer; the settings read it causes lands first.
    act(() => socket().emit(lancaEvent("rotated")));
    await waitFor(() => expect(settingsNow(queryClient)?.lanca.fingerprint).toBe(ROTATING.lanca.fingerprint), T);
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    await pause(50);
    // Answered before the check, so a failure here can't hold the settings' write queue for later tests.
    const movedWhileOut = screen.queryByTestId("lanca-moved")?.textContent ?? null;
    await act(async () => answer!());
    expect(movedWhileOut).toBeNull();
    const done = await screen.findByTestId("lanca-rotated", undefined, T);
    expect(done).toHaveTextContent(`replacing root ${FRESH.lanca.fingerprint}`);
    expect(screen.queryByTestId("lanca-moved")).toBeNull();
  });
});

describe("a rotation whose answer is lost is judged by the root core has afterwards", () => {
  // Core committed, then the answer was lost: the connection dropped, a proxy timed out or
  // answered 502, or core failed after its commit (500).
  const lost: [string, () => unknown][] = [
    ["the connection dropped", () => Promise.reject(new TypeError("Failed to fetch"))],
    ["a proxy timed out (504, not core's error)", () => reply(504, "Gateway Timeout")],
    ["core failed after its commit (500)", () => reply(500, { error: { code: "internal", message: "internal error" } })],
    ["a proxy's 503 without core's error", () => reply(503, "Service Unavailable")],
  ];
  for (const [what, answer] of lost) {
    it(`shows the new root and the re-trust instruction when ${what}`, async () => {
      const user = userEvent.setup();
      let state: SettingsView = FRESH;
      const { calls } = mockApi([
        { method: "GET", path: "/settings", pure: true, body: () => state },
        {
          method: "PUT",
          path: "/settings",
          refuses: true,
          body: () => {
            state = ROTATING;
            return answer();
          },
        },
      ]);
      renderApp("/lan-ca");
      await rotate(user);
      const done = await screen.findByTestId("lanca-rotated", undefined, T);
      expect(done).toHaveTextContent(ROTATING.lanca.fingerprint);
      expect(done).toHaveTextContent(/this browser/);
      expect(screen.queryByTestId("lanca-refusal")).toBeNull();
      expect(screen.queryByTestId("lanca-unknown")).toBeNull();
      expect(screen.queryByTestId("lanca-moved")).toBeNull();
      expect(mutations(calls)).toHaveLength(1);
    });
  }

  it("says the outcome isn't known while the root is unchanged, and shows the new root when core's event comes", async () => {
    const user = userEvent.setup();
    let state: SettingsView = FRESH;
    const { calls } = mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => state },
      { method: "PUT", path: "/settings", refuses: true, body: () => Promise.reject(new TypeError("Failed to fetch")) },
    ]);
    renderApp("/lan-ca");
    act(() => socket().open());
    await rotate(user);
    const unknown = await screen.findByTestId("lanca-unknown", undefined, T);
    expect(unknown).toHaveTextContent(/answer was lost/);
    expect(unknown).toHaveTextContent(FRESH.lanca.fingerprint);
    expect(screen.queryByTestId("lanca-refusal")).toBeNull();
    expect(screen.queryByTestId("lanca-rotated")).toBeNull();
    // The rotation core was still making lands: its own, not "changed since you started editing".
    state = ROTATING;
    act(() => socket().emit(lancaEvent("rotated")));
    const done = await screen.findByTestId("lanca-rotated", undefined, T);
    expect(done).toHaveTextContent(ROTATING.lanca.fingerprint);
    expect(screen.queryByTestId("lanca-unknown")).toBeNull();
    expect(screen.queryByTestId("lanca-moved")).toBeNull();
    expect(mutations(calls)).toHaveLength(1);
  });

  it("a root that changes to other zones after the outcome was left unknown is another change's", async () => {
    const user = userEvent.setup();
    let state: SettingsView = FRESH;
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => state },
      { method: "PUT", path: "/settings", refuses: true, body: () => reply(502, "Bad Gateway") },
    ]);
    renderApp("/lan-ca");
    act(() => socket().open());
    await rotate(user);
    expect(await screen.findByTestId("lanca-unknown", undefined, T)).toHaveTextContent(/Core still names root/);
    state = { ...ROTATING, lanca: { ...ROTATING.lanca, zones: ["home.arpa", "other.example"] } };
    act(() => socket().emit(lancaEvent("rotated")));
    await waitFor(() => expect(screen.getByTestId("lanca-unknown")).toHaveTextContent(/other zones/), T);
    expect(screen.getByTestId("lanca-unknown")).not.toHaveTextContent(/Core still names root/);
    expect(screen.getByTestId("lanca-moved")).toHaveTextContent(ROTATING.lanca.fingerprint);
    expect(screen.queryByTestId("lanca-rotated")).toBeNull();
  });

  it("an answer lost while the root went to other zones (another change): no 'rotated', the draft against the root core has", async () => {
    const user = userEvent.setup();
    let state: SettingsView = FRESH;
    const other = { ...ROTATING, lanca: { ...ROTATING.lanca, zones: ["home.arpa", "other.example"] } };
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => state },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: () => {
          state = other;
          return reply(502, "Bad Gateway");
        },
      },
    ]);
    renderApp("/lan-ca");
    await rotate(user);
    const unknown = await screen.findByTestId("lanca-unknown", undefined, T);
    expect(unknown).toHaveTextContent(/other zones/);
    const moved = await screen.findByTestId("lanca-moved", undefined, T);
    expect(moved).toHaveTextContent(ROTATING.lanca.fingerprint);
    expect(screen.queryByTestId("lanca-rotated")).toBeNull();
    await user.click(within(moved).getByRole("button", { name: "Reload" }));
    expect(screen.queryByTestId("lanca-unknown")).toBeNull();
    expect(screen.queryByTestId("lanca-moved")).toBeNull();
  });

  const atOnce: [string, () => unknown][] = [
    ["the connection dropped", () => Promise.reject(new TypeError("Failed to fetch"))],
    ["a 2xx came without the settings view", () => ({})],
  ];
  for (const [what, answer] of atOnce) {
    it(`shows the new root at once from the settings read right after, when ${what}`, async () => {
      const user = userEvent.setup();
      let after = -1;
      const { calls } = mockApi([
        {
          method: "GET",
          path: "/settings",
          refuses: true,
          // The read right after the lost answer has the new root; any later read is held.
          body: () => (after < 0 ? FRESH : after++ === 0 ? ROTATING : new Promise(() => {})),
        },
        {
          method: "PUT",
          path: "/settings",
          refuses: true,
          body: () => {
            after = 0;
            return answer();
          },
        },
      ]);
      renderApp("/lan-ca");
      const zones = await screen.findByLabelText("Zones", undefined, T);
      await user.type(zones, "Lan.Example.{Enter}");
      await user.click(screen.getByRole("button", { name: /Change zones/ }));
      await user.click(await screen.findByRole("button", { name: "Make a new root" }, T));
      expect(await screen.findByTestId("lanca-rotated", undefined, T)).toHaveTextContent(ROTATING.lanca.fingerprint);
      await waitFor(() => expect(after).toBeGreaterThan(1), T);
      const root = screen.getByRole("region", { name: "Current root" });
      expect(within(root).getByText(ROTATING.lanca.fingerprint)).toBeInTheDocument();
      expect(screen.queryByTestId("lanca-moved")).toBeNull();
      expect(screen.queryByTestId("lanca-unknown")).toBeNull();
      // The draft is the zones as core keeps them.
      expect(within(zones.parentElement!).getByText("lan.example")).toBeInTheDocument();
      expect(within(zones.parentElement!).queryByText("Lan.Example.")).toBeNull();
      expect(mutations(calls)[0]!.body).toEqual({ lanca: { zones: ["home.arpa", "lan.example"], rotate_from: FRESH.lanca.fingerprint } });
    });
  }

  it("with core's own web certificate file, a lost answer and a new root say nothing about this browser", async () => {
    const user = userEvent.setup();
    let state: SettingsView = withWeb(FRESH, { tls: "file" });
    let broken = false;
    mockApi([
      { method: "GET", path: "/settings", refuses: true, body: () => (broken ? Promise.reject(new TypeError("Failed to fetch")) : state) },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: () => {
          broken = true;
          return Promise.reject(new TypeError("Failed to fetch"));
        },
      },
    ]);
    const app = renderApp("/lan-ca");
    await rotate(user);
    const unknown = await screen.findByTestId("lanca-unknown", undefined, T);
    expect(unknown).toHaveTextContent(/can't be read/);
    expect(unknown).not.toHaveTextContent(/this browser/);
    app.unmount();
    broken = false;
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => state },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: () => (state = withWeb(ROTATING, { tls: "file" })),
      },
    ]);
    renderApp("/lan-ca");
    await rotate(user);
    const done = await screen.findByTestId("lanca-rotated", undefined, T);
    expect(done).toHaveTextContent(/as soon as its edge re-issues/);
    expect(done).not.toHaveTextContent(/this browser/);
  });

  it("an answer lost and the settings unreadable: says so, and how this browser gets the new root over the plain-HTTP port", async () => {
    const user = userEvent.setup();
    let broken = false;
    const start = FRESH;
    mockApi([
      bootstrap,
      { method: "GET", path: "/settings", refuses: true, body: () => (broken ? Promise.reject(new TypeError("Failed to fetch")) : start) },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: () => {
          broken = true;
          return Promise.reject(new TypeError("Failed to fetch"));
        },
      },
    ]);
    const { queryClient } = renderApp("/lan-ca");
    await rotate(user);
    const unknown = await screen.findByTestId("lanca-unknown", undefined, T);
    expect(unknown).toHaveTextContent(/can't be read/);
    expect(unknown).toHaveTextContent(/this browser/);
    const link = within(unknown).getByRole("link", { name: /plain-HTTP port 8080/ });
    expect(link).toHaveAttribute("href", `http://downloads.example:8080${FRESH.lanca.download}`);
    expect(screen.queryByTestId("lanca-refusal")).toBeNull();
    // Readable again, still the old root: not made (yet).
    broken = false;
    await act(() => queryClient.invalidateQueries({ queryKey: qk.settings }));
    await waitFor(() => expect(screen.getByTestId("lanca-unknown")).toHaveTextContent(`Core still names root ${FRESH.lanca.fingerprint}`), T);
    expect(screen.getByTestId("lanca-unknown")).not.toHaveTextContent(/can't be read/);
  });

  it("a 200 that kept the root says nothing changed, not 'a new root'", async () => {
    const user = userEvent.setup();
    mockApi([
      { method: "GET", path: "/settings", body: FRESH },
      // Core took the zones as the ones it has (its normal form): same root.
      { method: "PUT", path: "/settings", refuses: true, body: FRESH },
    ]);
    renderApp("/lan-ca");
    await rotate(user);
    const kept = await screen.findByTestId("lanca-kept", undefined, T);
    expect(kept).toHaveTextContent(FRESH.lanca.fingerprint);
    expect(kept).toHaveTextContent(/Nothing changed/);
    expect(screen.queryByTestId("lanca-rotated")).toBeNull();
    // The draft is the zones as core has them: nothing left to change.
    const zones = screen.getByLabelText("Zones");
    expect(within(zones.parentElement!).queryByText("lan.example")).toBeNull();
    expect(screen.getByRole("button", { name: /Change zones/ })).toBeDisabled();
  });

  it("a 503 is the clock only when core's error code says so (unit)", () => {
    const clock = bodyOf("PUT /settings lanca.zones (clock not synchronised)") as { error: { code: string; message: string } };
    expect(clock.error.code).toBe("unavailable");
    expect(zonesRefusal(new ApiError(503, clock.error.code, clock.error.message)).kind).toBe("clock");
    expect(zonesRefusal(new ApiError(503, "http_503", "Core is busy or unavailable; try again.")).kind).not.toBe("clock");
    expect(answerLost(new ApiError(503, "unavailable", clock.error.message))).toBe(false);
    expect(answerLost(new ApiError(503, "http_503", "x"))).toBe(true);
    expect(answerLost(new ApiError(0, "network", "x"))).toBe(true);
    expect(answerLost(new ApiError(500, "internal", "x"))).toBe(true);
    expect(answerLost(new ApiError(504, "http_504", "x"))).toBe(true);
    expect(answerLost(new ApiError(409, "conflict", "x"))).toBe(false);
    expect(answerLost(new ApiError(422, "invalid", "x"))).toBe(false);
    expect(answerLost(new ApiError(429, "too_many_requests", "x"))).toBe(false);
    expect(answerLost(new Error("x"))).toBe(false);
  });
});
