// #131: what the page says about its session when core's answers about it are late, lost or
// refused: a sign-out core didn't confirm, a password change made here racing the event socket's
// check of the session it ended, and a reconnect core refuses (or that can't reach core).
import { describe, expect, it, vi } from "vitest";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations, reply, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { FakeWebSocket } from "@/test/setup";
import { session, signOutWarning } from "@/api/session";
import { qk } from "@/api/queries";
import fixtures from "@/test/fixtures/core.json";
import { sessionCheck } from "@/api/events";
import { passwordChange } from "@/features/settings/password";
import { signInDeadline, signOutDeadline } from "@/features/session/sign-in";

/**
 * A read of the attention summary (sent first) and a read of the session (sent after it), both
 * answered when the test says: the summary with a 401, the session with `later`.
 */
async function twoReads(later: typeof SESSION, extra: Parameters<typeof mockApi>[0] = [], recoveryFails = false, checkAnswer: () => unknown = () => later) {
  const NOTHING = { alerts: [], waiting: { config_errors: 0, config_warnings: 0, edges_pending: 0, edges_pending_since: null, secrets_empty: 0, clock_synced: true }, watched: [], counts: { total: 0, by_area: {}, by_kind: {}, by_severity: {} }, state: "ok" };
  let answerAttention!: () => void;
  let answerSession!: () => void;
  let hold = false;
  let released = false;
  const { calls } = mockApi([
    ...extra,
    {
      method: "GET",
      path: "/session",
      refuses: true,
      body: (c: Call) => {
        if (c.query.get("activity") === "false") return checkAnswer();
        if (hold) return new Promise((resolve) => (answerSession = () => resolve(later)));
        if (released && recoveryFails) return reply(503, { error: { code: "starting", message: "core is starting" } });
        return SESSION;
      },
    },
    { method: "GET", path: "/attention", refuses: true, body: () => (hold ? new Promise((resolve) => (answerAttention = () => resolve(expired()))) : NOTHING) },
  ]);
  const { queryClient } = renderApp("/system");
  await screen.findByRole("button", { name: "Sign out" }, T);
  hold = true;
  act(() => void queryClient.invalidateQueries({ queryKey: ["alerts", "attention"] }));
  await waitFor(() => expect(answerAttention).toBeDefined(), T);
  act(() => void queryClient.invalidateQueries({ queryKey: qk.session }));
  await waitFor(() => expect(answerSession).toBeDefined(), T);
  hold = false;
  released = true;
  return { calls, queryClient, answerAttention: () => answerAttention(), answerSession: () => answerSession() };
}


const T = { timeout: 8000 };
/** Core's identity as a real core answered it (the captured fixture). */
const IDENTITY = (fixtures as Record<string, unknown>)["/identity"];
const SESSION = { user: "admin", provider: "local", created_at: "2026-11-24T01:00:00.000000Z", expires_at: "2026-11-24T13:00:00.000000Z", idle_timeout_s: 3600, id: "c2Vzc2lvbi1BLWlkLTAwMQ" };
const expired = () => reply(401, { error: { code: "session_expired", message: "the session ended" } });
const socket = () => FakeWebSocket.instances.at(-1)!;
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

it("keeps the shell locked when sign-in returns an HTML success page: its outcome is unknown, and the check after it finds no session", async () => {
  const user = userEvent.setup();
  const { calls } = mockApi([
    { method: "GET", path: "/session", refuses: true, body: () => expired() },
    { method: "POST", path: "/session", headers: { "content-type": "text/html" }, body: () => reply(200, "<html>Unavailable</html>") },
  ]);
  const { queryClient } = renderApp("/system");
  const dialog = await screen.findByRole("dialog", { name: "Your session ended" }, T);
  await user.type(within(dialog).getByLabelText("Admin password"), "admin password");
  await user.click(within(dialog).getByRole("button", { name: "Sign in" }));
  expect(await within(dialog).findByRole("alert")).toHaveTextContent(/may or may not be signed in/);
  // Core may have signed the browser in: the page asks, and core finds no session.
  await waitFor(() => expect(gets(calls, "/session").some((c) => c.query.get("activity") === "false")).toBe(true), T);
  await new Promise((r) => setTimeout(r, 100));
  expect(document.querySelector("[inert]")).toBeTruthy();
  expect(session.view()).toBeNull();
  expect(queryClient.getQueryData(qk.session)).toBeUndefined();
  expect(calls.filter((c) => c.method === "POST" && c.path === "/session")).toHaveLength(1);
});

it("signs in after an unreadable sign-in answer once a valid one comes", async () => {
  const user = userEvent.setup();
  let posts = 0;
  let signedIn = false;
  mockApi([
    { method: "GET", path: "/session", refuses: true, body: () => (signedIn ? SESSION : expired()) },
    {
      method: "POST",
      path: "/session",
      refuses: true,
      // The first answer is a page, not a session view (sent as text); the second is core's.
      body: () => {
        if (posts++ === 0) return reply(200, "<html>Unavailable</html>");
        signedIn = true;
        return SESSION;
      },
    },
  ]);
  renderApp("/system");
  const dialog = await screen.findByRole("dialog", { name: "Your session ended" }, T);
  await user.type(within(dialog).getByLabelText("Admin password"), "admin password");
  await user.click(within(dialog).getByRole("button", { name: "Sign in" }));
  expect(await within(dialog).findByRole("alert")).toHaveTextContent(/may or may not be signed in/);
  await user.click(within(dialog).getByRole("button", { name: "Sign in" }));
  await waitFor(() => expect(screen.queryByRole("dialog", { name: /Sign in to Picket|Your session ended/ })).toBeNull(), T);
  expect(session.view()).toEqual(SESSION);
  expect(await screen.findByRole("button", { name: "Sign out" }, T)).toBeVisible();
});

it("keeps the authenticated session when the startup session read finishes after sign-in", async () => {
  const user = userEvent.setup();
  let finishInitial!: (response: unknown) => void;
  const initialRead = new Promise<unknown>((resolve) => { finishInitial = resolve; });
  let signedIn = false;
  const { calls } = mockApi([
    {
      method: "GET", path: "/session", refuses: true,
      body: (call: Call) => {
        if (signedIn) return SESSION;
        return call.query.has("activity") ? expired() : initialRead;
      },
    },
    {
      method: "POST", path: "/session", body: () => {
        signedIn = true;
        return SESSION;
      },
    },
  ]);
  const { queryClient } = renderApp("/system");
  await waitFor(() => expect(gets(calls, "/session")).toHaveLength(1), T);
  const first = socket();
  act(() => first.open());
  act(() => first.onclose?.({ code: 4401 }));
  const dialog = await screen.findByRole("dialog", { name: "Your session ended" }, T);
  await user.type(within(dialog).getByLabelText("Admin password"), "admin password");
  await user.click(within(dialog).getByRole("button", { name: "Sign in" }));
  await waitFor(() => expect(socket()).not.toBe(first), T);
  act(() => socket().open());
  await act(async () => finishInitial(expired()));
  await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
  expect(screen.getByRole("button", { name: "Sign out" })).toBeVisible();
});

describe("sign-out", () => {
  it("a sign-out whose answer never arrived is said to be unconfirmed, keeps the page, and can be tried again", async () => {
    const user = userEvent.setup();
    let answers: (() => unknown)[] = [
      () => {
        throw new TypeError("the connection was reset");
      },
      () => reply(503, { error: { code: "starting", message: "core is starting" } }),
      () => reply(204, undefined),
    ];
    const { calls } = mockApi([{ method: "DELETE", path: "/session", refuses: true, body: () => answers.shift()!() }]);
    renderApp("/system");
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    const note = await screen.findByRole("alert", undefined, T);
    expect(note).toHaveTextContent("Sign-out not confirmed");
    expect(note).toHaveTextContent("Core can't be reached.");
    expect(note).toHaveTextContent("so it may still be signed in");
    // Not signed out: core may still hold the session, and the page stays usable.
    expect(screen.queryByRole("dialog", { name: "Sign in to Picket" })).toBeNull();
    expect(document.querySelector("main")?.closest("[inert]")).toBeNull();
    // A refusal is unconfirmed too.
    const popover = note.closest("[data-slot=sign-out-unconfirmed]") as HTMLElement;
    await user.click(within(popover).getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("core is starting"), T);
    expect(screen.queryByRole("dialog", { name: "Sign in to Picket" })).toBeNull();
    await user.click(within(screen.getByRole("alert").closest("[data-slot=sign-out-unconfirmed]") as HTMLElement).getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /session", "DELETE /session", "DELETE /session"]);
    answers = [];
  });

  it("closing the warning returns focus to Sign out", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "DELETE", path: "/session", refuses: true, body: () => reply(503, { error: { code: "starting", message: "core is starting" } }) }]);
    renderApp("/system");
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    const note = await screen.findByRole("alert", undefined, T);
    await user.click(within(note.closest("[data-slot=sign-out-unconfirmed]") as HTMLElement).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toHaveFocus(), T);
    // Escape too.
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    await screen.findByRole("alert", undefined, T);
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign out" })).toHaveFocus(), T);
    // A click elsewhere closes it too, and the focus it gave stays.
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    await screen.findByRole("alert", undefined, T);
    const elsewhere = screen.getByRole("link", { name: "Change password" });
    await user.click(elsewhere);
    await waitFor(() => expect(document.querySelector("[data-slot=sign-out-unconfirmed]")).toBeNull(), T);
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.getByRole("link", { name: "Change password" })).toHaveFocus();
  });

  it("only core's 204 confirms it: a 200 page from something in between is unconfirmed", async () => {
    const user = userEvent.setup();
    let html = true;
    mockApi([
      {
        method: "DELETE",
        path: "/session",
        refuses: true,
        headers: { "content-type": "text/html" },
        body: () => (html ? reply(200, "<!doctype html><title>Picket</title>") : reply(204, undefined)),
      },
    ]);
    renderApp("/system");
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    const note = await screen.findByRole("alert", undefined, T);
    expect(note).toHaveTextContent("Sign-out not confirmed");
    expect(note).toHaveTextContent("was not core's confirmation (HTTP 200)");
    expect(screen.queryByRole("dialog", { name: "Sign in to Picket" })).toBeNull();
    html = false;
    await user.click(within(note.closest("[data-slot=sign-out-unconfirmed]") as HTMLElement).getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
  });

  it("asked while a password change made here is out, it is sent after the change's answer, and wins", async () => {
    const user = userEvent.setup();
    let answer!: () => void;
    const order: string[] = [];
    const { calls } = mockApi([
      {
        method: "POST",
        path: "/account/password",
        refuses: true,
        body: () =>
          new Promise((resolve) => {
            answer = () => {
              order.push("password answered");
              resolve(reply(204, undefined));
            };
          }),
      },
      { method: "DELETE", path: "/session", refuses: true, body: () => (order.push("DELETE sent"), reply(204, undefined)) },
    ]);
    renderApp("/settings?tab=password");
    const form = await screen.findByRole("form", { name: "Change the administrator password" }, T);
    await user.type(within(form).getByLabelText("Current password"), "the old password");
    await user.type(within(form).getByLabelText("New password"), "a new long password");
    await user.type(within(form).getByLabelText("Repeat the new password"), "a new long password");
    await user.click(within(form).getByRole("button", { name: "Change password" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    await new Promise((r) => setTimeout(r, 300));
    // The DELETE waits: sent now, it could reach core before the change and leave the change's new cookie.
    expect(order).toEqual([]);
    act(() => answer());
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
    expect(order).toEqual(["password answered", "DELETE sent"]);
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["POST /account/password", "DELETE /session"]);
    // The change's own outcome, which came first, doesn't bring the page back.
    await new Promise((r) => setTimeout(r, 300));
    expect(screen.getByRole("dialog", { name: "Sign in to Picket" })).toBeInTheDocument();
  });
});

describe("a sign-out's own failure and the session's", () => {
  const signedInWith = () => {
    let signedIn = true;
    const routes = [
      { method: "GET", path: "/session", refuses: true, body: () => (signedIn ? SESSION : expired()) },
      {
        method: "POST",
        path: "/session",
        refuses: true,
        body: () => {
          signedIn = true;
          return SESSION;
        },
      },
    ];
    return { routes, end: () => (signedIn = false) };
  };
  const signIn = async (user: ReturnType<typeof userEvent.setup>, dialog: HTMLElement) => {
    await user.type(within(dialog).getByLabelText("Admin password"), "the admin password");
    await user.click(within(dialog).getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
  };
  const unconfirmed = () => document.querySelector("[data-slot=sign-out-unconfirmed]");

  it("a 401 answering the DELETE is the sign-out's own failure: unconfirmed, with Try again, the page signed in", async () => {
    const user = userEvent.setup();
    let answers: (() => unknown)[] = [() => expired(), () => reply(204, undefined)];
    const { calls } = mockApi([{ method: "DELETE", path: "/session", refuses: true, body: () => answers.shift()!() }]);
    renderApp("/system");
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    const note = await screen.findByRole("alert", undefined, T);
    expect(note).toHaveTextContent("Sign-out not confirmed");
    expect(note).toHaveTextContent("the session ended");
    // Not taken for news about the page's session: no sign-in asked, the page usable.
    await new Promise((r) => setTimeout(r, 200));
    expect(screen.queryByRole("dialog", { name: /Sign in to Picket|Your session ended/ })).toBeNull();
    expect(document.querySelector("main")?.closest("[inert]")).toBeNull();
    await user.click(within(unconfirmed() as HTMLElement).getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /session", "DELETE /session"]);
    answers = [];
  });

  it("a warning about the session the socket then found ended is gone after signing in again, and acts on nothing", async () => {
    const user = userEvent.setup();
    const s = signedInWith();
    const { calls } = mockApi([...s.routes, { method: "DELETE", path: "/session", refuses: true, body: () => reply(503, { error: { code: "starting", message: "core is starting" } }) }]);
    renderApp("/system");
    await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
    act(() => socket().open());
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    expect(await screen.findByRole("alert", undefined, T)).toHaveTextContent("Sign-out not confirmed");
    // The session ends anyway (expiry, another tab), and the socket says so.
    s.end();
    act(() => socket().onclose?.({ code: 4401 }));
    const dialog = await screen.findByRole("dialog", { name: "Your session ended" }, T);
    await signIn(user, dialog);
    // The new sign-in shows nothing of the earlier sign-out, and nothing more was sent for it.
    const button = await screen.findByRole("button", { name: "Sign out" }, T);
    expect(button).toBeEnabled();
    await new Promise((r) => setTimeout(r, 300));
    expect(unconfirmed()).toBeNull();
    expect(screen.queryByText("Sign-out not confirmed")).toBeNull();
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /session", "POST /session"]);
  });

});

describe("a sign-out warning is about one session", () => {
  const unconfirmed = () => document.querySelector<HTMLElement>("[data-slot=sign-out-unconfirmed]");
  const SESSION_B = { ...SESSION, created_at: "2026-11-24T02:30:00.000000Z", expires_at: "2026-11-24T14:30:00.000000Z", id: "c2Vzc2lvbi1CLWlkLTAwMg" };
  const failed = () => reply(503, { error: { code: "starting", message: "core is starting" } });

  /**
   * One browser's cookie jar, shared by its tabs: this page and another tab that changes the
   * password, which ends session A and leaves the jar holding B. Core answers by the cookie.
   */
  function sharedCookie() {
    const jar = { cookie: "A" as "A" | "B" | null };
    const view = () => (jar.cookie === "A" ? SESSION : jar.cookie === "B" ? SESSION_B : expired());
    return { jar, view, otherTabChangesThePassword: () => (jar.cookie = "B") };
  }

  it("a password change in another tab replaces the session: the socket's check sees the new one, and the old warning's Try again is gone", async () => {
    const user = userEvent.setup();
    const tabs = sharedCookie();
    let deletes: (() => unknown)[] = [failed, () => reply(204, undefined)];
    const { calls } = mockApi([
      { method: "GET", path: "/session", refuses: true, body: tabs.view },
      { method: "DELETE", path: "/session", refuses: true, body: () => deletes.shift()!() },
    ]);
    renderApp("/system");
    await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
    act(() => socket().open());
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    expect(await screen.findByRole("alert", undefined, T)).toHaveTextContent("Sign-out not confirmed");
    const opened = FakeWebSocket.instances.length;
    // The other tab changes the password: core ends A (this socket closes with 4401) and the
    // shared jar now holds B, so the check is answered for B.
    tabs.otherTabChangesThePassword();
    act(() => socket().onclose?.({ code: 4401 }));
    await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(opened + 1), T);
    expect(gets(calls, "/session").at(-1)!.query.get("activity")).toBe("false");
    // Signed in (with B), and nothing of the warning about A.
    await waitFor(() => expect(unconfirmed()).toBeNull(), T);
    expect(screen.queryByRole("dialog", { name: /Sign in to Picket|Your session ended/ })).toBeNull();
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /session"]);
    // A fresh sign-out still works, with whatever the browser holds now.
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /session", "DELETE /session"]);
    deletes = [];
  });

  it("a check that finds the same session, or gets no answer, keeps the warning and its Try again", async () => {
    const user = userEvent.setup();
    let online = true;
    let deletes: (() => unknown)[] = [failed, () => reply(204, undefined)];
    const { calls } = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () => {
          if (!online) throw new TypeError("Failed to fetch");
          return SESSION;
        },
      },
      { method: "DELETE", path: "/session", refuses: true, body: () => deletes.shift()!() },
    ]);
    renderApp("/system");
    await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
    act(() => socket().open());
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    expect(await screen.findByRole("alert", undefined, T)).toHaveTextContent("Sign-out not confirmed");
    // A broken connection: the check finds the same session (same account, provider, start).
    let opened = FakeWebSocket.instances.length;
    const reads = gets(calls, "/session").length;
    act(() => socket().onclose?.({ code: 1006 }));
    await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(opened + 1), T);
    expect(gets(calls, "/session")).toHaveLength(reads + 1);
    expect(unconfirmed()).not.toBeNull();
    // Offline: no answer is no evidence of another session.
    online = false;
    opened = FakeWebSocket.instances.length;
    act(() => socket().onclose?.({ code: 1006 }));
    await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(opened + 1), T);
    expect(gets(calls, "/session")).toHaveLength(reads + 2);
    expect(unconfirmed()).not.toBeNull();
    online = true;
    await user.click(within(unconfirmed()!).getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /session", "DELETE /session"]);
    deletes = [];
  });

  it("a Try again queued behind a password change made here is skipped once the change replaced the cookie; a fresh Sign out still goes", async () => {
    const user = userEvent.setup();
    let answer!: () => void;
    const order: string[] = [];
    let deletes: (() => unknown)[] = [failed, () => reply(204, undefined)];
    const { calls } = mockApi([
      {
        method: "POST",
        path: "/account/password",
        refuses: true,
        body: () =>
          new Promise((resolve) => {
            order.push("password sent");
            answer = () => resolve(reply(204, undefined));
          }),
      },
      { method: "DELETE", path: "/session", refuses: true, body: () => (order.push("DELETE sent"), deletes.shift()!()) },
    ]);
    renderApp("/settings?tab=password");
    const form = await screen.findByRole("form", { name: "Change the administrator password" }, T);
    await user.type(within(form).getByLabelText("Current password"), "the old password");
    await user.type(within(form).getByLabelText("New password"), "a new long password");
    await user.type(within(form).getByLabelText("Repeat the new password"), "a new long password");
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("alert", undefined, T)).toHaveTextContent("Sign-out not confirmed");
    // The change is submitted (Enter in the form: the warning stays open), then Try again.
    fireEvent.submit(form);
    await waitFor(() => expect(order).toEqual(["DELETE sent", "password sent"]), T);
    await user.click(within(unconfirmed()!).getByRole("button", { name: "Try again" }));
    await new Promise((r) => setTimeout(r, 200));
    expect(order).toEqual(["DELETE sent", "password sent"]);
    // The change gives this browser a new cookie: the retry was about the one before.
    act(() => answer());
    expect(await within(form).findByText("Password changed. Every other browser was signed out; this one has a new sign-in.", undefined, T)).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 300));
    expect(order).toEqual(["DELETE sent", "password sent"]);
    expect(unconfirmed()).toBeNull();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeEnabled();
    expect(screen.queryByRole("dialog", { name: /Sign in to Picket|Your session ended/ })).toBeNull();
    // A fresh Sign out is the user's own, for the session the browser holds now.
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
    expect(order).toEqual(["DELETE sent", "password sent", "DELETE sent"]);
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /session", "POST /account/password", "DELETE /session"]);
    deletes = [];
  });

});

describe("one replacement, seen once", () => {
  const SESSION_B = { ...SESSION, created_at: "2026-11-24T02:30:00.000000Z", expires_at: "2026-11-24T14:30:00.000000Z", id: "c2Vzc2lvbi1CLWlkLTAwMg" };
  const unconfirmed = () => document.querySelector<HTMLElement>("[data-slot=sign-out-unconfirmed]");
  const signInDialog = () => screen.queryByRole("dialog", { name: /Sign in to Picket|Your session ended/ });
  /** A read the test answers later: `answer(body)` sends what core would have answered then. */
  function later() {
    let answer!: (body: unknown) => void;
    const promise = new Promise<unknown>((resolve) => (answer = resolve));
    return { promise, answer: (body: unknown) => answer(body) };
  }

  it("a delayed 401 for the session another tab replaced doesn't sign out the replacement the socket's check saw", async () => {
    const jar = { cookie: "A" as "A" | "B" };
    const identity = later();
    let identityReads = 0;
    mockApi([
      { method: "GET", path: "/session", refuses: true, body: () => (jar.cookie === "A" ? SESSION : SESSION_B) },
      // The page's first read of core's identity, sent with A, is answered only once A has ended.
      { method: "GET", path: "/identity", refuses: true, body: () => (identityReads++ === 0 ? identity.promise : IDENTITY) },
    ]);
    renderApp("/system");
    await screen.findByRole("button", { name: "Sign out" }, T);
    await waitFor(() => expect(identityReads).toBe(1), T);
    act(() => socket().open());
    const opened = FakeWebSocket.instances.length;
    jar.cookie = "B";
    act(() => socket().onclose?.({ code: 4401 }));
    await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(opened + 1), T);
    await act(async () => identity.answer(expired()));
    await new Promise((r) => setTimeout(r, 300));
    expect(signInDialog()).toBeNull();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeVisible();
  });

  it("a fresh sign-out queued behind a password change fails before the page read the new session: it can't be named, so there is no Try again; a new Sign out goes", async () => {
    const user = userEvent.setup();
    const jar = { cookie: "A" as "A" | "B" };
    let changed!: () => void;
    const readOfB = later();
    let deletes: (() => unknown)[] = [() => reply(503, { error: { code: "starting", message: "core is starting" } }), () => reply(204, undefined)];
    const { calls } = mockApi([
      // The first read of B is answered after the sign-out failed.
      { method: "GET", path: "/session", refuses: true, body: () => (jar.cookie === "A" ? SESSION : readOfB.promise) },
      {
        method: "POST",
        path: "/account/password",
        refuses: true,
        body: () =>
          new Promise((resolve) => {
            changed = () => {
              jar.cookie = "B";
              resolve(reply(204, undefined));
            };
          }),
      },
      { method: "DELETE", path: "/session", refuses: true, body: () => deletes.shift()!() },
    ]);
    renderApp("/settings?tab=password");
    const form = await screen.findByRole("form", { name: "Change the administrator password" }, T);
    await user.type(within(form).getByLabelText("Current password"), "the old password");
    await user.type(within(form).getByLabelText("New password"), "a new long password");
    await user.type(within(form).getByLabelText("Repeat the new password"), "a new long password");
    await user.click(within(form).getByRole("button", { name: "Change password" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    act(() => changed());
    // The sign-out goes with B, and core doesn't confirm it.
    expect(await screen.findByRole("alert", undefined, T)).toHaveTextContent("Sign-out not confirmed");
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["POST /account/password", "DELETE /session"]);
    // Nor once the page's first read after the change lands: another tab could have replaced the
    // cookie in between.
    await waitFor(() => expect(gets(calls, "/session").length).toBeGreaterThan(1), T);
    await act(async () => readOfB.answer(SESSION_B));
    expect(unconfirmed()).toHaveTextContent("Sign out again");
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
    // Signing out again goes with the cookie the page knows now.
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["POST /account/password", "DELETE /session", "DELETE /session"]);
    deletes = [];
  });

  it("a startup read with no answer: the socket's check that sees the session offers the sign-out, and an older 401 changes nothing", async () => {
    const user = userEvent.setup();
    let online = false;
    const identity = later();
    let identityReads = 0;
    const { calls } = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () => {
          if (!online) throw new TypeError("Failed to fetch");
          return SESSION_B;
        },
      },
      { method: "GET", path: "/identity", refuses: true, body: () => (identityReads++ === 0 ? identity.promise : IDENTITY) },
      { method: "DELETE", path: "/session", refuses: true, body: () => reply(204, undefined) },
    ]);
    renderApp("/system");
    await waitFor(() => expect(gets(calls, "/session")).toHaveLength(1), T);
    await waitFor(() => expect(identityReads).toBe(1), T);
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
    // Back online: the first socket's upgrade fails, and its check finds the session.
    online = true;
    const first = FakeWebSocket.instances.length;
    act(() => socket().onclose?.({ code: 1006 }));
    await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(first + 1), T);
    act(() => socket().open());
    expect(await screen.findByRole("button", { name: "Sign out" }, T)).toBeVisible();
    // A read sent before that check, answered 401 only now, is older news.
    await act(async () => identity.answer(expired()));
    await new Promise((r) => setTimeout(r, 300));
    expect(signInDialog()).toBeNull();
    // The sign-out offered works.
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
  });
});

describe("an unclear 401 is checked with core", () => {
  const SESSION_B = { ...SESSION, created_at: "2026-11-24T02:30:00.000000Z", expires_at: "2026-11-24T14:30:00.000000Z", id: "c2Vzc2lvbi1CLWlkLTAwMg" };
  const signInDialog = () => screen.queryByRole("dialog", { name: /Sign in to Picket|Your session ended/ });
  const checks = (calls: Call[]) => gets(calls, "/session").filter((c) => c.query.get("activity") === "false");
  function later() {
    let answer!: (body: unknown) => void;
    const promise = new Promise<unknown>((resolve) => (answer = resolve));
    return { promise, answer: (body: unknown) => answer(body) };
  }

  it.each([
    ["ended since: the page asks for the password", false],
    ["still current: the page stays", true],
  ])("a 401 sent before a later read saw the same session, %s", async (_, current) => {
    const identity = later();
    let identityReads = 0;
    const { calls } = mockApi([
      { method: "GET", path: "/session", refuses: true, body: (c: Call) => (c.query.get("activity") === "false" && !current ? expired() : SESSION) },
      { method: "GET", path: "/identity", refuses: true, body: () => (identityReads++ === 0 ? identity.promise : IDENTITY) },
    ]);
    const { queryClient } = renderApp("/system");
    await screen.findByRole("button", { name: "Sign out" }, T);
    await waitFor(() => expect(identityReads).toBe(1), T);
    // A later read of the session (sent after the identity read) sees it current.
    await act(() => queryClient.invalidateQueries({ queryKey: qk.session }));
    // The earlier read's 401 lands only now: it may be older news, or the session ended since.
    await act(async () => identity.answer(expired()));
    await waitFor(() => expect(checks(calls)).toHaveLength(1), T);
    if (current) {
      await new Promise((r) => setTimeout(r, 300));
      expect(signInDialog()).toBeNull();
    } else {
      expect(await screen.findByRole("dialog", { name: "Your session ended" }, T)).toBeInTheDocument();
    }
  });

  it.each([
    ["ended: the page asks for the password", false],
    ["current: the page stays", true],
  ])("a 401 held behind a password change that fails, while a read showed another session, is checked once it settled: %s", async (_, current) => {
    const user = userEvent.setup();
    let refuse!: () => void;
    let sessionView: unknown = SESSION;
    let identityFails = false;
    const { calls } = mockApi([
      { method: "GET", path: "/session", refuses: true, body: (c: Call) => (c.query.get("activity") === "false" && !current ? expired() : sessionView) },
      { method: "GET", path: "/identity", refuses: true, body: () => (identityFails ? expired() : IDENTITY) },
      {
        method: "POST",
        path: "/account/password",
        refuses: true,
        body: () => new Promise((resolve) => (refuse = () => resolve(reply(403, { error: { code: "forbidden", message: "the current password is wrong" } })))),
      },
    ]);
    const { queryClient } = renderApp("/settings?tab=password");
    const form = await screen.findByRole("form", { name: "Change the administrator password" }, T);
    await user.type(within(form).getByLabelText("Current password"), "not the password");
    await user.type(within(form).getByLabelText("New password"), "a new long password");
    await user.type(within(form).getByLabelText("Repeat the new password"), "a new long password");
    await user.click(within(form).getByRole("button", { name: "Change password" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    // While the change is out: a read shows another session, and another read gets a 401.
    sessionView = SESSION_B;
    await act(() => queryClient.invalidateQueries({ queryKey: qk.session }));
    identityFails = true;
    await act(() => queryClient.invalidateQueries({ queryKey: qk.identity }).catch(() => undefined));
    await new Promise((r) => setTimeout(r, 200));
    expect(checks(calls)).toHaveLength(0);
    expect(signInDialog()).toBeNull();
    act(() => refuse());
    expect(await within(form).findByText("The password was not changed", undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(checks(calls)).not.toHaveLength(0), T);
    if (current) {
      await new Promise((r) => setTimeout(r, 300));
      expect(signInDialog()).toBeNull();
    } else {
      expect(await screen.findByRole("dialog", { name: "Your session ended" }, T)).toBeInTheDocument();
    }
  });
});

describe("a 401 and a later read of the session, in either order", () => {
  const SESSION_B = { ...SESSION, created_at: "2026-11-24T02:30:00.000000Z", expires_at: "2026-11-24T14:30:00.000000Z", id: "c2Vzc2lvbi1CLWlkLTAwMg" };
  const signInDialog = () => screen.queryByRole("dialog", { name: /Sign in to Picket|Your session ended/ });


  it("the 401 lands first and signs the page out; the later read then shows another tab's replacement: signed in again, everything read again", async () => {
    const r = await twoReads(SESSION_B);
    await act(async () => r.answerAttention());
    expect(await screen.findByRole("dialog", { name: "Your session ended" }, T)).toBeInTheDocument();
    const reads = r.calls.length;
    await act(async () => r.answerSession());
    await waitFor(() => expect(signInDialog()).toBeNull(), T);
    expect(screen.getByRole("button", { name: "Sign out" })).toBeVisible();
    await waitFor(() => expect(gets(r.calls.slice(reads), "/identity").length).toBeGreaterThan(0), T);
  });

  it("the later read lands first with the replacement; the 401 after it is checked with core and the page stays", async () => {
    const r = await twoReads(SESSION_B);
    await act(async () => r.answerSession());
    await act(async () => r.answerAttention());
    await waitFor(() => expect(gets(r.calls, "/session").some((c) => c.query.get("activity") === "false")).toBe(true), T);
    await new Promise((res) => setTimeout(res, 300));
    expect(signInDialog()).toBeNull();
  });

  it("keeps the replacement session from an ordinary read when a recovery refetch is offline", async () => {
    const r = await twoReads(SESSION_B, [], true);
    await act(async () => r.answerAttention());
    expect(await screen.findByRole("dialog", { name: "Your session ended" }, T)).toBeInTheDocument();
    await act(async () => r.answerSession());
    await waitFor(() => expect(signInDialog()).toBeNull(), T);
    await waitFor(() => expect(r.queryClient.isFetching({ queryKey: qk.session })).toBe(0), T);
    expect(r.queryClient.getQueryData(qk.session)).toEqual(SESSION_B);
  });

  it("a sign-out confirmed here isn't undone by a read sent before it that shows another session", async () => {
    const user = userEvent.setup();
    const r = await twoReads(SESSION_B, [{ method: "DELETE", path: "/session", refuses: true, body: () => reply(204, undefined) }]);
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
    await act(async () => r.answerSession());
    await act(async () => r.answerAttention());
    await new Promise((res) => setTimeout(res, 300));
    expect(screen.getByRole("dialog", { name: "Sign in to Picket" })).toBeInTheDocument();
  });
});

describe("a startup with core out of reach", () => {
  it("the session read and the first check get no answer; once the socket connects, the check that follows offers the sign-out", async () => {
    let online = false;
    const offline = () => {
      throw new TypeError("Failed to fetch");
    };
    const { calls } = mockApi([
      { method: "GET", path: "/session", refuses: true, body: () => (online ? SESSION : offline()) },
      { method: "GET", path: "/identity", refuses: true, body: () => (online ? IDENTITY : offline()) },
    ]);
    // The app's own retry settings: reads are tried again as in the browser.
    renderApp("/system", { retry: true });
    await waitFor(() => expect(gets(calls, "/session")).toHaveLength(1), T);
    // The first socket can't connect; its check gets no answer either.
    const first = FakeWebSocket.instances.length;
    act(() => socket().onclose?.({ code: 1006 }));
    await waitFor(() => expect(gets(calls, "/session").filter((c) => c.query.get("activity") === "false")).toHaveLength(1), T);
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
    // Core is back: identity is read on its retry, and the next socket connects.
    online = true;
    await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(first + 1), T);
    act(() => socket().open());
    expect(await screen.findByRole("status", { name: /Connected/ }, T)).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Sign out" }, T)).toBeVisible();
    // Found by a check that doesn't count as activity, not another ordinary read.
    expect(gets(calls, "/session").filter((c) => !c.query.has("activity"))).toHaveLength(1);
    expect(gets(calls, "/session").filter((c) => c.query.get("activity") === "false")).toHaveLength(2);
  });

  it.each([
    ["fails: one check follows it and offers the sign-out", false],
    ["answers: nothing more is read", true],
  ])("the startup read is still out when the socket connects, then %s", async (_, answers) => {
    let online = false;
    let settleStartup!: () => void;
    const { calls } = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: (c: Call) => {
          if (c.query.get("activity") === "false") {
            if (!online) throw new TypeError("Failed to fetch");
            return SESSION;
          }
          return new Promise((resolve, reject) => (settleStartup = () => (answers ? resolve(SESSION) : reject(new TypeError("Failed to fetch")))));
        },
      },
    ]);
    renderApp("/system", { retry: true });
    await waitFor(() => expect(gets(calls, "/session")).toHaveLength(1), T);
    // The first socket can't connect, and its check gets no answer.
    const first = FakeWebSocket.instances.length;
    act(() => socket().onclose?.({ code: 1006 }));
    await waitFor(() => expect(gets(calls, "/session").filter((c) => c.query.get("activity") === "false")).toHaveLength(1), T);
    // Core is back; the next socket connects while the startup read is still out.
    online = true;
    await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(first + 1), T);
    act(() => socket().open());
    expect(await screen.findByRole("status", { name: /Connected/ }, T)).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 200));
    expect(gets(calls, "/session").filter((c) => c.query.get("activity") === "false")).toHaveLength(1);
    await act(async () => settleStartup());
    expect(await screen.findByRole("button", { name: "Sign out" }, T)).toBeVisible();
    await new Promise((r) => setTimeout(r, 300));
    expect(gets(calls, "/session").filter((c) => !c.query.has("activity"))).toHaveLength(1);
    expect(gets(calls, "/session").filter((c) => c.query.get("activity") === "false")).toHaveLength(answers ? 1 : 2);
  });

  it("the startup read stalls with the socket connected: past a check's deadline, one check follows and offers the sign-out", async () => {
    const before = sessionCheck.timeoutMs;
    sessionCheck.timeoutMs = 300;
    try {
      let online = false;
      const { calls } = mockApi([
        {
          method: "GET",
          path: "/session",
          refuses: true,
          body: (c: Call) => {
            if (c.query.get("activity") === "false") {
              if (!online) throw new TypeError("Failed to fetch");
              return SESSION;
            }
            // The startup read: never answered.
            return new Promise(() => undefined);
          },
        },
      ]);
      renderApp("/system", { retry: true });
      await waitFor(() => expect(gets(calls, "/session")).toHaveLength(1), T);
      const first = FakeWebSocket.instances.length;
      act(() => socket().onclose?.({ code: 1006 }));
      await waitFor(() => expect(gets(calls, "/session").filter((c) => c.query.get("activity") === "false")).toHaveLength(1), T);
      online = true;
      await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(first + 1), T);
      act(() => socket().open());
      expect(await screen.findByRole("status", { name: /Connected/ }, T)).toBeInTheDocument();
      expect(await screen.findByRole("button", { name: "Sign out" }, T)).toBeVisible();
      expect(gets(calls, "/session").filter((c) => !c.query.has("activity"))).toHaveLength(1);
      expect(gets(calls, "/session").filter((c) => c.query.get("activity") === "false")).toHaveLength(2);
    } finally {
      sessionCheck.timeoutMs = before;
    }
  });

  it("a startup that read its session asks nothing more when the socket connects", async () => {
    const { calls } = mockApi();
    renderApp("/system", { retry: true });
    await screen.findByRole("button", { name: "Sign out" }, T);
    act(() => socket().open());
    await screen.findByRole("status", { name: /Connected/ }, T);
    await new Promise((r) => setTimeout(r, 300));
    expect(gets(calls, "/session")).toHaveLength(1);
  });
});

describe("shells mounted in one page", () => {
  const checks = (calls: Call[]) => gets(calls, "/session").filter((c) => c.query.get("activity") === "false").length;

  it("in StrictMode (mounted, cleaned up, mounted again), the shell's broken socket is checked", async () => {
    const { calls } = mockApi();
    renderApp("/system", { strict: true });
    await screen.findByRole("button", { name: "Sign out" }, T);
    act(() => socket().onclose?.({ code: 1006 }));
    await waitFor(() => expect(checks(calls)).toBe(1), T);
  });

});

describe("a page that isn't a session view, answering a read of the session", () => {
  const HTML = () => reply(200, "<!doctype html><title>Picket</title>");
  const html = { "content-type": "text/html" };

  it("after a failed sign-out, neither the socket's check nor an ordinary read loses the warning or its Try again", async () => {
    const user = userEvent.setup();
    let page = false;
    const { calls } = mockApi([
      { method: "GET", path: "/session", refuses: true, headers: html, body: () => (page ? HTML() : SESSION) },
      { method: "DELETE", path: "/session", refuses: true, body: () => reply(503, { error: { code: "starting", message: "core is starting" } }) },
    ]);
    const { queryClient } = renderApp("/system");
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    expect(await screen.findByRole("alert", undefined, T)).toHaveTextContent("Sign-out not confirmed");
    page = true;
    act(() => socket().open());
    act(() => socket().onclose?.({ code: 1006 }));
    await waitFor(() => expect(gets(calls, "/session").some((c) => c.query.get("activity") === "false")).toBe(true), T);
    await act(() => queryClient.invalidateQueries({ queryKey: qk.session }).catch(() => undefined));
    await new Promise((r) => setTimeout(r, 300));
    const warning = document.querySelector<HTMLElement>("[data-slot=sign-out-unconfirmed]");
    expect(warning).not.toBeNull();
    expect(within(warning!).getByRole("button", { name: "Try again" })).toBeInTheDocument();
    expect(session.view()).toEqual(SESSION);
  });

});

describe("answers that don't come", () => {
  it("a session check that stalls after an abnormal close counts as no answer once its deadline passes: the socket reconnects", async () => {
    const before = sessionCheck.timeoutMs;
    sessionCheck.timeoutMs = 300;
    try {
      mockApi([{ method: "GET", path: "/session", refuses: true, body: (c: Call) => (c.query.get("activity") === "false" ? new Promise(() => undefined) : SESSION) }]);
      renderApp("/system");
      await screen.findByRole("button", { name: "Sign out" }, T);
      act(() => socket().open());
      const opened = FakeWebSocket.instances.length;
      act(() => socket().onclose?.({ code: 1006 }));
      await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(opened + 1), T);
      expect(screen.queryByRole("dialog", { name: /Sign in to Picket|Your session ended/ })).toBeNull();
    } finally {
      sessionCheck.timeoutMs = before;
    }
  });

  it("a password change whose answer stalls: its outcome is unknown at the deadline, the sign-out queued behind it goes, and a late answer claims nothing", async () => {
    const user = userEvent.setup();
    let lateAnswer!: () => void;
    try {
      const { calls } = mockApi([
        { method: "POST", path: "/account/password", refuses: true, body: () => new Promise((resolve) => (lateAnswer = () => resolve(reply(204, undefined)))) },
        { method: "DELETE", path: "/session", refuses: true, body: () => reply(204, undefined) },
      ]);
      renderApp("/settings?tab=password");
      const form = await screen.findByRole("form", { name: "Change the administrator password" }, T);
      await user.type(within(form).getByLabelText("Current password"), "the old password");
      await user.type(within(form).getByLabelText("New password"), "a new long password");
      await user.type(within(form).getByLabelText("Repeat the new password"), "a new long password");
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      await act(async () => { fireEvent.submit(form); });
      await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Sign out" })); });
      await act(async () => { await vi.advanceTimersByTimeAsync(passwordChange.timeoutMs - 1); });
      expect(mutations(calls).map((c) => c.method)).toEqual(["POST"]);
      await act(async () => { await vi.advanceTimersByTimeAsync(1); });
      vi.useRealTimers();
      // The queued sign-out can already have made the form inert beneath the sign-in dialog.
      const alert = await within(form).findByRole("alert", { hidden: true }, T);
      expect(alert).toHaveTextContent("Password change unconfirmed");
      expect(alert).toHaveTextContent(/may or may not have changed/);
      expect(alert).not.toHaveTextContent("The password was not changed");
      expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
      expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["POST /account/password", "DELETE /session"]);
      await act(async () => lateAnswer());
      expect(screen.queryByText(/Password changed\./)).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ["the check finds the session ended: the page asks to sign in", expired, true],
    ["the check finds a session: the page stays, showing it", () => ({ ...SESSION, created_at: "2026-11-24T05:00:00.000000Z" }), false],
  ])("a password change whose answer stalls, with nothing queued: core is checked; %s", async (_, check, out) => {
    const user = userEvent.setup();
    const before = passwordChange.timeoutMs;
    passwordChange.timeoutMs = 300;
    let calls: Call[] = [];
    try {
      ({ calls } = mockApi([
        // Once the change was sent, core answers every read of the session as the check does.
        { method: "GET", path: "/session", refuses: true, body: (c: Call) => (c.query.get("activity") === "false" || mutations(calls).length > 0 ? check() : SESSION) },
        { method: "POST", path: "/account/password", refuses: true, body: () => new Promise(() => undefined) },
      ]));
      renderApp("/settings?tab=password");
      const form = await screen.findByRole("form", { name: "Change the administrator password" }, T);
      await user.type(within(form).getByLabelText("Current password"), "the old password");
      await user.type(within(form).getByLabelText("New password"), "a new long password");
      await user.type(within(form).getByLabelText("Repeat the new password"), "a new long password");
      await user.click(within(form).getByRole("button", { name: "Change password" }));
      expect(await within(form).findByText(/may or may not have changed/, undefined, T)).toBeInTheDocument();
      await waitFor(() => expect(gets(calls, "/session").some((c) => c.query.get("activity") === "false")).toBe(true), T);
      if (out) expect(await screen.findByRole("dialog", { name: "Your session ended" }, T)).toBeInTheDocument();
      else {
        await new Promise((r) => setTimeout(r, 300));
        expect(screen.queryByRole("dialog", { name: /Sign in to Picket|Your session ended/ })).toBeNull();
        expect(session.view()).toEqual(expect.objectContaining({ created_at: "2026-11-24T05:00:00.000000Z" }));
      }
    } finally {
      passwordChange.timeoutMs = before;
    }
  });
});

describe("Try again with the session known", () => {
  it.each([
    ["400", () => reply(400, { error: { code: "bad_request", message: "the request could not be read" } })],
    ["503", () => reply(503, { error: { code: "starting", message: "core is starting" } })],
  ])("after a %s, Try again sends a DELETE with the same session, and signs out", async (_, failure) => {
    const user = userEvent.setup();
    let deletes: (() => unknown)[] = [failure, () => reply(204, undefined)];
    const { calls } = mockApi([{ method: "DELETE", path: "/session", refuses: true, body: () => deletes.shift()!() }]);
    renderApp("/system");
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    // A 400 also leaves the incomplete sign-out's own warning (`signOutWarning`): the popover is the attempt's.
    const popover = await waitFor(() => {
      const el = document.querySelector<HTMLElement>("[data-slot=sign-out-unconfirmed]");
      if (!el) throw new Error("the sign-out popover isn't shown");
      return el;
    }, T);
    expect(within(popover).getByRole("alert")).toHaveTextContent("Sign-out not confirmed");
    await user.click(within(popover).getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /session", "DELETE /session"]);
    deletes = [];
  });
});

/**
 * Core's sessions as a mock: the browser's one cookie (`jar`), shared by its tabs, names a session
 * (`A`, `B`) or nothing; ended sessions stay ended. DELETE /session applies core's precondition: with
 * `session`, it ends the presented session only if that is the one named, and answers 409
 * `session_mismatch` (nothing ended, no cookie set) when the cookie names another live one, and 409
 * `session_unconfirmed` (the same) when the browser presents no cookie for the named one.
 */
function sessionsCore(first: (() => unknown) | null = null) {
  const views = {
    A: SESSION,
    B: { ...SESSION, created_at: "2026-11-24T02:30:00.000000Z", expires_at: "2026-11-24T14:30:00.000000Z", id: "c2Vzc2lvbi1CLWlkLTAwMg" },
  };
  const core = { jar: "A" as "A" | "B" | null, ended: new Set<string>(), first };
  const live = () => (core.jar !== null && !core.ended.has(core.jar) ? core.jar : null);
  const routes = [
    // No cookie at all (a sign-out cleared it): `unauthenticated`; an ended one: `session_expired`.
    { method: "GET", path: "/session", refuses: true, body: () => (live() ? views[live()!] : core.jar === null ? reply(401, { error: { code: "unauthenticated", message: "sign in first" } }) : expired()) },
    {
      method: "DELETE",
      path: "/session",
      refuses: true,
      body: (c: Call) => {
        const failure = core.first;
        core.first = null;
        if (failure) return failure();
        const named = c.query.get("session");
        const presented = live();
        if (named !== null && presented !== null && views[presented].id !== named) return reply(409, { error: { code: "session_mismatch", message: "this browser's session is not the one the sign-out names; nothing was signed out" } });
        if (named !== null && (core.jar === null || views[core.jar].id !== named))
          return reply(409, { error: { code: "session_unconfirmed", message: "this browser presents no cookie for the session the sign-out names, so core couldn't confirm it ended; nothing was signed out" } });
        if (presented) core.ended.add(presented);
        core.jar = null;
        return reply(204, undefined);
      },
    },
  ];
  return { core, views, routes };
}

describe("Try again names the session it is for", () => {
  const unavailable = () => reply(503, { error: { code: "starting", message: "core is starting" } });
  const tryAgain = async (user: ReturnType<typeof userEvent.setup>) => {
    const note = await screen.findByRole("alert", undefined, T);
    await user.click(within(note.closest("[data-slot=sign-out-unconfirmed]") as HTMLElement).getByRole("button", { name: "Try again" }));
  };

  it("for the session the browser still holds: it names it, and core signs it out", async () => {
    const user = userEvent.setup();
    const m = sessionsCore(unavailable);
    const { calls } = mockApi(m.routes);
    renderApp("/system");
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    await tryAgain(user);
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
    const deletes = calls.filter((c) => c.method === "DELETE");
    expect(deletes.map((c) => c.query.get("session"))).toEqual([null, SESSION.id]);
  });

  it("after another tab signed in, unseen here: core ends nothing, the page says so, stays signed in, and checks its session", async () => {
    const user = userEvent.setup();
    const m = sessionsCore(unavailable);
    const { calls } = mockApi(m.routes);
    renderApp("/system");
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    await screen.findByRole("alert", undefined, T);
    m.core.jar = "B";
    await tryAgain(user);
    const note = await screen.findByRole("alert", undefined, T);
    await waitFor(() => expect(note).toHaveTextContent("Not signed out"), T);
    expect(m.core.ended.has("B")).toBe(false);
    expect(m.core.jar).toBe("B");
    expect(screen.queryByRole("dialog", { name: /Sign in to Picket|Your session ended/ })).toBeNull();
    await waitFor(() => expect(gets(calls, "/session").some((c) => c.query.get("activity") === "false")).toBe(true), T);
    await waitFor(() => expect(session.view()).toEqual(m.views.B), T);
    // A fresh Sign out ends B, as asked now.
    await user.click(within(note.closest("[data-slot=sign-out-unconfirmed]") as HTMLElement).getByRole("button", { name: "Close" }));
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
    expect(m.core.ended.has("B")).toBe(true);
  });

  it("after another tab's sign-out cleared the cookie, unseen here: core can't confirm the session named, and the page says it is unconfirmed", async () => {
    const user = userEvent.setup();
    signOutWarning.set(null);
    const m = sessionsCore(unavailable);
    mockApi(m.routes);
    renderApp("/system");
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    await screen.findByRole("alert", undefined, T);
    m.core.jar = null;
    await tryAgain(user);
    const note = await screen.findByRole("alert", undefined, T);
    await waitFor(() => expect(note).toHaveTextContent("couldn't confirm it ended"), T);
    expect(note).toHaveTextContent("Sign-out not confirmed");
    expect(m.core.ended.has("A")).toBe(false);
    expect(screen.queryByRole("dialog", { name: /Sign in to Picket|Your session ended/ })).toBeNull();
    expect(signOutWarning.get()).toBeNull();
  });

  it("for a session already ended (the first DELETE's answer was lost): core clears the stale cookie, and the page is signed out", async () => {
    const user = userEvent.setup();
    const m = sessionsCore(() => {
      m.core.ended.add("A");
      throw new TypeError("connection closed");
    });
    mockApi(m.routes);
    renderApp("/system");
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    await tryAgain(user);
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
    expect(m.core.jar).toBeNull();
  });
});

describe("a sign-out whose answer stalls", () => {
  it("is unconfirmed at its deadline, with page and session as they were; what was queued after it goes; a late 204 claims nothing", async () => {
    const user = userEvent.setup();
    let late!: () => void;
    let changed: (() => void) | null = null;
    try {
      const { calls } = mockApi([
        { method: "DELETE", path: "/session", refuses: true, body: () => new Promise((resolve) => (late = () => resolve(reply(204, undefined)))) },
        { method: "POST", path: "/account/password", refuses: true, body: () => new Promise((resolve) => (changed = () => resolve(reply(204, undefined)))) },
      ]);
      renderApp("/settings?tab=password");
      const form = await screen.findByRole("form", { name: "Change the administrator password" }, T);
      const signOut = await screen.findByRole("button", { name: "Sign out" }, T);
      await user.type(within(form).getByLabelText("Current password"), "the old password");
      await user.type(within(form).getByLabelText("New password"), "a new long password");
      await user.type(within(form).getByLabelText("Repeat the new password"), "a new long password");
      // On a controlled clock: the sign-out goes, and the password change asked for while it is
      // out waits behind it until the sign-out's deadline, then goes.
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      await act(async () => {
        fireEvent.click(signOut);
      });
      await act(async () => {
        fireEvent.submit(form);
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(signOutDeadline.timeoutMs - 1);
      });
      expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /session"]);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1);
      });
      vi.useRealTimers();
      await waitFor(() => expect(document.querySelector("[data-slot=sign-out-unconfirmed]")).toHaveTextContent("did not answer the sign-out in time"), T);
      expect(session.view()).toEqual(SESSION);
      expect(screen.queryByRole("dialog", { name: /Sign in to Picket|Your session ended/ })).toBeNull();
      await waitFor(() => expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /session", "POST /account/password"]), T);
      // The DELETE's 204 comes after its deadline: it claims nothing.
      await act(async () => late());
      await new Promise((r) => setTimeout(r, 200));
      expect(screen.queryByRole("dialog", { name: "Sign in to Picket" })).toBeNull();
      expect(document.querySelector("[data-slot=sign-out-unconfirmed]")).not.toBeNull();
      await act(async () => changed!());
      expect(await within(form).findByText(/Password changed\./, undefined, T)).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

});

describe("a sign-in whose answer stalls", () => {
  it.each([
    ["core didn't sign the browser in: the check finds no session, the dialog stays, and signing in again works", false],
    ["core did sign the browser in: the check after the deadline finds the session, and the page is signed in", true],
  ])("its outcome is unknown at the deadline and the queue goes on; %s", async (_, made) => {
    const user = userEvent.setup();
    const before = signInDeadline.timeoutMs;
    signInDeadline.timeoutMs = 300;
    let posts = 0;
    let signedIn = false;
    try {
      const { calls } = mockApi([
        {
          method: "GET",
          path: "/session",
          refuses: true,
          body: () => (signedIn ? SESSION : expired()),
        },
        {
          method: "POST",
          path: "/session",
          refuses: true,
          body: () => {
            if (posts++ > 0) {
              signedIn = true;
              return SESSION;
            }
            // The first: core doesn't make the session, and its answer never comes.
            return new Promise(() => undefined);
          },
        },
      ]);
      if (made) {
        // Core makes the session: its answer's headers arrive (the browser takes the cookie), and
        // the body never ends.
        const mocked = globalThis.fetch;
        vi.stubGlobal("fetch", (req: Request) => {
          if (req.method !== "POST" || !req.url.endsWith("/api/ui/v1/session") || posts > 0) return mocked(req);
          posts++;
          signedIn = true;
          return Promise.resolve(new Response(new ReadableStream<Uint8Array>({ start: () => undefined }), { status: 200, headers: { "content-type": "application/json" } }));
        });
      }
      const { queryClient } = renderApp("/system");
      const dialog = await screen.findByRole("dialog", { name: "Your session ended" }, T);
      await user.type(within(dialog).getByLabelText("Admin password"), "the admin password");
      await user.click(within(dialog).getByRole("button", { name: "Sign in" }));
      // Checked after the deadline: the check goes, the sign-in's queue released.
      await waitFor(() => expect(gets(calls, "/session").some((c) => c.query.get("activity") === "false")).toBe(true), T);
      if (made) {
        await waitFor(() => expect(screen.queryByRole("dialog", { name: /Sign in to Picket|Your session ended/ })).toBeNull(), T);
        expect(session.view()).toEqual(SESSION);
        // The session ends later: the dialog opens again with no password typed in it.
        signedIn = false;
        await act(async () => {
          await queryClient.invalidateQueries({ queryKey: qk.session }).catch(() => undefined);
        });
        const again = await screen.findByRole("dialog", { name: "Your session ended" }, T);
        expect(within(again).getByLabelText("Admin password")).toHaveValue("");
        expect(within(again).queryByRole("alert")).toBeNull();
      } else {
        expect(await within(dialog).findByRole("alert")).toHaveTextContent("didn't come in time or couldn't be read");
        await user.click(within(dialog).getByRole("button", { name: "Sign in" }));
        await waitFor(() => expect(screen.queryByRole("dialog", { name: /Sign in to Picket|Your session ended/ })).toBeNull(), T);
        expect(calls.filter((c) => c.method === "POST" && c.path === "/session")).toHaveLength(2);
      }
    } finally {
      signInDeadline.timeoutMs = before;
      vi.unstubAllGlobals();
    }
  });
});

describe("a password change made here", () => {
  it("stays signed in when the socket's check of the ended session races the change's answer", async () => {
    const user = userEvent.setup();
    // Core's side: the change ends every session (the socket closes with 4401) before its answer,
    // with this browser's new cookie, reaches the page. Until then the browser holds only the
    // ended cookie, and a check of it is answered session_expired.
    let cookie: "old" | "ended" | "new" = "old";
    let answer!: () => void;
    const order: string[] = [];
    const { calls } = mockApi([
      { method: "GET", path: "/session", refuses: true, body: () => (order.push("GET /session"), cookie === "ended" ? expired() : SESSION) },
      {
        method: "POST",
        path: "/account/password",
        refuses: true,
        body: () =>
          new Promise((resolve) => {
            cookie = "ended";
            answer = () => {
              cookie = "new";
              order.push("password changed");
              resolve(reply(204, undefined));
            };
          }),
      },
    ]);
    renderApp("/settings?tab=password");
    await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
    act(() => socket().open());
    const opened = FakeWebSocket.instances.length;
    await waitFor(() => expect(gets(calls, "/session").length).toBeGreaterThan(0), T);
    order.length = 0;
    const form = await screen.findByRole("form", { name: "Change the administrator password" }, T);
    await user.type(within(form).getByLabelText("Current password"), "the old password");
    await user.type(within(form).getByLabelText("New password"), "a new long password");
    await user.type(within(form).getByLabelText("Repeat the new password"), "a new long password");
    await user.click(within(form).getByRole("button", { name: "Change password" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    // Core ended the socket's session; the change's answer is still on its way.
    act(() => socket().onclose?.({ code: 4401 }));
    await new Promise((r) => setTimeout(r, 300));
    expect(order).toEqual([]);
    act(() => answer());
    expect(await within(form).findByText("Password changed. Every other browser was signed out; this one has a new sign-in.", undefined, T)).toBeInTheDocument();
    // The socket asked about the session only with the new cookie, and connected again.
    await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(opened + 1), T);
    expect(order[0]).toBe("password changed");
    expect(order).toContain("GET /session");
    // The page's own reads of the session still count as activity; the socket's check doesn't.
    expect(gets(calls, "/session").some((c) => c.query.get("activity") === "false")).toBe(true);
    expect(gets(calls, "/session")[0]!.query.has("activity")).toBe(false);
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("a refused reconnect", () => {
  it("a reconnect core refuses (an abnormal close of a socket that never opened) asks core, and a session that ended signs the page out", async () => {
    let signedIn = true;
    const { calls } = mockApi([{ method: "GET", path: "/session", refuses: true, body: () => (signedIn ? SESSION : expired()) }]);
    renderApp("/system");
    await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
    act(() => socket().open());
    // The connection broke (core restarted: every session ended), with no close frame.
    signedIn = false;
    const reads = gets(calls, "/session").length;
    const before = FakeWebSocket.instances.length;
    act(() => socket().onclose?.({ code: 1006 }));
    expect(await screen.findByRole("dialog", { name: "Your session ended" }, T)).toBeInTheDocument();
    expect(gets(calls, "/session")).toHaveLength(reads + 1);
    // The check doesn't count as activity: retrying doesn't keep an idle session alive.
    expect(gets(calls, "/session").at(-1)!.query.get("activity")).toBe("false");
    // No reconnect while signed out.
    await new Promise((r) => setTimeout(r, 1500));
    expect(FakeWebSocket.instances).toHaveLength(before);
  });

  it("an upgrade refused after a plain close is checked too", async () => {
    let signedIn = true;
    const { calls } = mockApi([{ method: "GET", path: "/session", refuses: true, body: () => (signedIn ? SESSION : expired()) }]);
    renderApp("/system");
    await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
    act(() => socket().open());
    const first = FakeWebSocket.instances.length;
    const reads = gets(calls, "/session").length;
    // A close with a frame (core going away): reconnects without asking.
    act(() => socket().onclose?.({ code: 1001 }));
    await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(first + 1), T);
    expect(gets(calls, "/session")).toHaveLength(reads);
    // The session ended meanwhile; core refuses the new socket's upgrade (401), which the browser
    // shows only as an abnormal close of a socket that never opened.
    signedIn = false;
    act(() => socket().onclose?.({ code: 1006 }));
    expect(await screen.findByRole("dialog", { name: "Your session ended" }, T)).toBeInTheDocument();
  });

  it("offline, reconnecting goes on: no answer about the session is not a sign-out", async () => {
    let online = false;
    const { calls } = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () => {
          if (!online) throw new TypeError("Failed to fetch");
          return SESSION;
        },
      },
    ]);
    online = true;
    renderApp("/system");
    await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
    await screen.findByRole("button", { name: "Sign out" }, T);
    act(() => socket().open());
    online = false;
    const first = FakeWebSocket.instances.length;
    const reads = gets(calls, "/session").length;
    act(() => socket().onclose?.({ code: 1006 }));
    await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(first + 1), T);
    // The next attempt fails too, never having opened: asked again, still no answer, still retrying.
    act(() => socket().onclose?.({ code: 1006 }));
    await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(first + 2), T);
    expect(gets(calls, "/session")).toHaveLength(reads + 2);
    expect(screen.queryByRole("dialog")).toBeNull();
    // Back online, the socket opens.
    online = true;
    act(() => socket().open());
    expect(await screen.findByRole("status", { name: /Connected/ }, T)).toBeInTheDocument();
  });
});

describe("an incomplete sign-out (core's 400: more session cookies than it reads)", () => {
  const TOO_MANY = () => reply(400, { error: { code: "bad_request", message: "too many session cookies; complete sign-out could not be confirmed" } });
  const incomplete = () => document.querySelector("[data-slot=sign-out-incomplete]");

  it("its warning outlasts the session: in the shell, in the sign-in dialog, and after signing in again, until dismissed", async () => {
    const user = userEvent.setup();
    let signedIn = true;
    mockApi([
      { method: "GET", path: "/session", refuses: true, body: () => (signedIn ? SESSION : expired()) },
      {
        method: "POST",
        path: "/session",
        refuses: true,
        body: () => {
          signedIn = true;
          return SESSION;
        },
      },
      { method: "DELETE", path: "/session", refuses: true, body: TOO_MANY },
    ]);
    renderApp("/system");
    await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
    act(() => socket().open());
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    await waitFor(() => expect(incomplete()).toHaveTextContent(/Sign-out was incomplete: too many session cookies.*Clear this site's cookies.*doesn't end sessions on core/), T);
    expect(incomplete()).toHaveAttribute("role", "alert");
    // Core ended the session it read: the socket says so.
    signedIn = false;
    act(() => socket().onclose?.({ code: 4401 }));
    const dialog = await screen.findByRole("dialog", { name: "Your session ended" }, T);
    expect(within(dialog).getByRole("alert")).toHaveTextContent("Sign-out was incomplete");
    await user.type(within(dialog).getByLabelText("Admin password"), "the admin password");
    await user.click(within(dialog).getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    // Signed in again, the sessions core couldn't read may still be live: the warning stays.
    await waitFor(() => expect(incomplete()).toHaveTextContent("Sign-out was incomplete"), T);
    await user.click(within(incomplete() as HTMLElement).getByRole("button", { name: "Dismiss" }));
    expect(incomplete()).toBeNull();
  });

  it("answered while the socket's 4401 is out, it still shows in the sign-in dialog", async () => {
    const user = userEvent.setup();
    let signedIn = true;
    let answer!: () => void;
    mockApi([
      { method: "GET", path: "/session", refuses: true, body: () => (signedIn ? SESSION : expired()) },
      { method: "DELETE", path: "/session", refuses: true, body: () => new Promise((resolve) => (answer = () => resolve(TOO_MANY()))) },
    ]);
    renderApp("/system");
    await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
    act(() => socket().open());
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    await waitFor(() => expect(answer).toBeDefined(), T);
    signedIn = false;
    // The socket's check waits for the sign-out out before it (its deadline at most).
    act(() => socket().onclose?.({ code: 4401 }));
    await act(async () => {
      answer();
    });
    const dialog = await screen.findByRole("dialog", { name: "Your session ended" }, T);
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("Sign-out was incomplete"), T);
    await user.click(within(dialog).getByRole("button", { name: "Dismiss" }));
    expect(incomplete()).toBeNull();
  });

  it("core's 503 says when to try again", async () => {
    const user = userEvent.setup();
    mockApi([
      {
        method: "DELETE",
        path: "/session",
        refuses: true,
        headers: { "retry-after": "5" },
        body: () => reply(503, { error: { code: "unavailable", message: "session policy is updating; try again" } }),
      },
    ]);
    renderApp("/system");
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    const note = await screen.findByRole("alert", undefined, T);
    expect(note).toHaveTextContent("session policy is updating; try again Try again in 5 s.");
    expect(incomplete()).toBeNull();
  });
});
