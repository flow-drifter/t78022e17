// #142: core's sessions as the page sees them (api/session.ts, features/session/sign-in.tsx),
// beyond the shell's own tests (components/layout/shell.test.tsx): the event socket's 4401, what
// the sign-in sends, core's limit on attempts, and a session that ended staying so.
import { describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { FakeWebSocket } from "@/test/setup";

const T = { timeout: 8000 };

const SESSION = { user: "admin", provider: "local", created_at: "2026-11-24T01:00:00.000000Z", expires_at: "2026-11-24T13:00:00.000000Z", idle_timeout_s: 3600, id: "c2Vzc2lvbi1BLWlkLTAwMQ" };
const ended = { name: "Your session ended" };
const socket = () => FakeWebSocket.instances.at(-1)!;

describe("sign-in", () => {
  it("a socket closed with 4401 asks for the password, keeps the page's drafts, and connects again once signed in", async () => {
    let signedIn = true;
    const { calls } = mockApi([
      { method: "GET", path: "/session", refuses: true, body: () => (signedIn ? SESSION : reply(401, { error: { code: "session_expired", message: "the session ended" } })) },
      {
        method: "POST",
        path: "/session",
        body: () => {
          signedIn = true;
          return SESSION;
        },
      },
    ]);
    renderApp("/settings?tab=password");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Current password", undefined, T), "a draft");
    await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
    act(() => socket().open());
    const opened = FakeWebSocket.instances.length;
    // Core ended the session (a sign-out elsewhere, a password change elsewhere, expiry); the
    // page asks core, which says so.
    signedIn = false;
    act(() => socket().onclose?.({ code: 4401 }));
    const dialog = await screen.findByRole("dialog", ended, T);
    // The page stays mounted beneath, hidden and out of reach.
    expect(document.querySelector("main")?.closest("[inert]")).not.toBeNull();
    // No reconnect while signed out: core would refuse the upgrade.
    await new Promise((r) => setTimeout(r, 1500));
    expect(FakeWebSocket.instances.length).toBe(opened);
    await user.type(within(dialog).getByLabelText("Admin password"), "the admin password");
    await user.click(within(dialog).getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    const signIn = calls.find((c) => c.method === "POST" && c.path === "/session")!;
    expect(signIn.body).toEqual({ user: "admin", password: "the admin password" });
    expect(signIn.headers.get("X-Picket-UI")).toBe("1");
    expect(signIn.headers.get("Content-Type")).toBe("application/json");
    await waitFor(() => expect(FakeWebSocket.instances.length).toBe(opened + 1), T);
    expect(screen.getByLabelText("Current password")).toHaveValue("a draft");
  });

  it("a 4401 after a password change made here reconnects: this browser holds the new session", async () => {
    const { calls } = mockApi();
    renderApp("/system");
    await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
    act(() => socket().open());
    const opened = FakeWebSocket.instances.length;
    const reads = calls.filter((c) => c.method === "GET" && c.path === "/session").length;
    act(() => socket().onclose?.({ code: 4401 }));
    await waitFor(() => expect(FakeWebSocket.instances.length).toBe(opened + 1), T);
    expect(calls.filter((c) => c.method === "GET" && c.path === "/session")).toHaveLength(reads + 1);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("says when core's limit on sign-ins lets the next one through", async () => {
    mockApi([
      { method: "GET", path: "/session", refuses: true, body: () => reply(401, { error: { code: "unauthenticated", message: "sign in first" } }) },
      {
        method: "POST",
        path: "/session",
        refuses: true,
        headers: { "retry-after": "60" },
        body: () => reply(429, { error: { code: "too_many_requests", message: "too many failed sign-ins; try again later" } }),
      },
    ]);
    renderApp("/system");
    const dialog = await screen.findByRole("dialog", { name: "Sign in to Picket" }, T);
    const user = userEvent.setup();
    await user.type(within(dialog).getByLabelText("Admin password"), "a guess");
    await user.click(within(dialog).getByRole("button", { name: "Sign in" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("too many failed sign-ins; try again later (try again in 60 s)");
  });

  it("a session that ended stays so when later answers only say there is none", async () => {
    let n = 0;
    // Later answers may say only `unauthenticated` (a request sent without a cookie): the page
    // keeps saying the session ended.
    const refused = (_c: Call) => reply(401, { error: { code: n++ === 0 ? "session_expired" : "unauthenticated", message: "sign in" } });
    mockApi([
      { method: "GET", path: "/session", refuses: true, body: refused },
      { path: "/alerts", refuses: true, body: refused },
      { path: "/identity", refuses: true, body: refused },
    ]);
    renderApp("/system");
    expect(await screen.findByRole("dialog", ended, T)).toBeInTheDocument();
    await waitFor(() => expect(n).toBeGreaterThan(1), T);
    expect(screen.getByRole("dialog", ended)).toBeInTheDocument();
  });
});
