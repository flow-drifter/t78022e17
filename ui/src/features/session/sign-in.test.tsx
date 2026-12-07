// #142: core's sessions as the page sees them (api/session.ts, features/session/sign-in.tsx),
// beyond the shell's own tests (components/layout/shell.test.tsx): the event socket's 4401, what
// the sign-in sends, core's limit on attempts, and a session that ended staying so.
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { request } from "@/api/http";
import type { SessionView } from "@/api/session";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { FakeWebSocket } from "@/test/setup";

const T = { timeout: 8000 };

const SESSION = { user: "admin", provider: "local", created_at: "2026-11-24T01:00:00.000000Z", expires_at: "2026-11-24T13:00:00.000000Z", idle_timeout_s: 3600 };
const ended = { name: "Your session ended" };
const socket = () => FakeWebSocket.instances.at(-1)!;

function expirableSessionRoutes(
  state: { cookie: "ok" | "expired_cookie" | "cleared" },
  onSignIn?: () => void,
) {
  return [
    {
      method: "GET" as const,
      path: "/session",
      refuses: true,
      body: () => {
        if (state.cookie === "ok") return SESSION;
        if (state.cookie === "expired_cookie") {
          state.cookie = "cleared";
          return reply(401, { error: { code: "session_expired", message: "the session ended" } });
        }
        return reply(401, { error: { code: "unauthenticated", message: "sign in first" } });
      },
    },
    {
      method: "POST" as const,
      path: "/session",
      body: () => {
        onSignIn?.();
        state.cookie = "ok";
        return SESSION;
      },
    },
  ];
}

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
    // Core clears the cookie with its first 401, so the answers after it say `unauthenticated`.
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

  it("keeps signed-in state and shows a retryable error when DELETE /session is refused or fails", async () => {
    let signedIn = true;
    let deleteMode: "503" | "400" | "network" | "ok" = "503";
    const { fetchMock } = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          signedIn
            ? SESSION
            : reply(401, { error: { code: "unauthenticated", message: "sign in first" } }),
      },
      {
        method: "DELETE",
        path: "/session",
        refuses: true,
        headers: { "retry-after": "2" },
        body: () => {
          if (deleteMode === "503") {
            return reply(503, { error: { code: "unavailable", message: "session policy updating; try again" } });
          }
          if (deleteMode === "400") {
            return reply(400, { error: { code: "bad_request", message: "too many session cookies presented" } });
          }
          signedIn = false;
          return reply(204, undefined);
        },
      },
    ]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "DELETE" && new URL(req.url).pathname.endsWith("/session") && deleteMode === "network") {
        throw new TypeError("network down");
      }
      return fetchMock(req);
    });
    try {
      const user = userEvent.setup();
      const { queryClient } = renderApp("/system");
      const clearSpy = vi.spyOn(queryClient, "clear");
      const signOutBtn = await screen.findByRole("button", { name: "Sign out" }, T);

      // 1. 503 unavailable: stays signed in, keeps cache and Sign out button, shows retryable alert.
      await user.click(signOutBtn);
      const alert503 = await screen.findByRole("alert", {}, T);
      expect(alert503).toHaveTextContent(/Sign-out was not confirmed/);
      expect(alert503).toHaveTextContent("session policy updating; try again (try again in 2 s)");
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(screen.getByRole("button", { name: "Sign out" })).toBeEnabled();
      expect(clearSpy).not.toHaveBeenCalled();

      // 2. Network failure: stays signed in, keeps alert mounted during retry,
      //    and restores focus to "Retry sign out" on failure.
      deleteMode = "network";
      const retryBtn = within(alert503).getByRole("button", { name: "Retry sign out" });
      await user.click(retryBtn);
      await waitFor(
        () => expect(screen.getByRole("alert")).toHaveTextContent(/Core can't be reached/i),
        T,
      );
      expect(screen.getByRole("button", { name: "Retry sign out" })).toHaveFocus();
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(screen.getByRole("button", { name: "Sign out" })).toBeEnabled();
      expect(clearSpy).not.toHaveBeenCalled();

      // 3. Retry succeeds (204) after ordinary transient errors: clears cache, removes error banner,
      //    opens Sign in dialog.
      deleteMode = "ok";
      await user.click(screen.getByRole("button", { name: "Retry sign out" }));
      expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
      expect(clearSpy).toHaveBeenCalledTimes(1);
      expect(queryClient.getQueryData(["session"])).toBeUndefined();
      expect(document.querySelector('[data-slot="sign-out-error"]')).toBeNull();
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("discards a stale DELETE /session failure if the session ended while sign-out was pending", async () => {
    let signedIn = true;
    let releaseDelete!: () => void;
    let deleteStarted = false;
    const { fetchMock } = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          signedIn
            ? SESSION
            : reply(401, { error: { code: "session_expired", message: "the session ended" } }),
      },
      {
        method: "POST",
        path: "/session",
        body: () => {
          signedIn = true;
          return SESSION;
        },
      },
      {
        method: "DELETE",
        path: "/session",
        refuses: true,
        body: () => reply(503, { error: { code: "unavailable", message: "try again" } }),
      },
    ]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "DELETE" && new URL(req.url).pathname.endsWith("/session")) {
        deleteStarted = true;
        await new Promise<void>((r) => {
          releaseDelete = r;
        });
      }
      return fetchMock(req);
    });
    try {
      const user = userEvent.setup();
      renderApp("/system");
      const signOutBtn = await screen.findByRole("button", { name: "Sign out" }, T);
      await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
      act(() => socket().open());

      // Start DELETE /session (held pending), then end the session via 4401 before DELETE settles.
      await user.click(signOutBtn);
      await waitFor(() => expect(deleteStarted).toBe(true), T);
      signedIn = false;
      act(() => socket().onclose?.({ code: 4401 }));
      const dialog = await screen.findByRole("dialog", ended, T);

      // Now let the pending DELETE /session fail with 503: error must be discarded.
      await act(async () => {
        releaseDelete();
      });

      // Sign in again: the stale warning from the ended session lifecycle must NOT appear.
      await user.type(within(dialog).getByLabelText("Admin password"), "the admin password");
      await user.click(within(dialog).getByRole("button", { name: "Sign in" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      expect(document.querySelector('[data-slot="sign-out-error"]')).toBeNull();
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("completes cache cleanup and signed-out transition when DELETE /session succeeds after a 4401 expiry notice, and aborts the DELETE request signal before replacement sign-in so the new cookie works", async () => {
    const cookieState: { cookie: "ok" | "expired_cookie" | "cleared" } = { cookie: "ok" };
    let releaseDelete!: () => void;
    let deleteCount = 0;
    let activeDeleteSignal: AbortSignal | null = null;
    let abortedBeforeSignIn = false;
    const { fetchMock } = mockApi([
      ...expirableSessionRoutes(cookieState, () => {
        abortedBeforeSignIn = activeDeleteSignal?.aborted ?? false;
      }),
      {
        method: "DELETE",
        path: "/session",
        body: () => {
          cookieState.cookie = "cleared";
          return reply(204, undefined);
        },
      },
    ]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "DELETE" && new URL(req.url).pathname.endsWith("/session")) {
        deleteCount += 1;
        activeDeleteSignal = req.signal;
        await new Promise<void>((r) => {
          releaseDelete = r;
        });
        // Per the Fetch Standard, an aborted fetch discards its response and never applies Set-Cookie.
        if (req.signal.aborted) {
          throw new DOMException("Aborted", "AbortError");
        }
      }
      return fetchMock(req);
    });
    try {
      const user = userEvent.setup();
      const { queryClient } = renderApp("/system");
      const clearSpy = vi.spyOn(queryClient, "clear");
      const signOutBtn = await screen.findByRole("button", { name: "Sign out" }, T);
      await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
      act(() => socket().open());

      // 1. Hold DELETE /session 204 while 4401 + GET /session 401 session_expired moves state to
      //    "expired": once DELETE resolves, cache must still clear and UI must switch to "Sign in".
      await user.click(signOutBtn);
      await waitFor(() => expect(deleteCount).toBe(1), T);
      cookieState.cookie = "expired_cookie";
      act(() => socket().onclose?.({ code: 4401 }));
      expect(await screen.findByRole("dialog", ended, T)).toBeInTheDocument();
      expect(clearSpy).not.toHaveBeenCalled();

      await act(async () => {
        releaseDelete();
      });
      const signInDialog = await screen.findByRole("dialog", { name: "Sign in to Picket" }, T);
      expect(clearSpy).toHaveBeenCalledTimes(1);
      expect(queryClient.getQueryData(["session"])).toBeUndefined();

      // 2. Sign back in, hold a second DELETE /session 204, expire via 4401 AND sign in again to a
      //    replacement session before the stale 204 settles. An unrelated AbortController abort
      //    must NOT mark the DELETE request aborted; only SignInDialog aborting the DELETE signal
      //    before POST /session prevents Set-Cookie: Max-Age=0 from clearing the new cookie.
      await user.type(within(signInDialog).getByLabelText("Admin password"), "the admin password");
      await user.click(within(signInDialog).getByRole("button", { name: "Sign in" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      const signOutBtn2 = await screen.findByRole("button", { name: "Sign out" }, T);
      await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(1), T);
      act(() => socket().open());

      await user.click(signOutBtn2);
      await waitFor(() => expect(deleteCount).toBe(2), T);
      const unrelated = new AbortController();
      unrelated.abort();
      expect((activeDeleteSignal as AbortSignal | null)?.aborted).toBe(false);

      cookieState.cookie = "expired_cookie";
      act(() => socket().onclose?.({ code: 4401 }));
      const expiredAgain = await screen.findByRole("dialog", ended, T);
      await user.type(within(expiredAgain).getByLabelText("Admin password"), "the admin password");
      await user.click(within(expiredAgain).getByRole("button", { name: "Sign in" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      expect(abortedBeforeSignIn).toBe(true);

      await act(async () => {
        releaseDelete();
      });
      expect(clearSpy).toHaveBeenCalledTimes(1);
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(screen.getByRole("button", { name: "Sign out" })).toBeEnabled();
      // Interrupting an unacknowledged DELETE /session with a replacement sign-in must keep an
      // unresolved sign-out warning visible until dismissed while keeping the new session usable.
      const interruptedAlert = await screen.findByRole("alert", {}, T);
      expect(interruptedAlert).toHaveTextContent(/Previous sign-out was interrupted before core confirmed revocation/i);
      await user.click(within(interruptedAlert).getByRole("button", { name: "Dismiss" }));
      expect(document.querySelector('[data-slot="sign-out-error"]')).toBeNull();
      // Verify the replacement session cookie is still intact and accepted by GET /session.
      const verified = await request<SessionView>("GET", "/session");
      expect(verified.user).toBe("admin");
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("keeps the 400 incomplete-sign-out warning unresolved across failed retries, 4401 orderings, 204 retries, and re-sign-in until dismissed", async () => {
    const cookieState: { cookie: "ok" | "expired_cookie" | "cleared" } = { cookie: "ok" };
    let deleteMode: "400" | "503" | "204" = "400";
    let holdDelete = false;
    let releaseDelete!: () => void;
    let deleteCount = 0;
    const { fetchMock } = mockApi([
      ...expirableSessionRoutes(cookieState),
      {
        method: "DELETE",
        path: "/session",
        refuses: true,
        body: () => {
          if (deleteMode === "400") {
            return reply(400, {
              error: {
                code: "bad_request",
                message: "too many session cookies; complete sign-out could not be confirmed",
              },
            });
          }
          if (deleteMode === "503") {
            return reply(503, { error: { code: "unavailable", message: "temporary outage" } });
          }
          cookieState.cookie = "cleared";
          return reply(204, undefined);
        },
      },
    ]);
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "DELETE" && new URL(req.url).pathname.endsWith("/session")) {
        deleteCount += 1;
        if (holdDelete) {
          await new Promise<void>((r) => {
            releaseDelete = r;
          });
        }
      }
      return fetchMock(req);
    });
    try {
      const user = userEvent.setup();
      renderApp("/system");
      const signOutBtn = await screen.findByRole("button", { name: "Sign out" }, T);
      await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
      act(() => socket().open());

      // Ordering 1: 400 arrives first with honest guidance (cookie removal required before sign-in,
      // and not claiming cookie clearing revokes server sessions), then a subsequent 503 retry
      // fails while still signed in — incomplete warning MUST remain intact across the failed retry
      // AND across 4401 -> session_expired.
      await user.click(signOutBtn);
      const alert400 = await screen.findByRole("alert", {}, T);
      expect(alert400).toHaveTextContent(
        /complete sign-out could not be confirmed.*Clear excessive site cookies in your browser before signing in again; clearing browser cookies alone does not revoke sessions on core/i,
      );

      deleteMode = "503";
      await user.click(within(alert400).getByRole("button", { name: "Retry sign out" }));
      await waitFor(
        () => expect(screen.getByRole("alert")).toHaveTextContent(/complete sign-out could not be confirmed.*Latest retry failed.*temporary outage/i),
        T,
      );

      cookieState.cookie = "expired_cookie";
      act(() => socket().onclose?.({ code: 4401 }));
      const dialog1 = await screen.findByRole("dialog", ended, T);
      const alert1 = within(dialog1).getByRole("alert");
      expect(alert1).toHaveTextContent(/complete sign-out could not be confirmed/i);
      // Signed-out dialog must NOT offer Retry sign out (an empty-cookie 204 cannot confirm omitted
      // credentials were revoked and must not race with POST /session).
      expect(within(dialog1).queryByRole("button", { name: "Retry sign out" })).toBeNull();

      // Re-sign-in keeps the unresolved warning visible until explicitly dismissed.
      await user.type(within(dialog1).getByLabelText("Admin password"), "the admin password");
      await user.click(within(dialog1).getByRole("button", { name: "Sign in" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      const persistedAfterSignIn = await screen.findByRole("alert", {}, T);
      expect(persistedAfterSignIn).toHaveTextContent(/complete sign-out could not be confirmed/i);

      // Even a 204 retry after an earlier 400 signs out this browser without falsely clearing the
      // unresolved partial-revocation advisory until the user dismisses it.
      deleteMode = "204";
      await user.click(within(persistedAfterSignIn).getByRole("button", { name: "Retry sign out" }));
      const signedOutDialog = await screen.findByRole("dialog", { name: "Sign in to Picket" }, T);
      const persistedAfter204 = within(signedOutDialog).getByRole("alert");
      expect(persistedAfter204).toHaveTextContent(/complete sign-out could not be confirmed/i);
      await user.click(within(persistedAfter204).getByRole("button", { name: "Dismiss" }));
      expect(within(signedOutDialog).queryByRole("alert")).toBeNull();

      // Sign back in for Ordering 2: 4401 -> session_expired arrives BEFORE the 400 response.
      await user.type(within(signedOutDialog).getByLabelText("Admin password"), "the admin password");
      await user.click(within(signedOutDialog).getByRole("button", { name: "Sign in" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      const signOutBtn2 = await screen.findByRole("button", { name: "Sign out" }, T);
      await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(1), T);
      act(() => socket().open());

      deleteMode = "400";
      holdDelete = true;
      const beforeCount = deleteCount;
      await user.click(signOutBtn2);
      await waitFor(() => expect(deleteCount).toBe(beforeCount + 1), T);
      cookieState.cookie = "expired_cookie";
      act(() => socket().onclose?.({ code: 4401 }));
      const dialog2 = await screen.findByRole("dialog", ended, T);

      await act(async () => {
        releaseDelete();
      });
      const alert2 = await within(dialog2).findByRole("alert", {}, T);
      expect(alert2).toHaveTextContent(/complete sign-out could not be confirmed/i);
      expect(within(dialog2).queryByRole("button", { name: "Retry sign out" })).toBeNull();
      await user.click(within(alert2).getByRole("button", { name: "Dismiss" }));
      expect(within(dialog2).queryByRole("alert")).toBeNull();
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }
  });

  it("surfaces an unresolved sign-out warning when DELETE /session loses its transport response in either ordering with 4401 expiry", async () => {
    const cookieState: { cookie: "ok" | "expired_cookie" | "cleared" } = { cookie: "ok" };
    let holdDelete = false;
    let releaseDelete!: () => void;
    let deleteCount = 0;
    const { fetchMock } = mockApi(expirableSessionRoutes(cookieState));
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "DELETE" && new URL(req.url).pathname.endsWith("/session")) {
        deleteCount += 1;
        if (holdDelete) {
          await new Promise<void>((r) => {
            releaseDelete = r;
          });
        }
        throw new TypeError("connection dropped");
      }
      return fetchMock(req);
    });
    try {
      const user = userEvent.setup();
      renderApp("/system");
      const signOutBtn = await screen.findByRole("button", { name: "Sign out" }, T);
      await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(0), T);
      act(() => socket().open());

      // Ordering A: 4401 ends the session FIRST, then the pending DELETE fails with a transport drop.
      holdDelete = true;
      await user.click(signOutBtn);
      await waitFor(() => expect(deleteCount).toBe(1), T);
      cookieState.cookie = "expired_cookie";
      act(() => socket().onclose?.({ code: 4401 }));
      const dialogA = await screen.findByRole("dialog", ended, T);

      await act(async () => {
        releaseDelete();
      });
      const alertA = await within(dialogA).findByRole("alert", {}, T);
      expect(alertA).toHaveTextContent(/Sign-out response was lost before core confirmed revocation/i);
      await user.type(within(dialogA).getByLabelText("Admin password"), "the admin password");
      await user.click(within(dialogA).getByRole("button", { name: "Sign in" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      const persistedA = await screen.findByRole("alert", {}, T);
      expect(persistedA).toHaveTextContent(/Sign-out response was lost before core confirmed revocation/i);
      await user.click(within(persistedA).getByRole("button", { name: "Dismiss" }));
      expect(document.querySelector('[data-slot="sign-out-error"]')).toBeNull();

      // Ordering B: DELETE fails with a transport drop FIRST while signed in, then 4401 ends the session.
      holdDelete = false;
      await waitFor(() => expect(FakeWebSocket.instances.length).toBeGreaterThan(1), T);
      act(() => socket().open());
      await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
      await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent(/Core can't be reached/i), T);

      cookieState.cookie = "expired_cookie";
      act(() => socket().onclose?.({ code: 4401 }));
      const dialogB = await screen.findByRole("dialog", ended, T);
      const alertB = within(dialogB).getByRole("alert");
      expect(alertB).toHaveTextContent(/The session ended before core confirmed sign-out/i);
      await user.click(within(alertB).getByRole("button", { name: "Dismiss" }));
      expect(within(dialogB).queryByRole("alert")).toBeNull();
    } finally {
      vi.stubGlobal("fetch", fetchMock);
    }
  });
});
