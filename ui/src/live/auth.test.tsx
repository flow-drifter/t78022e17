import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { resetPageDataset } from "@/api/dataset";
import { session } from "@/api/session";
import { makeQueryClient } from "@/lib/query-client";
import { MAX_PASSWORD_BYTES, passwordByteLength, validateNewPassword } from "@/lib/password";
import { qk } from "@/api/queries/keys";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { openSocket, socket } from "@/test/sockets";
import { LiveApp } from "./app";

function installMatchMedia(initialDark: boolean) {
  let dark = initialDark;
  const listeners = new Set<() => void>();
  const mql = {
    get matches() {
      return dark;
    },
    media: "(prefers-color-scheme: dark)",
    onchange: null,
    addEventListener: (_: string, fn: () => void) => listeners.add(fn),
    removeEventListener: (_: string, fn: () => void) => listeners.delete(fn),
    addListener: (fn: () => void) => listeners.add(fn),
    removeListener: (fn: () => void) => listeners.delete(fn),
    dispatchEvent: (): boolean => true,
  };
  const stub = vi.fn((query: string) => {
    if (query === "(prefers-color-scheme: dark)") return mql;
    return {
      matches: false,
      media: query,
      onchange: null,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
      dispatchEvent: (): boolean => false,
    };
  });
  vi.stubGlobal("matchMedia", stub);
  return {
    setDark(next: boolean) {
      dark = next;
      act(() => {
        for (const fn of [...listeners]) fn();
      });
    },
  };
}

function renderLive(path = "/") {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

describe("password policy helper", () => {
  it("accepts short passwords and exact 1,024-byte UTF-8 values, and rejects empty, over-limit, and control characters", () => {
    expect(validateNewPassword("")).toMatch(/enter a new password/i);
    expect(validateNewPassword("a")).toBeNull();
    expect(validateNewPassword("short")).toBeNull();
    expect(validateNewPassword("é 🔑!")).toBeNull();
    expect(passwordByteLength("é".repeat(512))).toBe(MAX_PASSWORD_BYTES);
    expect(validateNewPassword("é".repeat(512))).toBeNull();
    expect(passwordByteLength("é".repeat(513))).toBe(MAX_PASSWORD_BYTES + 2);
    expect(validateNewPassword("é".repeat(513))).toMatch(/1,024 bytes/i);
    expect(validateNewPassword("x".repeat(MAX_PASSWORD_BYTES + 1))).toMatch(/1,024 bytes/i);
    expect(validateNewPassword("a\tb")).toMatch(/control characters/i);
    expect(validateNewPassword("a\nb")).toMatch(/control characters/i);
    expect(validateNewPassword("a\u0085b")).toMatch(/control characters/i);
    expect(validateNewPassword("a\u0000b")).toMatch(/control characters/i);
  });
});

describe("live sign-in, first-run setup, expiry, logout, and per-account theme", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("handles sign-in errors, rate limits, first login setup with a short password, and session renewal", async () => {
    let signedIn = false;
    let initialPassword = true;
    let loginAttempts = 0;
    let sessionId = "sess-first";

    const api = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          signedIn
            ? {
                user: "admin",
                provider: "local",
                created_at: "2026-11-24T01:00:00Z",
                expires_at: "2026-11-24T13:00:00Z",
                idle_timeout_s: 3600,
                id: sessionId,
              }
            : reply(401, { error: { code: "unauthenticated", message: "sign in first" } }),
      },
      {
        method: "POST",
        path: "/session",
        refuses: true,
        body: (c: Call) => {
          loginAttempts++;
          const pw = (c.body as { password?: string } | undefined)?.password;
          if (loginAttempts === 1) {
            return reply(401, { error: { code: "invalid_credentials", message: "wrong password" } });
          }
          if (loginAttempts === 2) {
            return reply(429, { error: { code: "too_many_requests", message: "too many failed logins" } });
          }
          if (pw === "init-pass") {
            signedIn = true;
            return {
              user: "admin",
              provider: "local",
              created_at: "2026-11-24T01:00:00Z",
              expires_at: "2026-11-24T13:00:00Z",
              idle_timeout_s: 3600,
              id: sessionId,
            };
          }
          return reply(401, { error: { code: "invalid_credentials", message: "wrong password" } });
        },
      },
      {
        method: "GET",
        path: "/account",
        body: () => ({
          user: "admin",
          provider: "local",
          initial_password: initialPassword,
          password_changed_at: "2026-11-24T01:00:00Z",
          theme: null,
          compact_rows: false,
        }),
      },
      {
        method: "POST",
        path: "/account/password",
        refuses: true,
        body: (c: Call) => {
          const b = c.body as { current?: string; new?: string };
          if (b.current !== "init-pass") {
            return reply(403, { error: { code: "forbidden", message: "the current password is wrong" } });
          }
          initialPassword = false;
          sessionId = "sess-renewed";
          return reply(204, undefined);
        },
      },
    ]);

    renderLive("/");

    // Starts on sign-in screen; short password is sent directly (no client-side floor on sign-in).
    await screen.findByRole("heading", { name: "Sign in to Picket" });
    const pwInput = screen.getByLabelText("Password");
    fireEvent.change(pwInput, { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("The password is wrong.")).toBeInTheDocument();

    // Rate-limit refusal is shown clearly.
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText(/too many failed logins/i)).toBeInTheDocument();

    // Real first login leads to FirstRunSetup.
    fireEvent.change(pwInput, { target: { value: "init-pass" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByRole("heading", { name: "Set administrator password" });

    // Paste with control character is blocked with explicit warning.
    const newInput = screen.getByLabelText("New password");
    fireEvent.paste(newInput, {
      clipboardData: { getData: () => "two\nlines" },
    });
    expect(await screen.findByText("Password not pasted")).toBeInTheDocument();

    // Clear paste warning, reject multibyte over-limit (> 1024 bytes), then accept short password.
    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "init-pass" } });
    fireEvent.change(newInput, { target: { value: "é".repeat(513) } });
    fireEvent.change(screen.getByLabelText("Confirm new password"), { target: { value: "é".repeat(513) } });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByText(/1,024 bytes/i)).toBeInTheDocument();

    // Short password ("ok!") succeeds, renews session, and enters the live console with no demo badge.
    fireEvent.change(newInput, { target: { value: "ok!" } });
    fireEvent.change(screen.getByLabelText("Confirm new password"), { target: { value: "ok!" } });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));

    await screen.findByRole("heading", { name: "Overview" });
    expect(screen.queryByText("Demo")).not.toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "POST" && c.path === "/account/password")).toBe(true);
  });

  it("moves to expired sign-in when the event socket closes with 4401 and Core confirms session_expired", async () => {
    let expired = false;
    mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          expired
            ? reply(401, { error: { code: "session_expired", message: "your session expired" } })
            : {
                user: "admin",
                provider: "local",
                created_at: "2026-11-24T01:00:00Z",
                expires_at: "2026-11-24T13:00:00Z",
                idle_timeout_s: 3600,
                id: "sess-1",
              },
      },
    ]);

    renderLive("/");
    await screen.findByRole("heading", { name: "Overview" });
    openSocket();

    expired = true;
    act(() => {
      socket().onclose?.({ code: 4401 });
    });

    expect(await screen.findByRole("heading", { name: "Session expired" })).toBeInTheDocument();
  });

  it("handles logout failures (503 retry with named session, 409 session_mismatch, 409 session_unconfirmed, and 400 incomplete sign-out warning)", async () => {
    let mode: "503" | "409-mismatch" | "409-unconfirmed" | "400" = "503";
    let sessionAlive = true;
    const api = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          sessionAlive
            ? {
                user: "admin",
                provider: "local",
                created_at: "2026-11-24T01:00:00Z",
                expires_at: "2026-11-24T13:00:00Z",
                idle_timeout_s: 3600,
                id: "c2Vzc2lvbi1BLWlkLTAwMQ",
              }
            : reply(401, { error: { code: "unauthenticated", message: "sign in first" } }),
      },
      {
        method: "DELETE",
        path: "/session",
        refuses: true,
        headers: { "retry-after": "5" },
        body: () => {
          if (mode === "503") {
            return reply(503, { error: { code: "unavailable", message: "session store busy" } });
          }
          if (mode === "409-mismatch") {
            return reply(409, { error: { code: "session_mismatch", message: "session changed" } });
          }
          if (mode === "409-unconfirmed") {
            sessionAlive = false;
            return reply(409, { error: { code: "session_unconfirmed", message: "no cookie for named session" } });
          }
          return reply(400, {
            error: {
              code: "bad_request",
              message:
                "too many session cookies (more than 32 matching cookies were presented); any sessions within the first 32 were ended, but complete sign-out could not be confirmed",
            },
          });
        },
      },
    ]);

    renderLive("/");
    await screen.findByRole("heading", { name: "Overview" });
    openSocket();

    // Open account menu and click Log out -> 503 leaves user signed in with Try again banner.
    fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Log out" }));
    expect(await screen.findByText("Sign-out not confirmed")).toBeInTheDocument();
    expect(screen.getByText(/session store busy/i)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Overview" })).toBeInTheDocument();

    // Retry sends named ?session=<id>; 409 session_mismatch clears failure and notifies.
    mode = "409-mismatch";
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(screen.queryByText("Sign-out not confirmed")).not.toBeInTheDocument());
    expect(await screen.findByText(/Another tab already signed in/i)).toBeInTheDocument();
    const retryCall = api.calls.filter((c) => c.method === "DELETE" && c.path === "/session").at(-1);
    expect(retryCall?.query.get("session")).toBe("c2Vzc2lvbi1BLWlkLTAwMQ");

    // 400 cookie overflow signs out AND persists Incomplete sign-out warning until dismissed.
    mode = "400";
    fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Log out" }));
    await screen.findByRole("heading", { name: "Sign in to Picket" });
    expect(screen.getByText("Incomplete sign-out")).toBeInTheDocument();
    expect(screen.getByText(/clear this site's cookies in your browser/i)).toBeInTheDocument();
    expect(screen.getByText(/change the admin password, or restart Core/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText("Incomplete sign-out")).not.toBeInTheDocument();
  });

  it("exits signed-in state cleanly on 409 session_unconfirmed instead of looping retries", async () => {
    let mode: "503" | "409-unconfirmed" = "503";
    let alive = true;
    mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          alive
            ? {
                user: "admin",
                provider: "local",
                created_at: "2026-11-24T01:00:00Z",
                expires_at: "2026-11-24T13:00:00Z",
                idle_timeout_s: 3600,
                id: "sess-unconfirmed",
              }
            : reply(401, { error: { code: "unauthenticated", message: "sign in first" } }),
      },
      {
        method: "DELETE",
        path: "/session",
        refuses: true,
        body: () => {
          if (mode === "503") {
            return reply(503, { error: { code: "unavailable", message: "busy" } });
          }
          alive = false;
          return reply(409, { error: { code: "session_unconfirmed", message: "cookie already cleared" } });
        },
      },
    ]);

    renderLive("/");
    await screen.findByRole("heading", { name: "Overview" });
    openSocket();

    fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Log out" }));
    expect(await screen.findByText("Sign-out not confirmed")).toBeInTheDocument();

    mode = "409-unconfirmed";
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("heading", { name: "Sign in to Picket" })).toBeInTheDocument();
  });

  it("gates dashboard mounting until GET /account settles and shows retry on account load failure", async () => {
    let answerAccount!: (value: unknown) => void;
    const firstAccount = new Promise((resolve) => { answerAccount = resolve; });
    let failAccount = true;
    let initialPassword = true;
    const api = mockApi([
      {
        method: "GET",
        path: "/account",
        refuses: true,
        body: () =>
          failAccount
            ? firstAccount
            : {
                user: "admin",
                provider: "local",
                initial_password: initialPassword,
                password_changed_at: "2026-11-24T01:00:00Z",
                theme: null,
                compact_rows: false,
              },
      },
    ]);

    renderLive("/");
    await screen.findByText("Loading your account…");
    expect(screen.getByRole("status")).toHaveTextContent("Loading your account…");
    expect(document.querySelector("main.workspace, nav, button, input, a")).toBeNull();
    expect(api.calls.some((c) => c.path === "/alerts")).toBe(false);
    answerAccount(reply(500, { error: { code: "internal", message: "account store offline" } }));
    expect(await screen.findByRole("heading", { name: "Unable to load account" })).toBeInTheDocument();
    expect(screen.getByText(/account store offline/i)).toBeInTheDocument();
    // Dashboard must NOT have mounted or fetched alerts while account failed/pending.
    expect(api.calls.some((c) => c.path === "/alerts")).toBe(false);

    failAccount = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("heading", { name: "Set administrator password" })).toBeInTheDocument();
    expect(api.calls.some((c) => c.path === "/alerts")).toBe(false);
    initialPassword = false;
  });

  it("handles OutcomeUnknown timeout on sign-in", async () => {
    mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () => reply(401, { error: { code: "unauthenticated", message: "sign in first" } }),
      },
      {
        method: "POST",
        path: "/session",
        body: () => new Promise(() => {}),
      },
    ]);

    renderLive("/");
    await screen.findByRole("heading", { name: "Sign in to Picket" });

    vi.useFakeTimers();
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15_100);
    });
    expect(screen.getByText(/Sign-in did not answer in time/i)).toBeInTheDocument();
  });

  it("handles OutcomeUnknown timeouts on password change and sign-out", async () => {
    mockApi([
      {
        method: "POST",
        path: "/account/password",
        body: () => new Promise(() => {}),
      },
      {
        method: "DELETE",
        path: "/session",
        body: () => new Promise(() => {}),
      },
      {
        method: "GET",
        path: "/account",
        body: {
          user: "admin",
          provider: "local",
          initial_password: true,
          password_changed_at: "2026-11-24T01:00:00Z",
          theme: null,
          compact_rows: false,
        },
      },
    ]);

    renderLive("/");
    await screen.findByRole("heading", { name: "Set administrator password" });

    vi.useFakeTimers();
    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "init" } });
    fireEvent.change(screen.getByLabelText("New password"), { target: { value: "short!" } });
    fireEvent.change(screen.getByLabelText("Confirm new password"), { target: { value: "short!" } });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15_100);
    });
    expect(screen.getByText(/Password change did not answer in time/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Log out" }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_100);
    });
    expect(screen.getByText("Sign-out not confirmed")).toBeInTheDocument();
    expect(screen.getByText(/Sign-out did not get an answer in time/i)).toBeInTheDocument();
  });

  it("saves theme per account, follows browser when unset or signed out, and isolates theme across account switches", async () => {
    const media = installMatchMedia(true);
    let currentUser: "admin" | "operator" | null = "admin";
    const themes: Record<"admin" | "operator", "light" | "dark" | null> = {
      admin: null,
      operator: "light",
    };

    const api = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          currentUser
            ? {
                user: currentUser,
                provider: "local",
                created_at: "2026-11-24T01:00:00Z",
                expires_at: "2026-11-24T13:00:00Z",
                idle_timeout_s: 3600,
                id: `sess-${currentUser}`,
              }
            : reply(401, { error: { code: "unauthenticated", message: "sign in first" } }),
      },
      {
        method: "POST",
        path: "/session",
        body: () => {
          currentUser = "operator";
          return {
            user: "operator",
            provider: "local",
            created_at: "2026-11-24T01:00:00Z",
            expires_at: "2026-11-24T13:00:00Z",
            idle_timeout_s: 3600,
            id: "sess-operator",
          };
        },
      },
      {
        method: "DELETE",
        path: "/session",
        status: 204,
        body: () => {
          currentUser = null;
          return undefined;
        },
      },
      {
        method: "GET",
        path: "/account",
        body: () => ({
          user: currentUser ?? "admin",
          provider: "local",
          initial_password: false,
          password_changed_at: "2026-11-24T01:00:00Z",
          theme: currentUser ? themes[currentUser] : null,
          compact_rows: false,
        }),
      },
      {
        method: "PUT",
        path: "/account/preferences",
        body: (c: Call) => {
          const next = (c.body as { theme?: "light" | "dark" | null }).theme ?? null;
          if (currentUser) themes[currentUser] = next;
          return {
            user: currentUser ?? "admin",
            provider: "local",
            initial_password: false,
            password_changed_at: "2026-11-24T01:00:00Z",
            theme: next,
            compact_rows: false,
          };
        },
      },
    ]);

    const { qc } = renderLive("/");
    await screen.findByRole("heading", { name: "Overview" });

    // Admin has theme=null -> follows browser preference (dark -> light -> dark).
    expect(document.documentElement.dataset.theme).toBe("dark");
    media.setDark(false);
    expect(document.documentElement.dataset.theme).toBe("light");
    media.setDark(true);
    expect(document.documentElement.dataset.theme).toBe("dark");

    // Admin saves Light theme via PUT /account/preferences.
    fireEvent.click(screen.getByRole("button", { name: "Switch theme" }));
    fireEvent.click(await screen.findByRole("menuitemradio", { name: "Light" }));
    await waitFor(() => expect(document.documentElement.dataset.theme).toBe("light"));
    expect(api.calls.some((c) => c.method === "PUT" && c.path === "/account/preferences")).toBe(true);
    expect(themes.admin).toBe("light");

    // A later server refresh (e.g. changed in another tab) updates the active theme instead of staying masked.
    themes.admin = "dark";
    await act(async () => {
      await qc.refetchQueries({ queryKey: qk.account, exact: true });
    });
    await waitFor(() => expect(document.documentElement.dataset.theme).toBe("dark"));
    themes.admin = "light";
    await act(async () => {
      await qc.refetchQueries({ queryKey: qk.account, exact: true });
    });
    await waitFor(() => expect(document.documentElement.dataset.theme).toBe("light"));

    // Browser dark preference does not override admin's explicit Light choice.
    media.setDark(true);
    expect(document.documentElement.dataset.theme).toBe("light");

    // Sign out -> signed-out view follows browser preference (dark).
    fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Log out" }));
    await screen.findByRole("heading", { name: "Sign in to Picket" });
    expect(document.documentElement.dataset.theme).toBe("dark");

    // Sign in as operator (whose saved theme is light) -> applies operator's saved theme.
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "op-pass" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByRole("heading", { name: "Overview" });
    await waitFor(() => expect(document.documentElement.dataset.theme).toBe("light"));

    // Operator resets theme to Auto (null) -> follows browser dark immediately.
    fireEvent.click(screen.getByRole("button", { name: "Switch theme" }));
    fireEvent.click(await screen.findByRole("menuitemradio", { name: "Auto" }));
    await waitFor(() => expect(document.documentElement.dataset.theme).toBe("dark"));
    expect(themes.operator).toBeNull();
  });

  it("keeps a saved preference when an older account read finishes late", async () => {
    installMatchMedia(false);
    const account = {
      user: "admin",
      provider: "local",
      initial_password: false,
      password_changed_at: "2026-11-24T01:00:00Z",
      theme: null,
      compact_rows: false,
    };
    let release!: () => void;
    const held = new Promise<void>((resolve) => { release = resolve; });
    let reads = 0;
    mockApi([
      {
        method: "GET",
        path: "/account",
        body: async () => {
          reads++;
          if (reads === 2) await held;
          return account;
        },
      },
      { method: "PUT", path: "/account/preferences", body: { ...account, compact_rows: true } },
    ]);
    const { qc, container } = renderLive("/");
    await screen.findByRole("heading", { name: "Overview" });
    await waitFor(() => expect(qc.getQueryData(qk.account)).toMatchObject({ compact_rows: false }));

    const refetch = qc.refetchQueries({ queryKey: qk.account, exact: true });
    await waitFor(() => expect(reads).toBe(2));
    fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
    fireEvent.click(await screen.findByRole("menuitemcheckbox", { name: "Compact rows" }));
    await waitFor(() => expect(qc.getQueryData(qk.account)).toMatchObject({ compact_rows: true }));
    await act(async () => {
      release();
      await refetch;
    });
    expect(qc.getQueryData(qk.account)).toMatchObject({ compact_rows: true });
    expect(container.querySelector(".console.compact")).not.toBeNull();
  });

  it("saves Compact rows per account, restores it on reload, keeps theme and sidebar, reverts a failed save, and never leaks across accounts", async () => {
    installMatchMedia(false);
    type User = "admin" | "operator";
    let currentUser: User | null = "admin";
    let nextUser: User = "admin";
    const saved: Record<User, { theme: "light" | "dark" | null; compact_rows: boolean }> = {
      admin: { theme: "dark", compact_rows: false },
      operator: { theme: null, compact_rows: true },
    };
    let failSave = false;
    let hold = false;
    let release: (() => void) | null = null;
    const releaseHeld = () => {
      const r = release;
      release = null;
      r?.();
    };
    const view = (user: User) => ({
      user,
      provider: "local",
      initial_password: false,
      password_changed_at: "2026-11-24T01:00:00Z",
      ...saved[user],
    });
    const sessionFor = (user: User) => ({
      user,
      provider: "local",
      created_at: "2026-11-24T01:00:00Z",
      expires_at: "2026-11-24T13:00:00Z",
      idle_timeout_s: 3600,
      id: `sess-${user}`,
    });
    const api = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          currentUser
            ? sessionFor(currentUser)
            : reply(401, { error: { code: "unauthenticated", message: "sign in first" } }),
      },
      {
        method: "POST",
        path: "/session",
        body: () => {
          currentUser = nextUser;
          return sessionFor(nextUser);
        },
      },
      {
        method: "DELETE",
        path: "/session",
        status: 204,
        body: () => {
          currentUser = null;
          return undefined;
        },
      },
      { method: "GET", path: "/account", body: () => view(currentUser ?? "admin") },
      {
        method: "PUT",
        path: "/account/preferences",
        refuses: true,
        body: async (c: Call) => {
          const user = currentUser ?? "admin";
          if (failSave) return reply(503, { error: { code: "unavailable", message: "core is busy" } });
          if (hold) {
            hold = false;
            await new Promise<void>((resolve) => (release = resolve));
          }
          Object.assign(saved[user], c.body);
          return view(user);
        },
      },
    ]);
    const shell = () => document.querySelector(".console");
    const openAccountMenu = () => {
      if (!screen.queryByRole("menuitem", { name: "Log out" })) {
        fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
      }
    };
    const closeAccountMenu = () => {
      if (screen.queryByRole("menuitem", { name: "Log out" })) {
        fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
      }
    };
    const compactItem = async () => {
      openAccountMenu();
      return screen.findByRole("menuitemcheckbox", { name: "Compact rows" });
    };
    const expectCompact = async (on: boolean) => {
      await waitFor(() => expect(shell()?.classList.contains("compact")).toBe(on));
      expect((await compactItem()).getAttribute("aria-checked")).toBe(String(on));
    };
    const signOut = async () => {
      openAccountMenu();
      fireEvent.click(await screen.findByRole("menuitem", { name: "Log out" }));
      await screen.findByRole("heading", { name: "Sign in to Picket" });
    };
    const signIn = async (user: User) => {
      nextUser = user;
      fireEvent.change(screen.getByLabelText("Password"), { target: { value: `${user}-pass` } });
      fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
      await screen.findByRole("heading", { name: "Overview" });
    };
    const preferencePuts = () => api.calls.filter((c) => c.method === "PUT" && c.path === "/account/preferences");

    // Unset (false) keeps normal density; the admin's saved theme applies.
    const first = renderLive("/");
    await screen.findByRole("heading", { name: "Overview" });
    await waitFor(() => expect(document.documentElement.dataset.theme).toBe("dark"));
    await expectCompact(false);

    // Open and collapse the Manage sidebar, then turn Compact rows on: only compact_rows is sent.
    fireEvent.click(screen.getByRole("button", { name: "Manage" }));
    fireEvent.click(await screen.findByRole("button", { name: "Collapse Manage" }));
    expect(document.getElementById("management")?.classList.contains("icons")).toBe(true);
    fireEvent.click(await compactItem());
    await expectCompact(true);
    await waitFor(() => expect(saved.admin.compact_rows).toBe(true));
    expect(preferencePuts().map((c) => c.body)).toEqual([{ compact_rows: true }]);
    expect(saved.admin.theme).toBe("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(document.getElementById("management")?.classList.contains("icons")).toBe(true);

    // A reload restores it from Core.
    first.unmount();
    renderLive("/");
    await screen.findByRole("heading", { name: "Overview" });
    await expectCompact(true);

    // A failed save reports it, and the switch and the table go back to the saved choice.
    failSave = true;
    fireEvent.click(await compactItem());
    expect(await screen.findByText("Compact rows preference not saved")).toBeInTheDocument();
    expect(screen.getByText(/Could not save Compact rows preference: core is busy/)).toBeInTheDocument();
    await expectCompact(true);
    expect(saved.admin.compact_rows).toBe(true);
    failSave = false;
    fireEvent.click(within(screen.getByText("Compact rows preference not saved").closest(".live-banners")!).getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText("Compact rows preference not saved")).not.toBeInTheDocument();

    // Turning it off is saved too, still without touching the theme.
    fireEvent.click(await compactItem());
    await expectCompact(false);
    await waitFor(() => expect(saved.admin.compact_rows).toBe(false));
    expect(saved.admin.theme).toBe("dark");

    // A theme save sends only the theme and keeps Compact rows.
    fireEvent.click(await compactItem());
    await expectCompact(true);
    await waitFor(() => expect(saved.admin.compact_rows).toBe(true));
    closeAccountMenu();
    fireEvent.click(screen.getByRole("button", { name: "Switch theme" }));
    fireEvent.click(await screen.findByRole("menuitemradio", { name: "Light" }));
    await waitFor(() => expect(saved.admin.theme).toBe("light"));
    expect(preferencePuts().at(-1)?.body).toEqual({ theme: "light" });
    await expectCompact(true);
    expect(saved.admin.compact_rows).toBe(true);

    // A failed save's warning doesn't come back on the next sign-in, even as the same account.
    failSave = true;
    fireEvent.click(await compactItem());
    expect(await screen.findByText("Compact rows preference not saved")).toBeInTheDocument();
    failSave = false;
    await signOut();
    await signIn("admin");
    await expectCompact(true);
    expect(screen.queryByText("Compact rows preference not saved")).not.toBeInTheDocument();

    // A save still running when the admin signs out (turning it off) never reaches the operator,
    // whose saved choice is on: neither the admin's choice nor the admin's answer shows there.
    hold = true;
    fireEvent.click(await compactItem());
    await expectCompact(false);
    await waitFor(() => expect(release).not.toBeNull());
    await signOut();
    await act(async () => releaseHeld());
    await signIn("operator");
    await expectCompact(true);
    expect(saved.admin.compact_rows).toBe(false);

    // A save queued behind a running one when the operator signs out is dropped, not sent for the
    // admin who signs in next; the running one still lands on the operator's account.
    hold = true;
    fireEvent.click(await compactItem());
    await waitFor(() => expect(release).not.toBeNull());
    fireEvent.click(await compactItem());
    await expectCompact(true);
    await signOut();
    await signIn("admin");
    await expectCompact(false);
    const sent = preferencePuts().length;
    await act(async () => {
      releaseHeld();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(preferencePuts()).toHaveLength(sent);
    expect(saved.operator.compact_rows).toBe(false);
    expect(saved.admin.compact_rows).toBe(false);
    await expectCompact(false);
    expect(screen.queryByText("Compact rows preference not saved")).not.toBeInTheDocument();
    expect(saved.operator.theme).toBeNull();
    expect(document.documentElement.dataset.theme).toBe("light");
  });

  it("gates the workspace until GET /identity succeeds, records X-Picket-Dataset, and fetches GET /account only once", async () => {
    resetPageDataset();
    let failIdentity = true;
    const api = mockApi([
      {
        method: "GET",
        path: "/identity",
        refuses: true,
        body: () =>
          failIdentity
            ? reply(503, { error: { code: "unavailable", message: "identity unavailable" } })
            : {
                instance_id: "inst-gated",
                fingerprint: "SHA256:gated",
                dataset: "d-gated-1",
                version: "0.2.0",
                lanca_zones: ["home.arpa"],
                services: { downloads: "", root: "", downloads_http: null, metrics: null },
              },
      },
      {
        method: "PUT",
        path: "/account/preferences",
        body: {
          user: "admin",
          provider: "local",
          initial_password: false,
          password_changed_at: "2026-11-24T01:00:00Z",
          theme: "dark",
          compact_rows: false,
        },
      },
    ]);

    renderLive("/");
    expect(await screen.findByRole("heading", { name: "Unable to load Core identity" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Overview" })).not.toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "GET" && c.path === "/account")).toHaveLength(1);

    failIdentity = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await screen.findByRole("heading", { name: "Overview" });

    // First write after bootstrap carries X-Picket-Dataset recorded from /identity.
    fireEvent.click(screen.getByRole("button", { name: "Switch theme" }));
    fireEvent.click(await screen.findByRole("menuitemradio", { name: "Dark" }));
    await waitFor(() =>
      expect(api.calls.some((c) => c.method === "PUT" && c.path === "/account/preferences")).toBe(true),
    );
    const putCall = api.calls.find((c) => c.method === "PUT" && c.path === "/account/preferences");
    expect(putCall?.headers.get("x-picket-dataset")).toBe("d-gated-1");
  });

  it("treats unexpected HTTP 200 HTML proxy answers on sign-in, password change, and sign-out as unconfirmed", async () => {
    let signedIn = false;
    let initialPassword = true;
    let htmlSignIn = true;
    mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          signedIn
            ? {
                user: "admin",
                provider: "local",
                created_at: "2026-11-24T01:00:00Z",
                expires_at: "2026-11-24T13:00:00Z",
                idle_timeout_s: 3600,
                id: "sess-html",
              }
            : reply(401, { error: { code: "unauthenticated", message: "sign in first" } }),
      },
      {
        method: "POST",
        path: "/session",
        body: () => {
          if (htmlSignIn) return reply(200, "<html>proxy login</html>");
          signedIn = true;
          return {
            user: "admin",
            provider: "local",
            created_at: "2026-11-24T01:00:00Z",
            expires_at: "2026-11-24T13:00:00Z",
            idle_timeout_s: 3600,
            id: "sess-html",
          };
        },
      },
      {
        method: "GET",
        path: "/account",
        body: () => ({
          user: "admin",
          provider: "local",
          initial_password: initialPassword,
          password_changed_at: "2026-11-24T01:00:00Z",
          theme: null,
          compact_rows: false,
        }),
      },
      {
        method: "POST",
        path: "/account/password",
        headers: { "content-type": "text/html" },
        body: () => reply(200, "<html>proxy page</html>"),
      },
      {
        method: "DELETE",
        path: "/session",
        headers: { "content-type": "text/html" },
        body: () => reply(200, "<html>proxy page</html>"),
      },
    ]);

    renderLive("/");
    await screen.findByRole("heading", { name: "Sign in to Picket" });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText(/Sign-in returned an unexpected response/i)).toBeInTheDocument();

    // Real sign-in succeeds, then proxy 200 HTML on password change and logout are rejected.
    htmlSignIn = false;
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByRole("heading", { name: "Set administrator password" });

    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "pw" } });
    fireEvent.change(screen.getByLabelText("New password"), { target: { value: "short!" } });
    fireEvent.change(screen.getByLabelText("Confirm new password"), { target: { value: "short!" } });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByText(/Password change returned an unexpected response/i)).toBeInTheDocument();

    initialPassword = false;
    fireEvent.click(screen.getByRole("button", { name: "Log out" }));
    expect(await screen.findByText("Sign-out not confirmed")).toBeInTheDocument();
    expect(screen.getByText(/Sign-out returned an unexpected response/i)).toBeInTheDocument();
  });

  it("keeps the user signed in on named 400 logout overflow and renders session banners outside .workspace", async () => {
    let firstDelete = true;
    const api = mockApi([
      {
        method: "GET",
        path: "/alerts",
        body: { items: [], next_cursor: null },
      },
      {
        method: "GET",
        path: "/alerts/1",
        body: {
          alert: {
            id: 1,
            kind: "edge_offline",
            dedupe_key: "edge_offline:e-1",
            title: "Gateway offline",
            type: "operational",
            area: "health",
            severity: "warning",
            edge: null,
            bundle: null,
            feed: null,
            feed_provider: null,
            first_seen: "2026-11-24T01:00:00Z",
            last_seen: "2026-11-24T01:05:00Z",
            count: 1,
            state: "open",
            resolved_by_hand: false,
            details: {},
          },
          history: [{ at: "2026-11-24T01:00:00Z", change: "raised", detail: null }],
          history_dropped: 0,
        },
      },
      {
        method: "DELETE",
        path: "/session",
        refuses: true,
        body: (c: Call) => {
          if (firstDelete) {
            firstDelete = false;
            return reply(503, { error: { code: "unavailable", message: "store busy" } });
          }
          expect(c.query.get("session")).toBeTruthy();
          return reply(400, { error: { code: "bad_request", message: "too many session cookies" } });
        },
      },
    ]);

    renderLive("/alerts/1");
    await screen.findByText("Alert summary");

    fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Log out" }));
    const banner = await screen.findByText("Sign-out not confirmed");
    // Session banner lives outside .workspace so mobile inspector hiding .workspace keeps it visible.
    expect(banner.closest(".workspace")).toBeNull();
    expect(banner.closest(".session-banners")).not.toBeNull();

    // Named retry gets 400 -> Core ended no sessions, so user stays signed in with recovery instructions.
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText(/No sessions were ended/i)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Sign in to Picket" })).not.toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "DELETE" && c.path === "/session")).toHaveLength(2);
  });

  it("hides stale logout failures and never targets a replacement session when another session replaces the cookie", async () => {
    let sessionId = "sess-original";
    const api = mockApi([
      {
        method: "GET",
        path: "/session",
        body: () => testSession(sessionId),
      },
      {
        method: "DELETE",
        path: "/session",
        refuses: true,
        body: () => reply(503, { error: { code: "unavailable", message: "store busy" } }),
      },
    ]);

    const { qc } = renderLive("/");
    await screen.findByRole("heading", { name: "Overview" });

    fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Log out" }));
    expect(await screen.findByText("Sign-out not confirmed")).toBeInTheDocument();

    // Another tab replaces the browser's cookie with a newer session; refetching GET /session updates the view.
    sessionId = "sess-replacement";
    await act(async () => {
      await qc.refetchQueries({ queryKey: qk.session, exact: true });
    });

    await waitFor(() => expect(screen.queryByText("Sign-out not confirmed")).not.toBeInTheDocument());
    expect(api.calls.filter((c) => c.method === "DELETE" && c.path === "/session")).toHaveLength(1);
  });

  it("moves to Session expired on password-change 401 and preserves unsaved drafts across expiry", async () => {
    let expired = false;
    mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          expired
            ? reply(401, { error: { code: "session_expired", message: "your session expired" } })
            : {
                user: "admin",
                provider: "local",
                created_at: "2026-11-24T01:00:00Z",
                expires_at: "2026-11-24T13:00:00Z",
                idle_timeout_s: 3600,
                id: "sess-draft",
              },
      },
      {
        method: "POST",
        path: "/session",
        body: () => {
          expired = false;
          return {
            user: "admin",
            provider: "local",
            created_at: "2026-11-24T01:00:00Z",
            expires_at: "2026-11-24T13:00:00Z",
            idle_timeout_s: 3600,
            id: "sess-draft-2",
          };
        },
      },
      {
        method: "GET",
        path: "/settings",
        body: {
          version: "v1",
          stored: [],
          release_keys: [],
          settings: {
            web: { port: 8443, session_idle: "1h", session_lifetime: "12h", names: [] },
            downloads: { port: 8444 },
            edge_api: { port: 8445 },
          },
          lanca: { zones: [], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
        },
      },
      {
        method: "POST",
        path: "/account/password",
        refuses: true,
        body: () => {
          expired = true;
          return reply(401, { error: { code: "session_expired", message: "your session expired" } });
        },
      },
    ]);

    renderLive("/administration");
    const idleInput = await screen.findByLabelText<HTMLInputElement>("Idle timeout");
    fireEvent.change(idleInput, { target: { value: "95m" } });

    // Submitting a password change after expiry triggers 401 session_expired -> Session expired screen.
    fireEvent.click(await screen.findByRole("button", { name: "Change password" }));
    const panel = await screen.findByRole("dialog", { name: "Change password" });
    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "old" } });
    fireEvent.change(screen.getByLabelText("New password"), { target: { value: "new!" } });
    fireEvent.change(screen.getByLabelText("Confirm new password"), { target: { value: "new!" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Change password" }));
    expect(await screen.findByRole("heading", { name: "Session expired" })).toBeInTheDocument();

    // Re-authenticating reveals the preserved draft in Administration.
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "old" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Session expired" })).not.toBeInTheDocument());
    expect(screen.getByLabelText<HTMLInputElement>("Idle timeout").value).toBe("95m");
  });

  it("recovers after explicit sign-out when POST /session answers unexpectedly but Core created the session, and preserves history state", async () => {
    let signedIn = true;
    mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          signedIn
            ? {
                user: "admin",
                provider: "local",
                created_at: "2026-11-24T01:00:00Z",
                expires_at: "2026-11-24T13:00:00Z",
                idle_timeout_s: 3600,
                id: "sess-probe",
              }
            : reply(401, { error: { code: "unauthenticated", message: "sign in first" } }),
      },
      {
        method: "DELETE",
        path: "/session",
        status: 204,
        body: () => {
          signedIn = false;
          return undefined;
        },
      },
      {
        method: "POST",
        path: "/session",
        headers: { "content-type": "text/html" },
        body: () => {
          // Core set the cookie, but an intermediary replaced the 200 body with HTML.
          signedIn = true;
          return reply(200, "<html>proxy wrapper</html>");
        },
      },
    ]);

    renderLive("/administration");
    await screen.findByRole("heading", { name: "Administration" });
    const stateBeforeLogout = window.history.state as { picketIndex?: number } | null;
    expect(typeof stateBeforeLogout?.picketIndex).toBe("number");

    fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Log out" }));
    await screen.findByRole("heading", { name: "Sign in to Picket" });
    // Explicit sign-out preserves history.state (picketIndex) when resetting URL to "/".
    expect((window.history.state as { picketIndex?: number } | null)?.picketIndex).toBe(
      stateBeforeLogout?.picketIndex,
    );

    // Sign-in hits OutcomeUnknown (proxy HTML), probes GET /session?activity=false, and enters console.
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();
  });

  function testSession(id: string, createdAt = "2026-11-24T01:00:00Z") {
    return {
      user: "admin",
      provider: "local",
      created_at: createdAt,
      expires_at: "2026-11-24T13:00:00Z",
      idle_timeout_s: 3600,
      id,
    };
  }

  it("hides Finder, menus, confirmation and nested dialogs on session expiry, restores sign-in focus, and preserves drafts without resuming destructive actions (#1234)", async () => {
    let expired = false;
    let deleteCalls = 0;
    const api = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          expired
            ? reply(401, { error: { code: "session_expired", message: "session expired" } })
            : testSession("sess-active"),
      },
      {
        method: "POST",
        path: "/session",
        body: () => {
          expired = false;
          return testSession("sess-reauth");
        },
      },
      {
        method: "GET",
        path: "/upstreams",
        body: {
          items: [
            {
              id: "u-1",
              name: "Quad9 DoT",
              protocol: "dot",
              ip: "9.9.9.9",
              port: 853,
              tls_host: "dns.quad9.net",
              operator: "quad9",
              block_page_ips: [],
            },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/upstreams/presets", body: [] },
      { method: "GET", path: "/trust-stores", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/references",
        pure: true,
        body: { kind: "upstream", id: "u-1", used_by: [], uses: [], complete: true },
      },
      {
        method: "GET",
        path: "/upstreams/u-1/health",
        body: { upstream_id: "u-1", sender: "core", sender_name: "Core", online: true, paths: [] },
      },
      {
        method: "GET",
        path: "/upstreams/u-1/resolved",
        body: {
          stored: { id: "u-1", name: "Quad9 DoT", protocol: "dot", ip: "9.9.9.9", port: 853 },
          inherited: {},
          effective: { id: "u-1", name: "Quad9 DoT", protocol: "dot", ip: "9.9.9.9", port: 853 },
          provenance: {},
          layers: [],
        },
      },
      {
        method: "DELETE",
        path: "/upstreams/u-1",
        body: () => {
          deleteCalls += 1;
          return reply(204, undefined);
        },
      },
      { method: "DELETE", path: "/session", status: 204, body: undefined },
    ]);

    renderLive("/upstreams");
    await screen.findByRole("heading", { name: "Upstreams" });
    openSocket();

    // 1. Open Finder, expire via event-stream 4401: Finder disappears, sign-in heading is accessible, password focused.
    fireEvent.click(screen.getByRole("button", { name: "Search Picket" }));
    expect(await screen.findByRole("dialog", { name: "Search Picket" })).toBeInTheDocument();

    expired = true;
    act(() => {
      socket().onclose?.({ code: 4401 });
    });

    const expiredHeading = await screen.findByRole("heading", { name: "Session expired" });
    expect(expiredHeading).toBeInTheDocument();
    expect(screen.queryByRole("dialog", { name: "Search Picket" })).not.toBeInTheDocument();
    expect(document.querySelector(".finder")).toBeNull();
    const pwInput = screen.getByLabelText("Password");
    await waitFor(() => expect(document.activeElement).toBe(pwInput));

    // Re-authenticate: Finder stays closed.
    fireEvent.change(pwInput, { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Session expired" })).not.toBeInTheDocument());
    expect(screen.queryByRole("dialog", { name: "Search Picket" })).not.toBeInTheDocument();

    // 2. Open New upstream + nested Create trust store with drafts, expire via HTTP 401 -> both hidden, preserved on reauth.
    fireEvent.click(await screen.findByRole("link", { name: /New upstream/i }));
    const parentDialog = await screen.findByRole("dialog", { name: "New upstream" });
    fireEvent.change(within(parentDialog).getByLabelText("Name"), { target: { value: "Kept Upstream" } });
    fireEvent.click(within(parentDialog).getByRole("combobox", { name: "Trust store" }));
    const createOpt = await screen.findByRole("option", { name: "+ Create trust store" });
    fireEvent.pointerDown(createOpt);
    fireEvent.mouseUp(createOpt);
    fireEvent.click(createOpt);
    const childDialog = await screen.findByRole("dialog", { name: "New trust store" });
    fireEvent.change(within(childDialog).getByLabelText("Name"), { target: { value: "Kept CA" } });

    expired = true;
    await act(async () => {
      await session.confirm();
    });

    expect(await screen.findByRole("heading", { name: "Session expired" })).toBeInTheDocument();
    expect(screen.queryByRole("dialog", { name: "New trust store" })).not.toBeInTheDocument();
    expect(screen.queryByRole("dialog", { name: "New upstream" })).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Session expired" })).not.toBeInTheDocument());
    const restoredChild = await screen.findByRole("dialog", { name: "New trust store" });
    expect(within(restoredChild).getByLabelText<HTMLInputElement>("Name").value).toBe("Kept CA");
    fireEvent.click(within(restoredChild).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New trust store" })).not.toBeInTheDocument());
    const restoredParent = await screen.findByRole("dialog", { name: "New upstream" });
    expect(within(restoredParent).getByLabelText<HTMLInputElement>("Name").value).toBe("Kept Upstream");
    fireEvent.click(within(restoredParent).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New upstream" })).not.toBeInTheDocument());

    // 3. Open destructive Delete confirmation; expire -> confirmation closes and delete never auto-resumes on reauth.
    fireEvent.click(screen.getByRole("link", { name: /Quad9 DoT/i }));
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /Delete upstream/i })).not.toHaveAttribute("aria-disabled", "true"),
    );
    fireEvent.click(screen.getByRole("button", { name: /Delete upstream/i }));
    expect(await screen.findByRole("button", { name: "Confirm delete" })).toBeInTheDocument();

    expired = true;
    await act(async () => {
      await session.confirm();
    });
    expect(await screen.findByRole("heading", { name: "Session expired" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Confirm delete" })).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Session expired" })).not.toBeInTheDocument());
    expect(screen.queryByRole("button", { name: "Confirm delete" })).not.toBeInTheDocument();
    expect(deleteCalls).toBe(0);

    // 4. Open Account menu and expire -> menu closes.
    fireEvent.click(await screen.findByRole("button", { name: "Account menu" }));
    expect(await screen.findByRole("menuitem", { name: "Log out" })).toBeInTheDocument();
    expired = true;
    await act(async () => {
      await session.confirm();
    });
    expect(await screen.findByRole("heading", { name: "Session expired" })).toBeInTheDocument();
    expect(screen.queryByRole("menuitem", { name: "Log out" })).not.toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "POST" && c.path === "/session")).toBe(true);
  });

  it("keeps unexpected 401 and lost DELETE /session responses unconfirmed, distinguishes named overflow, and clears query/hash on confirmed 204 (#1235)", async () => {
    let mode: "401" | "network" | "named-400" | "204" = "401";
    const api = mockApi([
      {
        method: "GET",
        path: "/session",
        body: () => ({
          user: "admin",
          provider: "local",
          created_at: "2026-11-24T01:00:00Z",
          expires_at: "2026-11-24T13:00:00Z",
          idle_timeout_s: 3600,
          id: "sess-logout-check",
        }),
      },
      {
        method: "DELETE",
        path: "/session",
        refuses: true,
        body: () => {
          if (mode === "401") {
            return reply(401, { error: { code: "session_expired", message: "proxy auth failed" } });
          }
          if (mode === "network") {
            throw new TypeError("Failed to fetch");
          }
          if (mode === "named-400") {
            return reply(400, {
              error: {
                code: "bad_request",
                message: "too many session cookies (more than 32 matching cookies were presented); nothing was signed out",
              },
            });
          }
          return reply(204, undefined);
        },
      },
    ]);

    renderLive("/?window=6h&q=example#details");
    await screen.findByRole("heading", { name: "Overview" });

    // Unexpected 401 on DELETE /session must NOT transition to sign-in.
    fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Log out" }));
    expect(await screen.findByText("Sign-out not confirmed")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Overview" })).toBeInTheDocument();

    // Named retry hits dropped network response -> keeps failure banner and named session id.
    mode = "network";
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText(/Core can't be reached/i)).toBeInTheDocument();
    expect(screen.getByText("Sign-out not confirmed")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "DELETE" && c.path === "/session").at(-1)?.query.get("session")).toBe(
      "sess-logout-check",
    );

    // Named 400 overflow keeps user signed in with full cookie + Core revocation guidance.
    mode = "named-400";
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText(/nothing was signed out/i)).toBeInTheDocument();
    expect(screen.getByText(/clear this site's cookies in your browser/i)).toBeInTheDocument();
    expect(screen.getByText(/change the admin password, or restart Core/i)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Overview" })).toBeInTheDocument();

    // Confirmed 204 clears query string and hash even when pathname is already "/".
    mode = "204";
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    await screen.findByRole("heading", { name: "Sign in to Picket" });
    expect(window.location.pathname).toBe("/");
    expect(window.location.search).toBe("");
    expect(window.location.hash).toBe("");
  });

  it("rechecks session via activity=false after dropped sign-in, 504, and concurrent password 409 conflict without repeating writes (#1236)", async () => {
    let signedIn = false;
    let sessionId = "sess-v1";
    let sessionProbeStatus: 200 | 401 | 503 = 401;
    let signInMode: "network" | "504" | "401" = "network";
    let pwMode: "504" | "network" | "409" = "504";
    let initialPassword = true;

    const api = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () => {
          if (sessionProbeStatus === 503) {
            return reply(503, { error: { code: "unavailable", message: "confirm offline" } });
          }
          if (signedIn || sessionProbeStatus === 200) {
            return testSession(sessionId);
          }
          return reply(401, { error: { code: "session_expired", message: "session ended" } });
        },
      },
      {
        method: "POST",
        path: "/session",
        refuses: true,
        body: () => {
          if (signInMode === "401") {
            return reply(401, { error: { code: "invalid_credentials", message: "wrong password" } });
          }
          if (signInMode === "network") {
            throw new TypeError("Failed to fetch");
          }
          // 504 gateway timeout where Core actually created the session
          signedIn = true;
          sessionProbeStatus = 200;
          return reply(504, { error: { code: "http_504", message: "gateway timeout" } });
        },
      },
      {
        method: "GET",
        path: "/account",
        body: () => ({
          user: "admin",
          provider: "local",
          initial_password: initialPassword,
          password_changed_at: "2026-11-24T01:00:00Z",
          theme: null,
          compact_rows: false,
        }),
      },
      {
        method: "POST",
        path: "/account/password",
        refuses: true,
        body: () => {
          if (pwMode === "504") {
            return reply(504, { error: { code: "http_504", message: "gateway timeout" } });
          }
          if (pwMode === "network") {
            throw new TypeError("Failed to fetch");
          }
          // Concurrent change in another browser ended this session.
          signedIn = false;
          sessionProbeStatus = 401;
          return reply(409, {
            error: { code: "conflict", message: "the password was changed since the current password was checked" },
          });
        },
      },
    ]);

    renderLive("/");
    await screen.findByRole("heading", { name: "Session expired" });

    // Definite 401 does NOT send a follow-up GET /session?activity=false.
    const activityFalseProbes = () =>
      api.calls.filter((c) => c.method === "GET" && c.path === "/session" && c.query.get("activity") === "false");
    signInMode = "401";
    const probesBefore401 = activityFalseProbes().length;
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("The password is wrong.")).toBeInTheDocument();
    expect(activityFalseProbes()).toHaveLength(probesBefore401);

    // Dropped sign-in response with unavailable confirmation endpoint shows "Sign-in not confirmed" (not wrong credentials).
    signInMode = "network";
    sessionProbeStatus = 503;
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Sign-in not confirmed")).toBeInTheDocument();
    expect(activityFalseProbes()).toHaveLength(probesBefore401 + 1);

    // 504 on sign-in where Core created the session confirms via GET /session?activity=false and enters FirstRunSetup.
    signInMode = "504";
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("heading", { name: "Set administrator password" })).toBeInTheDocument();

    // 504 on first-run password change checks session (without repeating POST) and shows unconfirmed title.
    pwMode = "504";
    sessionProbeStatus = 503;
    const pwCallsBefore = api.calls.filter((c) => c.method === "POST" && c.path === "/account/password").length;
    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "init" } });
    fireEvent.change(screen.getByLabelText("New password"), { target: { value: "newpw" } });
    fireEvent.change(screen.getByLabelText("Confirm new password"), { target: { value: "newpw" } });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByText("Password change unconfirmed")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/account/password")).toHaveLength(pwCallsBefore + 1);

    // Dropped response on password change also rechecks GET /session?activity=false without claiming definite failure.
    pwMode = "network";
    const probesBeforeDrop = activityFalseProbes().length;
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByText(/The password may or may not have changed/i)).toBeInTheDocument();
    expect(activityFalseProbes()).toHaveLength(probesBeforeDrop + 1);

    // 409 conflict on password change rechecks GET /session?activity=false even without a WebSocket -> Session expired.
    pwMode = "409";
    sessionId = "sess-other";
    initialPassword = true;
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByRole("heading", { name: "Session expired" })).toBeInTheDocument();
  });

  it("keeps a replacement session confirmed during a concurrent 409 password change in Administration (#1236)", async () => {
    let sessionId = "sess-a";
    mockApi([
      {
        method: "GET",
        path: "/session",
        body: () => testSession(sessionId),
      },
      {
        method: "POST",
        path: "/account/password",
        refuses: true,
        body: () => {
          sessionId = "sess-b-from-other-tab";
          return reply(409, { error: { code: "conflict", message: "password changed concurrently" } });
        },
      },
    ]);

    renderLive("/administration");
    await screen.findByRole("heading", { name: "Administration" });
    fireEvent.click(await screen.findByRole("button", { name: "Change password" }));
    const panel = await screen.findByRole("dialog", { name: "Change password" });
    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "old" } });
    fireEvent.change(screen.getByLabelText("New password"), { target: { value: "new1" } });
    fireEvent.change(screen.getByLabelText("Confirm new password"), { target: { value: "new1" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Change password" }));

    expect(await screen.findByText(/changed somewhere else at the same moment/i)).toBeInTheDocument();
    // Stayed signed in with the replacement session from the other tab.
    expect(panel).toBeInTheDocument();
    expect(session.view()?.id).toBe("sess-b-from-other-tab");
  });

  it("refreshes active protected reads after cross-tab session confirmation and clears protected cache on confirmed sign-out (#1237)", async () => {
    let authState: "ok" | "expired" | "signed_out" = "ok";
    let sessionId = "sess-tab-1";
    let profileCalls = 0;
    let failProfiles = true;

    const api = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () => {
          if (authState === "expired") {
            return reply(401, { error: { code: "session_expired", message: "expired" } });
          }
          if (authState === "signed_out") {
            return reply(401, { error: { code: "unauthenticated", message: "sign in first" } });
          }
          return testSession(sessionId);
        },
      },
      {
        method: "GET",
        path: "/profiles",
        refuses: true,
        body: () => {
          profileCalls += 1;
          if (failProfiles) {
            return reply(503, { error: { code: "unavailable", message: "profiles temp error" } });
          }
          return {
            items: [{ id: "work", name: "Work Profile", upstream_group: "g-1", forward_zones: [] }],
            next_cursor: null,
          };
        },
      },
    ]);

    const { qc } = renderLive("/profiles");
    await screen.findByRole("heading", { name: "Profiles" });
    await waitFor(() => expect(profileCalls).toBe(1));
    openSocket();

    // Unchanged session confirmation must NOT cause a redundant /profiles refresh.
    await act(async () => {
      await session.confirm();
    });
    expect(profileCalls).toBe(1);

    // Expire session, then confirm a replacement session from another tab -> active errored /profiles refetches!
    authState = "expired";
    act(() => {
      socket().onclose?.({ code: 4401 });
    });
    expect(await screen.findByRole("heading", { name: "Session expired" })).toBeInTheDocument();

    authState = "ok";
    sessionId = "sess-tab-2";
    failProfiles = false;
    await act(async () => {
      await session.confirm();
    });
    expect(await screen.findByText("Work Profile")).toBeInTheDocument();
    expect(profileCalls).toBeGreaterThanOrEqual(2);
    expect(qc.getQueryData(qk.identity)).toBeDefined();

    // Confirmed unauthenticated sign-out clears protected cache entries (session, account, identity, profiles).
    authState = "signed_out";
    await act(async () => {
      await session.confirm();
    });
    expect(await screen.findByRole("heading", { name: "Sign in to Picket" })).toBeInTheDocument();
    expect(qc.getQueryData(qk.session)).toBeUndefined();
    expect(qc.getQueryData(qk.account)).toBeUndefined();
    expect(qc.getQueryData(qk.identity)).toBeUndefined();
    expect(qc.getQueryData(["config", "profiles"])).toBeUndefined();
    expect(api.calls.some((c) => c.path === "/profiles")).toBe(true);
  });

  it("recovers from failed account and session refreshes after a confirmed 204 password change in FirstRunSetup and Administration (#1238)", async () => {
    let initialPassword = true;
    let failAccount = false;
    let failSession = false;
    let sessionId = "sess-initial";
    let createdAt = "2026-11-24T01:00:00Z";

    const api = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          failSession
            ? reply(500, { error: { code: "internal", message: "session read failed" } })
            : testSession(sessionId, createdAt),
      },
      {
        method: "GET",
        path: "/account",
        refuses: true,
        body: () =>
          failAccount
            ? reply(500, { error: { code: "internal", message: "account read failed" } })
            : {
                user: "admin",
                provider: "local",
                initial_password: initialPassword,
                password_changed_at: "2026-11-24T02:00:00Z",
                theme: null,
                compact_rows: false,
              },
      },
      {
        method: "POST",
        path: "/account/password",
        body: () => {
          initialPassword = false;
          sessionId = "sess-after-pw";
          createdAt = "2026-11-24T05:00:00Z";
          failAccount = true;
          failSession = true;
          return reply(204, undefined);
        },
      },
    ]);

    renderLive("/administration");
    await screen.findByRole("heading", { name: "Set administrator password" });

    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "init" } });
    fireEvent.change(screen.getByLabelText("New password"), { target: { value: "next-pw" } });
    fireEvent.change(screen.getByLabelText("Confirm new password"), { target: { value: "next-pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));

    // Password changed frame is shown (not the setup form) with read error and Retry.
    expect(await screen.findByRole("heading", { name: "Password changed" })).toBeInTheDocument();
    expect(screen.getByText(/Could not refresh account and session details/i)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Set administrator password" })).not.toBeInTheDocument();

    // Retry performs reads only (still 1 POST /account/password); recover account first while session still fails.
    failAccount = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await screen.findByRole("heading", { name: "Administration" });
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/account/password")).toHaveLength(1);

    // Administration SessionSection keeps old dates out of view and offers Retry on failed session read.
    expect(await screen.findByText("Could not load session details")).toBeInTheDocument();
    expect(screen.getByText(/session read failed/i)).toBeInTheDocument();
    expect(screen.queryByText(/Refreshing session details/i)).not.toBeInTheDocument();

    failSession = false;
    fireEvent.click(within(screen.getByText("Could not load session details").closest("section")!).getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("admin")).toBeInTheDocument();
    expect(screen.queryByText("Could not load session details")).not.toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/account/password")).toHaveLength(1);
  });

  it("shows first-run HTTP warning, offline password recovery guidance, and distinguishes bootstrap 403 refusal (#1240)", async () => {
    let sessionMode: "403" | "401" | "ok" = "403";
    mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () => {
          if (sessionMode === "403") {
            return reply(403, { error: { code: "forbidden", message: "this account may not use the UI API" } });
          }
          if (sessionMode === "401") {
            return reply(401, { error: { code: "unauthenticated", message: "sign in first" } });
          }
          return testSession("sess-http");
        },
      },
      {
        method: "DELETE",
        path: "/session",
        refuses: true,
        body: () => reply(403, { error: { code: "forbidden", message: "unknown Host" } }),
      },
      {
        method: "GET",
        path: "/account",
        body: {
          user: "admin",
          provider: "local",
          initial_password: true,
          password_changed_at: null,
          theme: null,
          compact_rows: false,
        },
      },
      {
        method: "GET",
        path: "/identity",
        body: {
          instance_id: "inst-http",
          fingerprint: "SHA256:http",
          dataset: "d-http",
          version: "0.2.0",
          plain_http: true,
          lanca_zones: ["home.arpa"],
          services: { downloads: "", root: "", downloads_http: null, metrics: null },
        },
      },
    ]);

    const origLocation = window.location;
    Object.defineProperty(window, "location", {
      configurable: true,
      value: new URL("http://198.51.100.20:8443/administration"),
    });
    try {
      renderLive("/administration");
      // Bootstrap 403 shows "Access refused" (not "Unable to reach Picket Core"), and failed Log out stays unconfirmed.
      expect(await screen.findByRole("heading", { name: "Access refused" })).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Log out" }));
      expect(await screen.findByText("Sign-out not confirmed")).toBeInTheDocument();

      // The sign-in form keeps the connection warning but shows commands only on request.
      sessionMode = "401";
      fireEvent.click(screen.getByRole("button", { name: "Retry" }));
      expect(await screen.findByRole("heading", { name: "Sign in to Picket" })).toBeInTheDocument();
      expect(screen.getByText("Unencrypted connection")).toBeInTheDocument();
      expect(screen.queryByText(/passwd --data-dir/)).not.toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Forgot password?" }));
      expect(screen.getByRole("heading", { name: "Reset password" })).toBeInTheDocument();
      const intro = screen.getByText(/terminal access to the Picket Core host/);
      expect(intro).toHaveFocus();
      fireEvent.keyDown(intro, { key: "Escape" });
      expect(screen.getByLabelText("Password")).toHaveFocus();

      fireEvent.click(screen.getByRole("button", { name: "Forgot password?" }));
      expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Copy password reset command" })).toBeInTheDocument();
      expect(screen.getByText(/^sudo .* passwd --data-dir/)).toBeInTheDocument();
      expect(screen.queryByText(/^docker run/)).not.toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Docker" }));
      expect(screen.getByRole("button", { name: "Copy Docker command template" })).toBeInTheDocument();
      expect(screen.getByText(/^docker run --rm -it .* passwd --data-dir/)).toBeInTheDocument();
      expect(screen.queryByText(/^sudo .* passwd --data-dir/)).not.toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Back to sign in" }));
      expect(screen.getByLabelText("Password")).toHaveFocus();

      // Switch to signed-in first-run -> FirstRunSetup ALSO shows remote plain HTTP warning.
      sessionMode = "ok";
      await act(async () => {
        await session.confirm();
      });
      expect(await screen.findByRole("heading", { name: "Set administrator password" })).toBeInTheDocument();
      expect(screen.getByText("Unencrypted connection")).toBeInTheDocument();

      // Skip first-run -> the password panel shows offline recovery guidance.
      fireEvent.click(screen.getByRole("button", { name: "Continue for now" }));
      expect(await screen.findByRole("heading", { name: "Administration" })).toBeInTheDocument();
      const card = screen.getByRole("heading", { name: "Current session" }).closest("section")!;
      fireEvent.click(within(card).getByRole("button", { name: "Change password" }));
      expect(
        screen.getByText("sudo -u picket-core picket-core passwd --data-dir /var/lib/picket-core"),
      ).toBeInTheDocument();
      expect(screen.getByText(/^docker run --rm -it .* passwd --data-dir/)).toBeInTheDocument();
    } finally {
      Object.defineProperty(window, "location", { configurable: true, value: origLocation });
    }
  });

  it("falls back to light theme without throwing when window.matchMedia is missing across signed-out and signed-in shells (#1242)", async () => {
    const origMatchMedia = window.matchMedia;
    // @ts-expect-error simulating environments without matchMedia
    delete window.matchMedia;
    let signedIn = false;
    try {
      mockApi([
        {
          method: "GET",
          path: "/session",
          refuses: true,
          body: () =>
            signedIn
              ? testSession("sess-no-mm")
              : reply(401, { error: { code: "unauthenticated", message: "sign in first" } }),
        },
        {
          method: "POST",
          path: "/session",
          body: () => {
            signedIn = true;
            return testSession("sess-no-mm");
          },
        },
      ]);
      renderLive("/");
      expect(await screen.findByRole("heading", { name: "Sign in to Picket" })).toBeInTheDocument();
      expect(document.documentElement.dataset.theme).toBe("light");

      // Also mount the signed-in shell (exercising useShellRail as well as useBrowserDark).
      fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
      fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
      expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();
      expect(document.documentElement.dataset.theme).toBe("light");
    } finally {
      Object.defineProperty(window, "matchMedia", {
        configurable: true,
        writable: true,
        value: origMatchMedia,
      });
    }
  });

  it("resets path, query, and hash on remote logout and lost-logout 401 unauthenticated while preserving cold deep links, expiry, and replacement sessions (#1420)", async () => {
    let authMode: "ok" | "signed_out" | "expired" = "ok";
    let sessionId = "sess-remote-1";
    let dropDelete = false;

    mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () => {
          if (authMode === "signed_out") {
            return reply(401, { error: { code: "unauthenticated", message: "sign in first" } });
          }
          if (authMode === "expired") {
            return reply(401, { error: { code: "session_expired", message: "session expired" } });
          }
          return testSession(sessionId);
        },
      },
      {
        method: "POST",
        path: "/session",
        body: () => {
          authMode = "ok";
          sessionId = `${sessionId}-next`;
          return testSession(sessionId);
        },
      },
      {
        method: "DELETE",
        path: "/session",
        refuses: true,
        body: () => {
          if (dropDelete) throw new TypeError("Failed to fetch");
          return reply(503, { error: { code: "unavailable", message: "logout unavailable" } });
        },
      },
      {
        method: "GET",
        path: "/logs",
        pure: true,
        body: { items: [], next_cursor: null },
      },
      {
        method: "GET",
        path: "/logs/summary",
        pure: true,
        body: { total: 0, blocked: 0, allowed: 0, error: 0, buckets: [] },
      },
    ]);

    // 1. Cross-tab remote logout: signed-in tab on filtered Queries resets URL on confirmed 401 unauthenticated.
    const first = renderLive("/queries?qname=confidential.example#anchor");
    await screen.findByRole("heading", { name: "Queries" });
    openSocket();
    const stateBeforeRemote = window.history.state as { picketIndex?: number } | null;

    authMode = "signed_out";
    act(() => {
      socket().onclose?.({ code: 4401 });
    });

    await screen.findByRole("heading", { name: "Sign in to Picket" });
    expect(window.location.pathname).toBe("/");
    expect(window.location.search).toBe("");
    expect(window.location.hash).toBe("");
    expect((window.history.state as { picketIndex?: number } | null)?.picketIndex).toBe(
      stateBeforeRemote?.picketIndex,
    );
    expect(first.qc.getQueryData(qk.session)).toBeUndefined();
    expect(first.qc.getQueryData(qk.account)).toBeUndefined();

    // Signing in after remote logout opens Overview at "/", not the prior filtered query URL.
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/");
    first.unmount();

    // 2. Lost logout: network error stays retryable without resetting URL until 401 unauthenticated confirms sign-out.
    dropDelete = true;
    const second = renderLive("/queries?qname=lost-logout.example");
    await screen.findByRole("heading", { name: "Queries" });
    window.history.replaceState(window.history.state, "", `${window.location.pathname}${window.location.search}#frag`);
    openSocket();

    fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Log out" }));
    expect(await screen.findByText("Sign-out not confirmed")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/queries");
    expect(window.location.search).toContain("qname=lost-logout.example");
    expect(window.location.hash).toBe("#frag");

    authMode = "signed_out";
    act(() => {
      socket().onclose?.({ code: 4401 });
    });
    await screen.findByRole("heading", { name: "Sign in to Picket" });
    expect(window.location.pathname).toBe("/");
    expect(window.location.search).toBe("");
    expect(window.location.hash).toBe("");
    expect(second.qc.getQueryData(qk.session)).toBeUndefined();

    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();
    second.unmount();

    // 3. Cold unauthenticated deep link is preserved across sign-in, and recoverable expiry + replacement session preserve URL.
    authMode = "signed_out";
    dropDelete = false;
    const third = renderLive("/queries?qname=cold-link.example#part");
    await screen.findByRole("heading", { name: "Sign in to Picket" });
    expect(window.location.pathname).toBe("/queries");
    expect(window.location.search).toBe("?qname=cold-link.example");
    expect(window.location.hash).toBe("#part");

    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByRole("heading", { name: "Queries" });
    expect(window.location.pathname).toBe("/queries");
    expect(window.location.search).toContain("qname=cold-link.example");
    window.history.replaceState(window.history.state, "", `${window.location.pathname}${window.location.search}#part`);
    openSocket();

    // Ambiguous logout failure replaced by another tab's session clears failure and does not force sign-out on later expiry.
    fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Log out" }));
    expect(await screen.findByText("Sign-out not confirmed")).toBeInTheDocument();

    sessionId = "sess-replacement-tab";
    await act(async () => {
      await third.qc.refetchQueries({ queryKey: qk.session, exact: true });
    });
    await waitFor(() => expect(screen.queryByText("Sign-out not confirmed")).not.toBeInTheDocument());
    expect(window.location.pathname).toBe("/queries");
    expect(window.location.search).toContain("qname=cold-link.example");

    authMode = "expired";
    act(() => {
      socket().onclose?.({ code: 4401 });
    });
    expect(await screen.findByRole("heading", { name: "Session expired" })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/queries");
    expect(window.location.search).toContain("qname=cold-link.example");
    expect(window.location.hash).toBe("#part");

    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Session expired" })).not.toBeInTheDocument());
    expect(screen.getByRole("heading", { name: "Queries" })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/queries");
    expect(window.location.search).toContain("qname=cold-link.example");
    third.unmount();
  });

  it("discards nested secret values immediately on session expiry across shared forms while preserving non-secret parent drafts and blocking cross-account or cross-dataset restore (#1420)", async () => {
    let expired = false;
    let currentUser = "admin";
    let currentProvider = "local";
    let dataset = "d-secret-1";
    let sessionSeq = 1;

    const existingProvider = {
      id: "prov-1",
      name: "Partner Feed",
      module: "http",
      enabled: true,
      config: { url: "https://lists.example/original.txt" },
      trigger: { kind: "dynamic", min_interval: "15m" },
    };
    const existingProxy = {
      id: "px-1",
      name: "Corp Egress",
      protocol: "https",
      address: "192.0.2.10:443",
      reachable_from: { core: true, edges: "all" },
      authentication: { username: "svc", password_secret: "${secret:existing-pass}" },
    };

    const api = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          expired
            ? reply(401, { error: { code: "session_expired", message: "password rotated" } })
            : {
                ...testSession(`sess-sec-${sessionSeq}`),
                user: currentUser,
                provider: currentProvider,
              },
      },
      {
        method: "POST",
        path: "/session",
        body: () => {
          expired = false;
          sessionSeq += 1;
          return {
            ...testSession(`sess-sec-${sessionSeq}`),
            user: currentUser,
            provider: currentProvider,
          };
        },
      },
      {
        method: "GET",
        path: "/account",
        body: () => ({
          user: currentUser,
          provider: currentProvider,
          initial_password: false,
          password_changed_at: "2026-11-24T01:00:00Z",
          theme: null,
          compact_rows: false,
        }),
      },
      {
        method: "GET",
        path: "/identity",
        body: () => ({
          instance_id: "inst-sec",
          fingerprint: "SHA256:sec",
          dataset,
          version: "0.2.0",
          lanca_zones: ["home.arpa"],
          services: { downloads: "", root: "", downloads_http: null, metrics: null },
        }),
      },
      { method: "GET", path: "/feed-providers", pure: true, body: { items: [existingProvider], next_cursor: null } },
      { method: "GET", path: "/feed-provider-status", pure: true, body: { items: [] } },
      {
        method: "GET",
        path: "/feed-providers/prov-1/status",
        pure: true,
        body: { provider: "prov-1", name: "Partner Feed", module: "http", enabled: true, checking: false, feeds: 0 },
      },
      {
        method: "GET",
        path: "/feed-providers/prov-1/resolved",
        pure: true,
        body: {
          stored: existingProvider,
          effective: existingProvider,
          inherited: {},
          provenance: {},
          chain: [],
          revision: "r1",
        },
      },
      { method: "GET", path: "/proxies", pure: true, body: { items: [existingProxy], next_cursor: null } },
      { method: "GET", path: "/upstreams", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstreams/presets", pure: true, body: [] },
      { method: "GET", path: "/upstream-groups", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/sqs-queues", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/sqs-queue-status", pure: true, body: { items: [] } },
      { method: "GET", path: "/secrets", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [], complete: true } },
    ]);

    async function pickCombobox(label: string, option: string, container?: HTMLElement) {
      const scope = container ? within(container) : screen;
      fireEvent.click(await scope.findByRole("combobox", { name: label }));
      const opt = await screen.findByRole("option", { name: option });
      fireEvent.pointerDown(opt);
      fireEvent.mouseUp(opt);
      fireEvent.click(opt);
    }

    async function expireAndAssertSecretCleared(secretValue: string) {
      expired = true;
      await act(async () => {
        await session.confirm();
      });
      expect(await screen.findByRole("heading", { name: "Session expired" })).toBeInTheDocument();
      expect(screen.queryByRole("dialog", { name: "New secret" })).not.toBeInTheDocument();
      expect(document.querySelector('input[aria-label="Secret value"]')).toBeNull();
      expect(document.body.innerHTML).not.toContain(secretValue);
    }

    async function signInAgain(password = "new-pw") {
      fireEvent.change(screen.getByLabelText("Password"), { target: { value: password } });
      fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
      await waitFor(() => {
        expect(screen.queryByRole("heading", { name: "Session expired" })).not.toBeInTheDocument();
        expect(document.querySelector("main.workspace")).toBeVisible();
      });
    }

    // 1. Existing feed provider Settings + nested Create secret: secret value is discarded immediately on expiry.
    const provView = renderLive("/feed-providers/prov-1/settings");
    const urlInput = await screen.findByLabelText<HTMLInputElement>("Download URL");
    fireEvent.change(urlInput, { target: { value: "https://lists.example/draft.txt" } });
    await pickCombobox("Authorization scheme", "Bearer");
    await pickCombobox("Credential secret (optional)", "+ Create secret");
    const secretDialog = await screen.findByRole("dialog", { name: "New secret" });
    fireEvent.change(within(secretDialog).getByLabelText("Secret key"), { target: { value: "ephemeral-key" } });
    fireEvent.change(within(secretDialog).getByLabelText("Secret value"), {
      target: { value: "SYNTHETIC-NESTED-SECRET-1" },
    });

    await expireAndAssertSecretCleared("SYNTHETIC-NESTED-SECRET-1");

    // Same-account re-sign-in restores parent draft without reopening Create secret or replaying writes.
    await signInAgain();
    expect(screen.queryByRole("dialog", { name: "New secret" })).not.toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Download URL").value).toBe("https://lists.example/draft.txt");

    // Reopening Create secret starts completely blank.
    await pickCombobox("Credential secret (optional)", "+ Create secret");
    const reopenedSecret = await screen.findByRole("dialog", { name: "New secret" });
    expect(within(reopenedSecret).getByLabelText<HTMLInputElement>("Secret key").value).toBe("");
    expect(within(reopenedSecret).getByLabelText<HTMLInputElement>("Secret value").value).toBe("");

    // Cross-account re-sign-in wipes both secret and parent draft.
    fireEvent.change(within(reopenedSecret).getByLabelText("Secret value"), {
      target: { value: "SYNTHETIC-NESTED-SECRET-2" },
    });
    await expireAndAssertSecretCleared("SYNTHETIC-NESTED-SECRET-2");

    currentUser = "operator-b";
    currentProvider = "oidc";
    await signInAgain("op-pw");
    await waitFor(() =>
      expect(screen.getByLabelText<HTMLInputElement>("Download URL")).toHaveValue("https://lists.example/original.txt"),
    );
    expect(screen.queryByRole("dialog", { name: "New secret" })).not.toBeInTheDocument();
    provView.unmount();

    // 2. Shared nested secret dialog from Proxy Settings (and 2-level nested Create proxy -> Create secret) clears immediately on expiry.
    currentUser = "admin";
    currentProvider = "local";
    const proxyView = renderLive("/proxies/px-1/settings");
    const proxyName = await screen.findByLabelText<HTMLInputElement>("Name");
    fireEvent.change(proxyName, { target: { value: "Corp Egress Draft" } });
    await pickCombobox("Password secret", "+ Create secret");
    const proxySecretDialog = await screen.findByRole("dialog", { name: "New secret" });
    fireEvent.change(within(proxySecretDialog).getByLabelText("Secret value"), {
      target: { value: "SYNTHETIC-PROXY-SECRET" },
    });

    await expireAndAssertSecretCleared("SYNTHETIC-PROXY-SECRET");
    await signInAgain();
    expect(screen.queryByRole("dialog", { name: "New secret" })).not.toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("Corp Egress Draft");
    proxyView.unmount();

    // Two-level nested: Provider Settings -> Create proxy -> Create secret discards inner secret while keeping outer non-secret proxy draft.
    const twoLevelView = renderLive("/feed-providers/prov-1/settings");
    await screen.findByLabelText<HTMLInputElement>("Download URL");
    await pickCombobox("Proxy", "+ Create proxy");
    const nestedProxyDialog = await screen.findByRole("dialog", { name: "New proxy" });
    fireEvent.change(within(nestedProxyDialog).getByLabelText("Name"), { target: { value: "Two Level Proxy" } });
    await pickCombobox("Authentication", "Username and secret password", nestedProxyDialog);
    await pickCombobox("Password secret", "+ Create secret", nestedProxyDialog);
    const innerSecretDialog = await screen.findByRole("dialog", { name: "New secret" });
    fireEvent.change(within(innerSecretDialog).getByLabelText("Secret value"), {
      target: { value: "SYNTHETIC-TWO-LEVEL-SECRET" },
    });

    await expireAndAssertSecretCleared("SYNTHETIC-TWO-LEVEL-SECRET");
    await signInAgain();
    const restoredProxyDialog = await screen.findByRole("dialog", { name: "New proxy" });
    expect(within(restoredProxyDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Two Level Proxy");
    expect(screen.queryByRole("dialog", { name: "New secret" })).not.toBeInTheDocument();
    twoLevelView.unmount();

    // 3. Non-secret nested Create trust store does NOT restore across a dataset replacement.
    resetPageDataset();
    dataset = "d-trust-1";
    const upstreamView = renderLive("/upstreams");
    fireEvent.click(await screen.findByRole("link", { name: /New upstream/i }));
    const parentDialog = await screen.findByRole("dialog", { name: "New upstream" });
    await pickCombobox("Trust store", "+ Create trust store", parentDialog);
    const trustDialog = await screen.findByRole("dialog", { name: "New trust store" });
    fireEvent.change(within(trustDialog).getByLabelText("Name"), { target: { value: "Dataset CA Draft" } });

    expired = true;
    await act(async () => {
      await session.confirm();
    });
    expect(await screen.findByRole("heading", { name: "Session expired" })).toBeInTheDocument();

    dataset = "d-trust-2";
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "new-pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Core data replaced")).toBeInTheDocument();
    expect(screen.queryByRole("dialog", { name: "New trust store" })).not.toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain("Dataset CA Draft");
    expect(api.calls.filter((c) => c.method === "PUT" || c.method === "POST").every((c) => c.path === "/session")).toBe(
      true,
    );
    upstreamView.unmount();
  });
});
