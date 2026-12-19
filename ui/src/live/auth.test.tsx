import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { resetPageDataset } from "@/api/dataset";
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
            error: { code: "bad_request", message: "too many session cookies; clear browser cookies to finish sign-out" },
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
    expect(screen.getByText(/clear browser cookies/i)).toBeInTheDocument();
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
    let failAccount = true;
    let initialPassword = true;
    const api = mockApi([
      {
        method: "GET",
        path: "/account",
        refuses: true,
        body: () =>
          failAccount
            ? reply(500, { error: { code: "internal", message: "account store offline" } })
            : {
                user: "admin",
                provider: "local",
                initial_password: initialPassword,
                password_changed_at: "2026-11-24T01:00:00Z",
                theme: null,
              },
      },
    ]);

    renderLive("/");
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
        body: () => ({
          user: "admin",
          provider: "local",
          created_at: "2026-11-24T01:00:00Z",
          expires_at: "2026-11-24T13:00:00Z",
          idle_timeout_s: 3600,
          id: sessionId,
        }),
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

    renderLive("/admin");
    const idleInput = await screen.findByLabelText<HTMLInputElement>("Idle timeout (minutes)");
    fireEvent.change(idleInput, { target: { value: "95" } });

    // Submitting a password change after expiry triggers 401 session_expired -> Session expired screen.
    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "old" } });
    fireEvent.change(screen.getByLabelText("New password"), { target: { value: "new!" } });
    fireEvent.change(screen.getByLabelText("Confirm new password"), { target: { value: "new!" } });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByRole("heading", { name: "Session expired" })).toBeInTheDocument();

    // Re-authenticating reveals the preserved draft in Administration.
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "old" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Session expired" })).not.toBeInTheDocument());
    expect(screen.getByLabelText<HTMLInputElement>("Idle timeout (minutes)").value).toBe("95");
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

    renderLive("/admin");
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
});
