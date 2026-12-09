// Settings → Password (journey 10): changing the administrator's password, each of core's
// refusals in words, a change made elsewhere at the same moment, and a sign-in with no password
// in Picket to change.
import { describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { qk } from "@/api/queries";
import { ApiError } from "@/api/errors";
import { mockApi, mutations, reply, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { formatTime } from "@/lib/format";
import { passwordRefusal } from "./password";

const T = { timeout: 8000 };
const SESSION = { user: "admin", provider: "local", created_at: "2026-11-24T01:00:00.000000Z", expires_at: "2026-11-24T13:00:00.000000Z", idle_timeout_s: 3600, id: "c2Vzc2lvbi1BLWlkLTAwMQ" };
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const refusal = (status: number, code: string, message: string) => reply(status, { error: { code, message } });

async function fill(user: ReturnType<typeof userEvent.setup>, current: string, next: string, repeat = next) {
  const form = await screen.findByRole("form", { name: "Change the administrator password" }, T);
  for (const [label, text] of [
    ["Current password", current],
    ["New password", next],
    ["Repeat the new password", repeat],
  ] as const) {
    const input = within(form).getByLabelText(label);
    await user.clear(input);
    if (text) await user.type(input, text);
  }
  await user.click(within(form).getByRole("button", { name: "Change password" }));
  return form;
}

describe("Settings → Password", () => {
  it("says each of core's refusals in words, and that nothing was changed", () => {
    expect(passwordRefusal(new ApiError(403, "forbidden", "x"))).toMatch(/^The current password is wrong\. Nothing was changed\./);
    expect(passwordRefusal(new ApiError(401, "session_expired", "x"))).toMatch(/sign-in has ended, so nothing was changed/);
    expect(passwordRefusal(new ApiError(409, "conflict", "x"))).toMatch(/changed somewhere else at the same moment\. Yours was not applied/);
    expect(passwordRefusal(new ApiError(413, "too_large", "x"))).toMatch(/too large for core\. Nothing was changed/);
    expect(passwordRefusal(new ApiError(422, "invalid", "the password is too short"))).toBe("Core refused the new password: the password is too short. Nothing was changed.");
    expect(passwordRefusal(new ApiError(429, "rate_limited", "x", [], 120))).toMatch(/Too many failed sign-ins or password checks from this address\. Nothing was changed\. Try again in 2 min\./);
    expect(passwordRefusal(new ApiError(503, "busy", "x"))).toMatch(/checking too many passwords at once\. Nothing was changed\. Try again shortly\./);
    // Core's middleware refuses any change (web/protect.rs): said in its words, not as the handler's.
    expect(passwordRefusal(new ApiError(409, "dataset_replaced", "an instance recovery replaced the data this page read; reload it and make the change again"))).toBe("an instance recovery replaced the data this page read; reload it and make the change again");
    expect(passwordRefusal(new ApiError(503, "starting", "core is finishing an instance recovery; try again in a moment"))).toBe("core is finishing an instance recovery; try again in a moment");
  });

  it("shows this browser's sign-in, and marks the fields for a password manager", async () => {
    mockApi();
    renderApp("/settings?tab=password");
    const form = await screen.findByRole("form", { name: "Change the administrator password" }, T);
    expect(within(form).getByLabelText("Current password")).toHaveAttribute("autocomplete", "current-password");
    expect(within(form).getByLabelText("New password")).toHaveAttribute("autocomplete", "new-password");
    expect(within(form).getByLabelText("Repeat the new password")).toHaveAttribute("autocomplete", "new-password");
    const account = form.querySelector('input[name="username"]') as HTMLInputElement;
    expect(account).toHaveValue("admin");
    expect(account).toHaveAttribute("autocomplete", "username");
    const facts = (await screen.findByText("This browser's sign-in", undefined, T)).closest("section") as HTMLElement;
    expect(facts).toHaveTextContent("Ends after inactivity of");
    expect(facts).toHaveTextContent("60 min");
    // Password is not part of the settings form: no save bar here.
    expect(screen.queryByRole("button", { name: "Save settings" })).toBeNull();
  });

  it("checks the new password before sending anything", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "POST", path: "/account/password", status: 204, body: "" }]);
    renderApp("/settings?tab=password");
    const form = await fill(user, "", "short", "other");
    expect(within(form).getByText("Enter the current password.")).toBeInTheDocument();
    expect(within(form).getByText("Use at least 12 characters.")).toBeInTheDocument();
    expect(within(form).getByText("The two new passwords differ.")).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
  });

  it("changes the password, says who was signed out, clears the fields and reads the new session", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "POST", path: "/account/password", status: 204, body: "" }]);
    renderApp("/settings?tab=password");
    await waitFor(() => expect(gets(calls, "/session").length).toBeGreaterThan(0), T);
    const reads = gets(calls, "/session").length;
    const form = await fill(user, "the old password", "a new long password");
    expect(await within(form).findByText("Password changed. Every other browser was signed out; this one has a new sign-in.", undefined, T)).toBeInTheDocument();
    expect(mutations(calls).map((c) => [c.path, c.body])).toEqual([["/account/password", { current: "the old password", new: "a new long password" }]]);
    for (const label of ["Current password", "New password", "Repeat the new password"]) expect(within(form).getByLabelText(label)).toHaveValue("");
    await waitFor(() => expect(gets(calls, "/session").length).toBeGreaterThan(reads), T);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("drops the old session times when a confirmed password change cannot be reread", async () => {
    let changed = false;
    mockApi([
      { method: "GET", path: "/session", refuses: true, body: () => changed ? refusal(503, "unavailable", "session unavailable") : SESSION },
      { method: "POST", path: "/account/password", body: () => { changed = true; return reply(204, undefined); } },
    ]);
    const app = renderApp("/settings?tab=password");
    await waitFor(() => expect(app.queryClient.getQueryData(qk.session)).toEqual(SESSION), T);
    const form = await fill(userEvent.setup(), "the old password", "a new long password");
    await within(form).findByText(/Password changed\. Every other browser/, undefined, T);
    await waitFor(() => expect(app.queryClient.getQueryState(qk.session)?.status).toBe("error"), T);
    expect(screen.getByRole("button", { name: "Sign out" })).toBeVisible();
    const panel = screen.getByText("This browser's sign-in").closest("section") as HTMLElement;
    expect(within(panel).queryByText("Signed in")).toBeNull();
    expect(within(panel).getByRole("button", { name: /retry/i })).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it.each([
    ["the old read answers first, then the new one", "old first", true],
    ["the new read answers first, then the old one", "new first", true],
    ["the new read gets no answer", "old first", false],
  ])("a change answered while the startup read of the session is still out reads it again for the new cookie: %s", async (_, order, newAnswers) => {
    const NEW = { ...SESSION, created_at: "2026-11-24T05:00:00.000000Z", expires_at: "2026-11-24T17:00:00.000000Z" };
    let answerOld!: () => void;
    let answerNew!: () => void;
    let reads = 0;
    const { calls } = mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          reads++ === 0
            ? new Promise((resolve) => (answerOld = () => resolve(SESSION)))
            : new Promise((resolve) => (answerNew = () => resolve(newAnswers ? NEW : refusal(503, "unavailable", "session unavailable")))),
      },
      { method: "POST", path: "/account/password", status: 204, body: "" },
    ]);
    const app = renderApp("/settings?tab=password", { retry: true });
    await waitFor(() => expect(reads).toBe(1), T);
    const form = await fill(userEvent.setup(), "the old password", "a new long password");
    expect(await within(form).findByText(/Password changed\. Every other browser/, undefined, T)).toBeInTheDocument();
    // Read again for the new cookie, not the read sent before the change.
    await waitFor(() => expect(reads).toBe(2), T);
    if (order === "old first") {
      await act(async () => answerOld());
      await act(async () => answerNew());
    } else {
      await act(async () => answerNew());
      await act(async () => answerOld());
    }
    await new Promise((r) => setTimeout(r, 200));
    const panel = screen.getByText("This browser's sign-in").closest("section") as HTMLElement;
    if (newAnswers) {
      expect(app.queryClient.getQueryData(qk.session)).toEqual(NEW);
      expect(panel).toHaveTextContent(formatTime(NEW.created_at));
    } else {
      expect(panel).not.toHaveTextContent(formatTime(SESSION.created_at));
      expect(within(panel).getByRole("button", { name: /retry/i })).toBeInTheDocument();
    }
    expect(gets(calls, "/session")).toHaveLength(2);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it.each(["a lost response", "an unexpected HTTP 200", "a gateway timeout"] as const)("checks the replacement session after %s to the password POST", async (failure) => {
    const user = userEvent.setup();
    const replacement = { ...SESSION, created_at: "2026-11-24T02:00:00.000000Z" };
    let applied = false;
    const { calls } = mockApi([
      { method: "GET", path: "/session", body: () => applied ? replacement : SESSION },
      { method: "POST", path: "/account/password", refuses: true, body: () => {
        applied = true;
        if (failure === "a lost response") throw new TypeError("connection closed");
        if (failure === "a gateway timeout") return reply(504, "Gateway Timeout");
        return reply(200, {});
      } },
    ]);
    const app = renderApp("/settings?tab=password");
    const form = await fill(user, "the old password", "a new long password");
    const alert = await within(form).findByRole("alert", undefined, T);
    expect(alert).toHaveTextContent("Password change unconfirmed");
    expect(alert).toHaveTextContent(/may or may not have changed/);
    expect(alert).not.toHaveTextContent("The password was not changed");
    await waitFor(() => expect(gets(calls, "/session").some((c) => c.query.get("activity") === "false")).toBe(true), T);
    await waitFor(() => expect(app.queryClient.getQueryData(qk.session)).toEqual(replacement), T);
    expect(screen.getByRole("button", { name: "Sign out" })).toBeVisible();
  });

  it("shows the session policy refusal and its retry delay on a password change", async () => {
    const user = userEvent.setup();
    mockApi([{
      method: "POST", path: "/account/password", status: 503, refuses: true,
      body: { error: { code: "unavailable", message: "session policy is updating; try again" } },
      headers: { "Retry-After": "1" },
    }]);
    renderApp("/settings?tab=password");
    const form = await fill(user, "the old password", "a new long password");
    const alert = await within(form).findByRole("alert", undefined, T);
    expect(alert).toHaveTextContent("session policy is updating; try again");
    expect(alert).toHaveTextContent("Retry after 1 s");
    expect(alert).not.toHaveTextContent("too many passwords");
  });

  it("a wrong current password is said in words, and the typed passwords stay", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "POST", path: "/account/password", refuses: true, body: () => refusal(403, "forbidden", "the current password is wrong") }]);
    renderApp("/settings?tab=password");
    const form = await fill(user, "not the password", "a new long password");
    const alert = (await within(form).findByText("The password was not changed", undefined, T)).closest("[role=alert]") as HTMLElement;
    expect(alert).toHaveTextContent("The current password is wrong. Nothing was changed. Wrong attempts count toward the limit on failed sign-ins.");
    expect(within(form).getByLabelText("New password")).toHaveValue("a new long password");
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("a change made elsewhere at the same moment ended every sign-in: the page says so and asks to sign in", async () => {
    const user = userEvent.setup();
    let changedElsewhere = false;
    mockApi([
      { method: "GET", path: "/session", refuses: true, body: () => (changedElsewhere ? refusal(401, "session_expired", "the session ended") : SESSION) },
      { method: "POST", path: "/account/password", refuses: true, body: () => ((changedElsewhere = true), refusal(409, "conflict", "the password changed during this request")) },
    ]);
    renderApp("/settings?tab=password");
    const form = await fill(user, "the old password", "a new long password");
    expect(await screen.findByRole("dialog", { name: "Your session ended" }, T)).toBeInTheDocument();
    expect(form).toHaveTextContent("The password was changed somewhere else at the same moment. Yours was not applied");
  });

  it("keeps the replacement session confirmed while a password change was pending", async () => {
    const user = userEvent.setup();
    const replacement = { ...SESSION, created_at: "2026-11-24T02:00:00.000000Z" };
    let current = SESSION;
    let finish!: () => void;
    const pending = new Promise<void>((resolve) => { finish = resolve; });
    const { calls } = mockApi([
      { method: "GET", path: "/session", body: () => current },
      { method: "POST", path: "/account/password", refuses: true, body: async () => {
        await pending;
        return refusal(409, "conflict", "the password changed during this request");
      } },
    ]);
    const { queryClient } = renderApp("/settings?tab=password");
    const form = await fill(user, "the old password", "a new long password");
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    current = replacement;
    await act(() => queryClient.invalidateQueries({ queryKey: qk.session }));
    expect(queryClient.getQueryData(qk.session)).toEqual(replacement);
    const reads = gets(calls, "/session").length;
    await act(async () => { finish(); });
    await within(form).findByText("The password was not changed", undefined, T);
    await waitFor(() => expect(gets(calls, "/session").length).toBeGreaterThan(reads), T);
    expect(screen.queryByRole("dialog", { name: "Your session ended" })).toBeNull();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeVisible();
  });

  it("offers no form when the sign-in was not checked against Picket's own password, and no way to it in the top bar", async () => {
    mockApi([{ method: "GET", path: "/session", body: { ...SESSION, provider: "oidc" } }]);
    renderApp("/settings?tab=password");
    expect(await screen.findByText(/This sign-in was not checked against a password stored in Picket \(oidc\), so there is no password to change here\./, undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("form", { name: "Change the administrator password" })).toBeNull();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Change password" })).toBeNull();
  });

  it("is reached from the top bar, beside Sign out", async () => {
    const user = userEvent.setup();
    mockApi();
    renderApp("/system");
    await user.click(await screen.findByRole("link", { name: "Change password" }, T));
    expect(await screen.findByRole("form", { name: "Change the administrator password" }, T)).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Password" })).toHaveAttribute("aria-selected", "true");
  });
});
