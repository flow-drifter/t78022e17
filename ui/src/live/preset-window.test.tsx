import { act, fireEvent, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { renderProfileLive as renderLive } from "./profile-test-helpers";

const HOUR = 3600_000;
const MINUTE = 60_000;

/** Hides or shows the tab. The event bubbles, as a browser's does: the queries listen on the window. */
function setHidden(hidden: boolean) {
  Object.defineProperty(document, "hidden", { configurable: true, value: hidden });
  Object.defineProperty(document, "visibilityState", { configurable: true, value: hidden ? "hidden" : "visible" });
  document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
}

/** In steps of 10 s: inside one `act`, React would show only the last of several moves. */
async function wait(ms: number) {
  for (let left = ms; left > 0; left -= 10_000)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(Math.min(left, 10_000));
    });
}
const flick = (hidden: boolean) =>
  act(async () => {
    setHidden(hidden);
    await vi.advanceTimersByTimeAsync(0);
  });

describe("a “last hours” window and the tab's visibility", () => {
  beforeEach(() => vi.useFakeTimers({ now: Date.parse("2026-12-20T10:00:00Z") }));
  afterEach(() => {
    vi.useRealTimers();
    Reflect.deleteProperty(document, "hidden");
    Reflect.deleteProperty(document, "visibilityState");
  });

  /** The Overview's reads of the seen devices: the end of each one's window, in minutes after ten. */
  async function overview(devices: (c: Call) => unknown = () => ({ items: [], next_cursor: null, total: 1234, complete: true })) {
    const api = mockApi([
      { method: "GET", path: "/devices", refuses: true, body: devices },
      {
        method: "POST",
        path: "/session",
        body: {
          user: "admin",
          provider: "local",
          created_at: "2026-12-20T10:00:00Z",
          expires_at: "2026-12-20T22:00:00Z",
          idle_timeout_s: 3600,
          id: "sess-2",
        },
      },
    ]);
    renderLive("/");
    await wait(100);
    const reads = () => api.calls.filter((c) => c.path === "/devices");
    const ends = () =>
      reads().map((c) => (Date.parse(c.query.get("to") ?? "") - Date.parse("2026-12-20T10:00:00Z")) / MINUTE);
    expect(reads()).toHaveLength(1);
    return { api, ends };
  }

  it("moves for five more minutes in a hidden tab, then waits, and moves once on return", async () => {
    const { api, ends } = await overview();
    await flick(true);
    await wait(5 * MINUTE);
    const hidden = ends().length;
    expect(hidden).toBeGreaterThanOrEqual(10);
    await wait(3 * HOUR);
    expect(ends()).toHaveLength(hidden);

    const before = api.calls.length;
    await flick(false);
    await wait(100);
    expect(ends()).toHaveLength(hidden + 1);
    // No read of the page is sent for the old window too.
    const windows = api.calls.slice(before).flatMap((c) => c.query.get("to") ?? []);
    expect(windows.length).toBeGreaterThan(1);
    expect(new Set(windows).size).toBe(1);
    expect(ends().at(-1)).toBeGreaterThan(3 * 60);

    // One timer again, not two.
    await wait(2 * MINUTE);
    expect(ends()).toHaveLength(hidden + 5);
  });

  it("starts the five minutes again each time the tab is hidden", async () => {
    const { ends } = await overview();
    for (let i = 0; i < 4; i++) {
      await flick(true);
      await wait(4 * MINUTE);
      await flick(false);
      await wait(1000);
    }
    await flick(true);
    const before = ends().length;
    await wait(4 * MINUTE);
    expect(new Set(ends().slice(before)).size).toBe(8);
  });

  it("moves once on return when the browser itself stopped the hidden tab's timers", async () => {
    const { ends } = await overview();
    await flick(true);
    // Out of step with the first timer, so that a second one would show.
    await wait(15_000);
    vi.setSystemTime(Date.parse("2026-12-20T10:02:15Z"));
    await flick(false);
    await wait(100);
    expect(ends()).toHaveLength(2);
    expect(ends().at(-1)).toBeGreaterThan(2);
    // One timer, not two.
    await wait(2 * MINUTE);
    expect(ends()).toHaveLength(6);
  });

  it("waits in a tab that was opened hidden", async () => {
    setHidden(true);
    const { ends } = await overview();
    await wait(6 * MINUTE);
    const hidden = ends().length;
    await wait(HOUR);
    expect(ends()).toHaveLength(hidden);
  });

  it("asks to sign in when the session ended meanwhile, and then shows the window of now", async () => {
    let ended = false;
    const { ends } = await overview(() =>
      ended
        ? reply(401, { error: { code: "session_expired", message: "The session ended." } })
        : { items: [], next_cursor: null, total: 1, complete: true },
    );
    await flick(true);
    // While the window still moves: the page is behind the sign-in form for the rest of the time.
    ended = true;
    await wait(2 * HOUR);
    await flick(false);
    await wait(100);
    expect(screen.getByRole("heading", { name: "Session expired" })).toBeInTheDocument();

    ended = false;
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await wait(1000);
    expect(screen.queryByRole("heading", { name: "Session expired" })).not.toBeInTheDocument();
    expect(ends().at(-1)).toBeGreaterThan(2 * 60);
  });
});
