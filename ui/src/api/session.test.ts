// What the page takes each answer about its session to mean, by when its request was sent: before
// or after a cookie change made here, another tab's replacement, or the 401 that signed it out
// (api/session.ts). What a user sees of it is in features/session/session-consistency.test.tsx;
// core's own cookie handling is in core's tests/api/sessions.rs.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { noteSessionView, noteUnauthenticated, OutcomeUnknown, session, SKIPPED, withDeadline, type Confirmation } from "./session";

const A = { user: "admin", provider: "local", created_at: "2026-11-24T01:00:00.000000Z", expires_at: "x", idle_timeout_s: 3600, id: "c2Vzc2lvbi1BLWlkLTAwMQ" };
const B = { ...A, id: "c2Vzc2lvbi1CLWlkLTAwMg" };
const ENDED: Confirmation = { ended: "session_expired" };

/** A promise the test settles. */
function held<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((ok, fail) => {
    resolve = ok;
    reject = fail;
  });
  return { promise, resolve, reject };
}

/** The page's checks, in order, each answered when the test says. */
let checks: ReturnType<typeof held<Confirmation>>[];
beforeEach(() => {
  checks = [];
  session.setConfirmer(() => {
    const check = held<Confirmation>();
    checks.push(check);
    return check.promise;
  });
});

/** Lets what is queued run. */
const tick = () => new Promise((r) => setTimeout(r, 0));

async function answer(n: number, value: Confirmation) {
  await tick();
  checks[n]!.resolve(value);
  await tick();
}

describe("a 401", () => {
  it("to a request sent with the cookie held now signs the page out at once", () => {
    noteUnauthenticated("unauthenticated", session.mark());
    expect(session.get()).toBe("signed_out");
    // A page that lost a session keeps saying so, whatever a later 401 says.
    session.set("ok");
    noteUnauthenticated("session_expired", session.mark());
    noteUnauthenticated("unauthenticated", session.mark());
    expect(session.get()).toBe("expired");
    expect(checks).toHaveLength(0);
  });

  it("with a code that isn't about the session changes nothing", () => {
    noteUnauthenticated("invalid_credentials", session.mark());
    expect(session.get()).toBe("ok");
    expect(checks).toHaveLength(0);
  });

  it.each<[string, () => unknown]>([
    ["a cookie change made here", () => session.changeCookie(() => Promise.resolve())],
    ["a view that showed another tab's replacement", () => noteSessionView(B, session.mark())],
    ["a view of the same session", () => noteSessionView(A, session.mark())],
  ])("to a request sent before %s is unclear: core is asked, and its answer decides", async (_, later) => {
    noteSessionView(A, session.mark());
    for (const [n, said, state] of [
      [0, null, "ok"],
      [1, { view: B }, "ok"],
      [2, ENDED, "expired"],
    ] as const) {
      const mark = session.mark();
      await later();
      noteUnauthenticated("session_expired", mark);
      expect(session.get()).toBe("ok");
      await answer(n, said);
      expect(session.get()).toBe(state);
    }
  });

  it("while a cookie change is out waits for it; the check goes after it", async () => {
    const change = held<undefined>();
    void session.changeCookie(() => change.promise).catch(() => undefined);
    noteUnauthenticated("session_expired", session.mark());
    await tick();
    expect(checks).toHaveLength(0);
    change.reject(new Error("refused"));
    await answer(0, ENDED);
    expect(session.get()).toBe("expired");
  });
});

describe("a check", () => {
  it("covers everything asked before it is sent", async () => {
    const change = held<undefined>();
    const changed = session.changeCookie(() => change.promise);
    const asked = [session.confirm(), session.confirm()];
    await tick();
    expect(checks).toHaveLength(0);
    change.resolve(undefined);
    await changed;
    await answer(0, { view: A });
    expect(await Promise.all(asked)).toEqual(["ok", "ok"]);
    expect(checks).toHaveLength(1);
  });

  it("is followed by one more for what is asked after it was sent", async () => {
    const asked = [session.confirm()];
    await tick();
    asked.push(session.confirm(), session.confirm());
    await answer(0, { view: A });
    expect(checks).toHaveLength(2);
    await answer(1, { view: A });
    expect(await Promise.all(asked)).toEqual(["ok", "ok", "ok"]);
    expect(checks).toHaveLength(2);
    void session.confirm();
    await tick();
    expect(checks).toHaveLength(3);
  });

  it("overtaken by a cookie change is sent again after it", async () => {
    const outcome = session.confirm();
    await tick();
    await session.changeCookie(() => Promise.resolve());
    await answer(0, ENDED);
    expect(session.get()).toBe("ok");
    await answer(1, { view: B });
    expect(await outcome).toBe("ok");
    expect(session.view()).toEqual(B);
  });

  it("tells who listens the view it got, not one that isn't a session view", async () => {
    const heard: unknown[] = [];
    const off = session.onConfirmedView((view) => heard.push(view));
    void session.confirm();
    await answer(0, { view: "<html>" });
    void session.confirm();
    await answer(1, { view: A });
    off();
    expect(heard).toEqual([A]);
  });

  it("of a shell that is gone changes nothing, and doesn't hold up the next shell's", async () => {
    const outcome = session.confirm();
    await tick();
    const detach = session.setConfirmer(() => Promise.resolve({ view: A }));
    await answer(0, ENDED);
    expect(await outcome).toBe("unknown");
    expect(session.get()).toBe("ok");
    expect(await session.confirm()).toBe("ok");
    detach();
    expect(await session.confirm()).toBe("unknown");
  });
});

describe("cookie changes", () => {
  it("are sent one at a time, each applied before the next; one that fails or no longer applies changes nothing", async () => {
    const log: string[] = [];
    const first = held<undefined>();
    const failing = held<undefined>();
    const mark = session.mark();
    const results = [
      session.changeCookie(() => (log.push("send 1"), first.promise), () => log.push("applied 1")),
      session.changeCookie(() => (log.push("send 2"), failing.promise), () => log.push("applied 2")).catch((e: unknown) => (e as Error).message),
      session.changeCookie(() => Promise.resolve(log.push("send 3")), undefined, () => session.isCurrent(mark)),
      session.changeCookie(() => Promise.resolve(log.push("send 4"))),
    ];
    await tick();
    expect(log).toEqual(["send 1"]);
    first.resolve(undefined);
    await tick();
    expect(log).toEqual(["send 1", "applied 1", "send 2"]);
    failing.reject(new Error("refused"));
    expect(await Promise.all(results)).toEqual([undefined, "refused", SKIPPED, 4]);
    expect(log).toEqual(["send 1", "applied 1", "send 2", "send 4"]);
  });

  it("whose outcome is unknown set aside what was known, and core is asked", async () => {
    noteSessionView(A, session.mark());
    const before = session.mark();
    await expect(session.changeCookie(() => Promise.reject(new OutcomeUnknown("late")))).rejects.toThrow("late");
    expect(session.view()).toBeNull();
    expect(session.isCurrent(before)).toBe(false);
    await answer(0, { view: B });
    expect(session.view()).toEqual(B);
  });
});

describe("a view of the session", () => {
  it("of another session than before ends what was sent before it, not what was sent after", () => {
    noteSessionView(A, session.mark());
    const before = session.mark();
    const read = session.mark();
    const after = session.mark();
    expect(noteSessionView(B, read)).toBe(true);
    expect(session.isCurrent(before)).toBe(false);
    expect(session.isCurrent(after)).toBe(true);
    expect(noteSessionView({ ...B, expires_at: "y" }, session.mark())).toBe(true);
    expect(session.isCurrent(after)).toBe(true);
  });

  it("read before the one held, or with a cookie replaced here since, is older news; so is an unreadable one", async () => {
    const early = session.mark();
    noteSessionView(B, session.mark());
    expect(noteSessionView(A, early)).toBe(false);
    expect(noteSessionView({ ...A, id: "" }, session.mark())).toBe(false);
    expect(session.view()).toEqual(B);
    const sent = session.mark();
    await session.changeCookie(() => Promise.resolve());
    expect(noteSessionView(B, sent)).toBe(false);
    expect(session.view()).toBeNull();
  });
});

describe("a page a 401 signed out", () => {
  it("is signed in again by a view read after the 401", () => {
    noteUnauthenticated("session_expired", session.mark());
    noteSessionView(B, session.mark());
    expect(session.get()).toBe("ok");
    expect(session.view()).toEqual(B);
  });

  it.each<[string, Confirmation, string]>([
    ["finds a session: signed in", { view: B }, "ok"],
    ["finds none", ENDED, "expired"],
    ["gets no answer", null, "expired"],
  ])("isn't by one read before it: core is asked, and the check %s", async (_, said, state) => {
    const read = session.mark();
    noteUnauthenticated("session_expired", session.mark());
    noteSessionView(B, read);
    expect(session.get()).toBe("expired");
    await answer(0, said);
    expect(session.get()).toBe(state);
    expect(checks).toHaveLength(1);
  });

  it("is let back in by a check asked for while an earlier one, answered 401, was out", async () => {
    const read = session.mark();
    void session.confirm();
    await tick();
    noteUnauthenticated("session_expired", session.mark());
    // Another tab's sign-in, seen by a read sent before the 401 came.
    noteSessionView(B, read);
    await answer(0, ENDED);
    expect(session.get()).toBe("expired");
    await answer(1, { view: B });
    expect(session.get()).toBe("ok");
  });

  it("has a newer 401 count from when it arrives, and asks nothing for an unclear one", async () => {
    const early = session.mark();
    noteSessionView(A, session.mark());
    noteUnauthenticated("session_expired", session.mark());
    noteUnauthenticated("session_expired", early);
    const read = session.mark();
    noteUnauthenticated("session_expired", session.mark());
    await tick();
    expect(checks).toHaveLength(0);
    noteSessionView(B, read);
    expect(session.get()).toBe("expired");
  });

  it("by a sign-out made here stays so, whatever a read shows", async () => {
    const read = session.mark();
    session.set("signed_out");
    noteSessionView(B, read);
    noteSessionView(B, session.mark());
    void session.confirm();
    await tick();
    expect(session.get()).toBe("signed_out");
    expect(checks).toHaveLength(0);
  });
});

it("a deadline covers the whole answer: past it the request is aborted and a late answer ignored", async () => {
  vi.useFakeTimers();
  try {
    const late = held<string>();
    const abort = vi.fn(() => late.reject(new Error("aborted")));
    const waiting = expect(withDeadline(late.promise, 1000, () => new OutcomeUnknown("too late"), abort)).rejects.toThrow("too late");
    await vi.advanceTimersByTimeAsync(1000);
    await waiting;
    expect(abort).toHaveBeenCalledOnce();
    expect(await withDeadline(Promise.resolve("in time"), 1000, () => new Error("no"), abort)).toBe("in time");
    await expect(withDeadline(Promise.reject(new Error("refused")), 1000, () => new Error("no"), abort)).rejects.toThrow("refused");
    expect(abort).toHaveBeenCalledOnce();
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.useRealTimers();
  }
});
