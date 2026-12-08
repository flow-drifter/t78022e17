// #131: the page's sign-in state when a sign-in, a password change or a sign-out made here, or
// another tab's, changes this browser's session cookie while other requests are out, and the order
// those changes are sent and applied in (api/session.ts). The page's state only: core's cookie
// handling (a `session_expired` sets no cookie) is core's tests/api/sessions.rs. Core's answer to the
// page's own check of its session (`confirm`, an idle-neutral `GET session`) is modelled by `core`.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { noteSessionView, noteUnauthenticated, OutcomeUnknown, session, SKIPPED, withDeadline, type Confirmation } from "./session";

const A = { user: "admin", provider: "local", created_at: "2026-11-24T01:00:00.000000Z", expires_at: "x", idle_timeout_s: 3600, id: "c2Vzc2lvbi1BLWlkLTAwMQ" };
const B = { ...A, created_at: "2026-11-24T02:30:00.000000Z", id: "c2Vzc2lvbi1CLWlkLTAwMg" };

/** What core answers the page's check: set per test; each check is counted. */
let core: () => Confirmation;
let checks = 0;
beforeEach(() => {
  core = () => ({ view: A });
  checks = 0;
  session.setConfirmer(() => {
    checks++;
    return Promise.resolve(core());
  });
});

/** A change the test settles: `ok()` as core's success with the new cookie, `fail()` as a refusal. */
function renewal() {
  let ok!: () => void;
  let fail!: () => void;
  const answered = new Promise<void>((resolve, reject) => {
    ok = resolve;
    fail = () => reject(new Error("refused"));
  });
  const done = session.changeCookie(() => answered).catch(() => undefined);
  return { ok, fail, done };
}

/** Lets queued changes and confirmations run. */
async function idle() {
  for (let i = 0; i < 3; i++) await new Promise((r) => setTimeout(r, 0));
  await session.idle();
}

describe("401s", () => {
  it("one sent with the cookie held now, after the latest view, with no change out, signs the page out at once", () => {
    noteSessionView(A, session.mark());
    noteUnauthenticated("session_expired", session.mark());
    expect(session.get()).toBe("expired");
    expect(checks).toBe(0);
  });

  it("one for the cookie a change here replaced is checked with core: the new session stands", async () => {
    const before = session.mark();
    const r = renewal();
    r.ok();
    await r.done;
    noteUnauthenticated("session_expired", before);
    await idle();
    expect(checks).toBe(1);
    expect(session.get()).toBe("ok");
  });

  it("one that arrives while a change is out waits for it, then core decides: the session stands, or it ended", async () => {
    let r = renewal();
    noteUnauthenticated("session_expired", session.mark());
    expect(session.get()).toBe("ok");
    expect(checks).toBe(0);
    r.ok();
    await r.done;
    await idle();
    expect(checks).toBe(1);
    expect(session.get()).toBe("ok");

    // Held behind a change that fails, while core shows another session meanwhile: the 401 isn't
    // dropped; core is asked once the change settled, and its 401 decides.
    r = renewal();
    noteUnauthenticated("session_expired", session.mark());
    noteSessionView(B, session.mark());
    core = () => ({ ended: "session_expired" });
    r.fail();
    await r.done;
    await idle();
    expect(session.get()).toBe("expired");
  });

  it("applies a current 401 when a queued cookie change fails after an earlier change succeeded", async () => {
    const first = renewal();
    const second = renewal();
    noteUnauthenticated("session_expired", session.mark());
    first.ok();
    await first.done;
    noteUnauthenticated("unauthenticated", session.mark());
    core = () => ({ ended: "unauthenticated" });
    second.fail();
    await second.done;
    await idle();
    expect(session.get()).toBe("signed_out");
  });

  it("the change's own 401 (its session had ended) signs the page out once core confirms it", async () => {
    core = () => ({ ended: "session_expired" });
    const answered = session.changeCookie(() => {
      noteUnauthenticated("session_expired", session.mark());
      expect(session.get()).toBe("ok");
      return Promise.reject(new Error("401"));
    });
    await expect(answered).rejects.toThrow("401");
    await idle();
    expect(session.get()).toBe("expired");
  });

  it("one sent before a later read that saw the session is checked with core, not dropped: it may have ended since", async () => {
    const early = session.mark();
    noteSessionView(A, session.mark());
    core = () => ({ ended: "session_expired" });
    noteUnauthenticated("session_expired", early);
    expect(session.get()).toBe("ok");
    await idle();
    expect(session.get()).toBe("expired");
  });

  it("B's own 401, sent after the check that showed B went out but answered before it, counts", () => {
    noteSessionView(A, session.mark());
    const probe = session.mark();
    // Sent after the check, with B already in the jar.
    const sentWithB = session.mark();
    noteSessionView(B, probe);
    noteUnauthenticated("session_expired", sentWithB);
    // Sent with the cookie held now (from the check on), after its view: decisive.
    expect(session.get()).toBe("expired");
    expect(checks).toBe(0);
  });

  it("stale answers about A, however many, ask core one at a time and never sign B out", async () => {
    const sentWithA = [session.mark(), session.mark(), session.mark()];
    noteSessionView(A, session.mark());
    noteSessionView(B, session.mark());
    core = () => ({ view: B });
    for (const m of sentWithA) noteUnauthenticated("session_expired", m);
    await idle();
    expect(session.get()).toBe("ok");
    expect(checks).toBeLessThanOrEqual(2);
    expect(checks).toBeGreaterThan(0);
  });

  it("no answer from core is no evidence: the page stays as it is", async () => {
    const early = session.mark();
    noteSessionView(A, session.mark());
    core = () => null;
    noteUnauthenticated("session_expired", early);
    await idle();
    expect(session.get()).toBe("ok");
  });

  it("codes that are not about the session change nothing", () => {
    noteUnauthenticated("invalid_credentials", session.mark());
    expect(session.get()).toBe("ok");
    expect(checks).toBe(0);
  });
});

describe("cookie changes", () => {
  it("settled() waits for every change out, and resolves at once without one", async () => {
    await session.settled();
    const a = renewal();
    const b = renewal();
    let settled = false;
    void session.settled().then(() => (settled = true));
    a.ok();
    await a.done;
    await Promise.resolve();
    expect(settled).toBe(false);
    b.fail();
    await b.done;
    await Promise.resolve();
    expect(settled).toBe(true);
  });

  it("are sent one at a time in the order asked, each applied before the next is sent", async () => {
    const log: string[] = [];
    const held: Record<string, () => void> = {};
    const step = (name: string) => () => {
      log.push(`send ${name}`);
      return new Promise<string>((resolve) => (held[name] = () => resolve(name)));
    };
    const change = session.changeCookie(step("password"), () => log.push("applied password"));
    const signOut = session.changeCookie(step("sign-out"), () => {
      log.push("applied sign-out");
      session.set("signed_out");
    });
    await Promise.resolve();
    await Promise.resolve();
    expect(log).toEqual(["send password"]);
    held.password!();
    await change;
    await vi.waitFor(() => expect(log).toContain("send sign-out"));
    expect(log).toEqual(["send password", "applied password", "send sign-out"]);
    held["sign-out"]!();
    await signOut;
    expect(log.at(-1)).toBe("applied sign-out");
    expect(session.get()).toBe("signed_out");
  });

  it("one that fails is not applied, and the one queued after it is still sent", async () => {
    const applied: string[] = [];
    const failed = session.changeCookie(() => Promise.reject(new Error("no answer")), () => applied.push("first"));
    const next = session.changeCookie(() => Promise.resolve("ok"), () => applied.push("second"));
    await expect(failed).rejects.toThrow("no answer");
    await expect(next).resolves.toBe("ok");
    expect(applied).toEqual(["second"]);
  });

  it("a late 401 for the cookie a confirmed sign-out ended doesn't turn the sign-in's wording into 'ended'", async () => {
    const before = session.mark();
    await session.changeCookie(() => Promise.resolve(), () => session.set("signed_out"));
    core = () => ({ ended: "unauthenticated" });
    noteUnauthenticated("session_expired", before);
    await idle();
    expect(session.get()).toBe("signed_out");
  });

  it("one whose condition no longer holds at its turn is skipped: nothing sent, what requests carry unchanged", async () => {
    const before = session.mark();
    let sent = false;
    const skipped = session.changeCookie(
      () => ((sent = true), Promise.resolve("sent")),
      () => session.set("signed_out"),
      () => false,
    );
    await expect(skipped).resolves.toBe(SKIPPED);
    expect(sent).toBe(false);
    expect(session.isCurrent(before)).toBe(true);
    expect(session.get()).toBe("ok");
  });
});

describe("what core tells of the session", () => {
  it("a view without its session id is not one: it changes nothing, and signs no page in", () => {
    const { id: _id, ...withoutId } = A;
    expect(noteSessionView(withoutId, session.mark())).toBe(false);
    expect(noteSessionView({ ...A, id: "" }, session.mark())).toBe(false);
    expect(session.view()).toBeNull();
    noteUnauthenticated("session_expired", session.mark());
    expect(noteSessionView(withoutId, session.mark())).toBe(false);
    expect(session.get()).toBe("expired");
  });

  it("another session begun in the same microsecond is told by its id: the cookie counts as replaced, and a retry sent before is retired", () => {
    noteSessionView(A, session.mark());
    const deleteSent = session.mark();
    const g = session.generation();
    noteSessionView({ ...A, id: "c2Vzc2lvbi1DLWlkLTAwMw" }, session.mark());
    expect(session.generation()).toBe(g + 1);
    expect(session.isCurrent(deleteSent)).toBe(false);
  });

  it("preserves the known session after an unreadable reconnect answer", async () => {
    noteSessionView(A, session.mark());
    const before = session.mark();
    core = () => ({ view: "<html>unavailable</html>" });
    await expect(session.confirm()).resolves.toBe("unknown");
    expect(session.isCurrent(before)).toBe(true);
    expect(session.view()).toEqual(A);
  });

  it("another session moves the cookie on from that view's request; the same one, or none, doesn't", () => {
    noteSessionView(A, session.mark());
    const sentBefore = session.mark();
    const g = session.generation();
    // The same account, provider and start: the same session, as far as the page can tell.
    noteSessionView({ ...A, expires_at: "y" }, session.mark());
    expect(session.generation()).toBe(g);
    expect(session.isCurrent(sentBefore)).toBe(true);
    // Another tab's password change: a session that began later.
    noteSessionView({ ...A, created_at: "2026-11-24T01:00:00.000001Z" }, session.mark());
    expect(session.generation()).toBe(g + 1);
    expect(session.isCurrent(sentBefore)).toBe(false);
    noteSessionView({ ...A, user: "someone" }, session.mark());
    expect(session.generation()).toBe(g + 2);
    // Unreadable evidence leaves the last known identity in place.
    expect(noteSessionView(null, session.mark())).toBe(false);
    expect(session.generation()).toBe(g + 2);
    expect(session.view()?.user).toBe("someone");
    noteSessionView(A, session.mark());
    expect(session.generation()).toBe(g + 3);
  });

  it("a replacement sets aside what requests sent before the view that showed it say, 401s and views, once", async () => {
    const sentWithA = session.mark();
    expect(noteSessionView(A, session.mark())).toBe(true);
    const g = session.generation();
    expect(noteSessionView(B, session.mark())).toBe(true);
    expect(session.generation()).toBe(g + 1);
    expect(session.view()).toEqual(B);
    expect(noteSessionView(A, sentWithA)).toBe(false);
    expect(session.generation()).toBe(g + 1);
    expect(session.view()).toEqual(B);
    core = () => ({ view: B });
    noteUnauthenticated("session_expired", sentWithA);
    await idle();
    expect(session.get()).toBe("ok");
    // What is sent now speaks for B.
    expect(noteSessionView(B, session.mark())).toBe(true);
    expect(session.generation()).toBe(g + 1);
  });

  it("a view from a request sent before the one the page holds is older news", () => {
    const early = session.mark();
    const later = session.mark();
    expect(noteSessionView(B, later)).toBe(true);
    const g = session.generation();
    expect(noteSessionView(A, early)).toBe(false);
    expect(session.generation()).toBe(g);
    expect(session.view()).toEqual(B);
  });

  it("the first view after a change made here is what the new cookie holds; a late view from before it is older news", async () => {
    const sentBefore = session.mark();
    expect(noteSessionView(A, session.mark())).toBe(true);
    await session.changeCookie(() => Promise.resolve());
    const g = session.generation();
    expect(session.view()).toBeNull();
    expect(noteSessionView(A, sentBefore)).toBe(false);
    expect(noteSessionView(B, session.mark())).toBe(true);
    expect(session.generation()).toBe(g);
  });

  it("a sign-out sent after the check whose late answer showed the replacement is about the new session; a later replacement ends it", () => {
    noteSessionView(A, session.mark());
    const probe = session.mark();
    const deleteWithB = session.mark();
    noteSessionView(B, probe);
    expect(session.isCurrent(deleteWithB)).toBe(true);
    noteSessionView({ ...B, created_at: "2026-11-24T03:00:00.000000Z" }, session.mark());
    expect(session.isCurrent(deleteWithB)).toBe(false);
  });

  it("a confirmation's view reaches what shows the session", async () => {
    const seen: unknown[] = [];
    const off = session.onConfirmedView((v) => seen.push(v));
    core = () => ({ view: B });
    await expect(session.confirm()).resolves.toBe("ok");
    expect(seen).toEqual([B]);
    off();
  });
});

describe("session reset", () => {
  it("keeps the new confirmation when an earlier one settles", async () => {
    let release!: (value: Confirmation) => void;
    const pending = new Promise<Confirmation>((resolve) => { release = resolve; });
    session.setConfirmer(() => pending);
    const previous = session.confirm();
    await Promise.resolve();
    session.reset();
    let finish!: (value: Confirmation) => void;
    const fresh = new Promise<Confirmation>((resolve) => { finish = resolve; });
    session.setConfirmer(() => fresh);
    const active = session.confirm();
    release({ view: A });
    await previous;
    expect(session.confirm()).toBe(active);
    finish({ view: B });
    await active;
  });

  it("keeps new waiters pending until their own cookie change settles", async () => {
    const oldChange = renewal();
    await Promise.resolve();
    session.reset();
    const currentChange = renewal();
    const settled = vi.fn();
    const wait = session.settled().then(settled);
    oldChange.ok();
    await oldChange.done;
    expect(settled).not.toHaveBeenCalled();
    currentChange.ok();
    await wait;
    expect(settled).toHaveBeenCalledOnce();
  });
});


describe("rechecks", () => {
  it("one asked for while a check is out, in any round, gets its own check: none is lost", async () => {
    vi.useFakeTimers();
    try {
      const answers: ((c: Confirmation) => void)[] = [];
      session.setConfirmer(() => {
        checks++;
        return new Promise<Confirmation>((resolve) => answers.push(resolve));
      });
      const early = session.mark();
      noteSessionView(A, session.mark());
      noteUnauthenticated("session_expired", early);
      // Five rounds, each answered that the session stands, each with a new unclear 401 meanwhile.
      for (let round = 1; round <= 5; round++) {
        await vi.waitFor(() => expect(answers).toHaveLength(round));
        noteUnauthenticated("session_expired", early);
        answers[round - 1]!({ view: A });
        await vi.advanceTimersByTimeAsync(10_000);
      }
      // The fifth round's 401 got a sixth check, which finds the session ended.
      await vi.waitFor(() => expect(answers).toHaveLength(6));
      answers[5]!({ ended: "session_expired" });
      await vi.advanceTimersByTimeAsync(0);
      expect(session.get()).toBe("expired");
    } finally {
      vi.useRealTimers();
    }
  });

  it("a stream of unclear 401s makes a few checks with a growing wait, and none once it stops", async () => {
    vi.useFakeTimers();
    try {
      const early = session.mark();
      noteSessionView(A, session.mark());
      for (let i = 0; i < 80; i++) {
        noteUnauthenticated("session_expired", early);
        await vi.advanceTimersByTimeAsync(25);
      }
      // 2 s of 401s every 25 ms: the first check, then waits of 250, 500 and 1000 ms.
      expect(checks).toBeGreaterThanOrEqual(3);
      expect(checks).toBeLessThanOrEqual(5);
      await vi.advanceTimersByTimeAsync(30_000);
      const after = checks;
      await vi.advanceTimersByTimeAsync(60_000);
      expect(checks).toBe(after);
      expect(session.get()).toBe("ok");
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("a check's owner", () => {
  it("a check waiting for a cookie change when its owner is replaced asks no one and tells no one", async () => {
    const asked: string[] = [];
    session.setConfirmer(() => (asked.push("first"), Promise.resolve({ view: B })));
    const change = renewal();
    const old = session.confirm();
    // The shell unmounts and another mounts: a new owner, with its own listener.
    const told: unknown[] = [];
    session.setConfirmer(() => (asked.push("second"), Promise.resolve({ view: B })));
    session.onConfirmedView((v) => told.push(v));
    change.ok();
    await change.done;
    await expect(old).resolves.toBe("unknown");
    expect(asked).toEqual([]);
    expect(told).toEqual([]);
  });

  it("a check whose owner is replaced while core answers changes nothing and tells no one", async () => {
    let answer!: (c: Confirmation) => void;
    session.setConfirmer(() => new Promise<Confirmation>((resolve) => (answer = resolve)));
    const old = session.confirm();
    await vi.waitFor(() => expect(answer).toBeDefined());
    const told: unknown[] = [];
    session.setConfirmer(() => Promise.resolve(null));
    session.onConfirmedView((v) => told.push(v));
    const g = session.generation();
    answer({ view: B });
    await expect(old).resolves.toBe("unknown");
    expect(told).toEqual([]);
    expect(session.view()).toBeNull();
    expect(session.generation()).toBe(g);
  });

  it("a retired answer leaves the next owner's first check ready to send", async () => {
    vi.useFakeTimers();
    try {
      let answer!: (c: Confirmation) => void;
      session.setConfirmer(() => new Promise<Confirmation>((resolve) => (answer = resolve)));
      const old = session.confirm();
      await vi.advanceTimersByTimeAsync(0);
      const ask = vi.fn().mockResolvedValue({ view: B });
      session.setConfirmer(ask);
      answer({ view: A });
      await expect(old).resolves.toBe("unknown");

      const current = session.confirm();
      await vi.advanceTimersByTimeAsync(0);
      expect(ask).toHaveBeenCalledTimes(1);
      await expect(current).resolves.toBe("ok");
    } finally {
      await vi.runAllTimersAsync();
      vi.useRealTimers();
    }
  });

  it("detaching ends only its own owner", () => {
    const detachFirst = session.setConfirmer(() => Promise.resolve(null));
    session.setConfirmer(() => Promise.resolve({ view: A }));
    detachFirst();
    const told: unknown[] = [];
    session.onConfirmedView((v) => told.push(v));
    return session.confirm().then((outcome) => {
      expect(outcome).toBe("ok");
      expect(told).toEqual([A]);
    });
  });
});


describe("a retired owner's check", () => {
  it("waiting for a cookie change, ends as soon as the owner is replaced", async () => {
    const change = renewal();
    const old = session.confirm();
    let done = false;
    void old.then(() => (done = true));
    // It is waiting for the change now.
    await new Promise((r) => setTimeout(r, 20));
    expect(done).toBe(false);
    session.setConfirmer(() => Promise.resolve({ view: A }));
    await vi.waitFor(() => expect(done).toBe(true));
    await expect(old).resolves.toBe("unknown");
    change.ok();
    await change.done;
  });

  it("waiting for its paced turn, ends as soon as the owner is detached, its timer cleared", async () => {
    vi.useFakeTimers();
    try {
      const detach = session.setConfirmer(() => Promise.resolve({ view: A }));
      await session.confirm();
      const second = session.confirm();
      await vi.advanceTimersByTimeAsync(300);
      await second;
      // The third check waits its turn (500 ms after the second).
      const waiting = session.confirm();
      await vi.advanceTimersByTimeAsync(0);
      expect(vi.getTimerCount()).toBe(1);
      detach();
      await expect(waiting).resolves.toBe("unknown");
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it("answered before it was replaced, doesn't make the next owner's first check wait", async () => {
    vi.useFakeTimers();
    try {
      session.setConfirmer(() => Promise.resolve({ view: A }));
      await session.confirm();
      const second = session.confirm();
      await vi.advanceTimersByTimeAsync(300);
      await second;
      // Its next check would wait 500 ms; the new owner's first doesn't.
      const ask = vi.fn().mockResolvedValue({ view: A });
      session.setConfirmer(ask);
      const first = session.confirm();
      await vi.advanceTimersByTimeAsync(0);
      expect(ask).toHaveBeenCalledTimes(1);
      await expect(first).resolves.toBe("ok");
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("asks while a check waits to be sent", () => {
  it("are covered by that one check", async () => {
    vi.useFakeTimers();
    try {
      await session.confirm();
      expect(checks).toBe(1);
      // The next check waits its turn; ten asks come meanwhile.
      const waiting = session.confirm();
      for (let i = 0; i < 10; i++) void session.confirm();
      await vi.advanceTimersByTimeAsync(300);
      await expect(waiting).resolves.toBe("ok");
      await vi.advanceTimersByTimeAsync(30_000);
      expect(checks).toBe(2);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("a check that has decided to end", () => {
  it("an unclear 401 in the microtask after its view was told starts a check of its own", async () => {
    const early = session.mark();
    noteSessionView(A, session.mark());
    // The listener's work leads to a 401 answered right after it (a microtask later).
    let once = false;
    session.onConfirmedView(() => {
      if (once) return;
      once = true;
      queueMicrotask(() => noteUnauthenticated("session_expired", early));
    });
    core = () => ({ view: A });
    await session.confirm();
    await idle();
    expect(checks).toBe(2);
  });

  it("a listener that asks again while being told gets another round", async () => {
    let asked = false;
    session.onConfirmedView(() => {
      if (asked) return;
      asked = true;
      void session.confirm();
    });
    await session.confirm();
    await idle();
    expect(checks).toBe(2);
  });

  it("a listener that fails doesn't stop the others, the run, or the next check", async () => {
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      const told: unknown[] = [];
      session.onConfirmedView(() => {
        throw new Error("listener failed");
      });
      session.onConfirmedView((v) => told.push(v));
      await expect(session.confirm()).resolves.toBe("ok");
      expect(told).toEqual([A]);
      expect(error).toHaveBeenCalledOnce();
      await expect(session.confirm()).resolves.toBe("ok");
      expect(checks).toBe(2);
    } finally {
      error.mockRestore();
    }
  });

  it("an asker that throws at once is no answer, and the next check still goes", async () => {
    session.setConfirmer(() => {
      throw new Error("no fetch");
    });
    await expect(session.confirm()).resolves.toBe("unknown");
    session.setConfirmer(() => Promise.resolve({ view: A }));
    await expect(session.confirm()).resolves.toBe("ok");
  });
});

describe("what checks leave behind", () => {
  it("nothing, once each wait ended: no retirement subscription, no cookie-change waiter, no timer to clear", async () => {
    vi.useFakeTimers();
    const clear = vi.spyOn(globalThis, "clearTimeout");
    try {
      const detach = session.setConfirmer(() => Promise.resolve({ view: A }));
      for (let i = 0; i < 6; i++) {
        const c = session.confirm();
        await vi.advanceTimersByTimeAsync(20_000);
        await c;
      }
      // A check that waited for a cookie change.
      const change = renewal();
      const c = session.confirm();
      await vi.advanceTimersByTimeAsync(20_000);
      expect(session.pendingWaits()).toEqual({ retire: 1, settled: 1 });
      change.ok();
      await change.done;
      await c;
      expect(session.pendingWaits()).toEqual({ retire: 0, settled: 0 });
      clear.mockClear();
      detach();
      expect(clear).not.toHaveBeenCalled();
    } finally {
      clear.mockRestore();
      vi.useRealTimers();
    }
  });

  it("while core answers, one subscription; none once it answered", async () => {
    let answer!: (c: Confirmation) => void;
    session.setConfirmer(() => new Promise<Confirmation>((resolve) => (answer = resolve)));
    const c = session.confirm();
    await vi.waitFor(() => expect(answer).toBeDefined());
    expect(session.pendingWaits().retire).toBe(1);
    answer({ view: A });
    await c;
    expect(session.pendingWaits().retire).toBe(0);
  });

  it("a retirement while waiting for a cookie change ends that wait and leaves no waiter", async () => {
    const change = renewal();
    const c = session.confirm();
    await new Promise((r) => setTimeout(r, 0));
    expect(session.pendingWaits().settled).toBe(1);
    session.setConfirmer(null);
    await expect(c).resolves.toBe("unknown");
    expect(session.pendingWaits().settled).toBe(0);
    change.ok();
    await change.done;
  });
});

describe("shells whose lifetimes overlap in one page", () => {
  it("the newer detaching first: the older resumes, under a new owner; the newer's check out stays retired", async () => {
    const toldOlder: unknown[] = [];
    const detachOlder = session.setConfirmer(() => Promise.resolve({ view: A }));
    session.onConfirmedView((v) => toldOlder.push(v));
    let answerNewer!: (c: Confirmation) => void;
    const detachNewer = session.setConfirmer(() => new Promise<Confirmation>((resolve) => (answerNewer = resolve)));
    const newerCheck = session.confirm();
    await vi.waitFor(() => expect(answerNewer).toBeDefined());
    detachNewer();
    await expect(newerCheck).resolves.toBe("unknown");
    answerNewer({ view: B });
    expect(session.view()).toBeNull();
    // The older shell's checks go again, and its listener hears them.
    await expect(session.confirm()).resolves.toBe("ok");
    expect(toldOlder).toEqual([A]);
    // Detached too: the attachment before both (this file's own) is current again.
    detachOlder();
    const before = checks;
    await expect(session.confirm()).resolves.toBe("ok");
    expect(checks).toBe(before + 1);
  });

  it("the older detaching first: the newer stays current, its check out undisturbed", async () => {
    const detachOlder = session.setConfirmer(() => Promise.resolve({ view: A }));
    let answer!: (c: Confirmation) => void;
    session.setConfirmer(() => new Promise<Confirmation>((resolve) => (answer = resolve)));
    const check = session.confirm();
    await vi.waitFor(() => expect(answer).toBeDefined());
    detachOlder();
    answer({ view: B });
    await expect(check).resolves.toBe("ok");
    expect(session.view()).toEqual(B);
  });

  it("a StrictMode double mount (attach, detach, attach) leaves the second attachment current", async () => {
    const first = session.setConfirmer(() => Promise.resolve({ view: A }));
    first();
    session.setConfirmer(() => Promise.resolve({ view: B }));
    await expect(session.confirm()).resolves.toBe("ok");
    expect(session.view()).toEqual(B);
  });
});

describe("a page a 401 signed out", () => {
  const C = { ...A, created_at: "2026-11-24T03:00:00.000000Z" };

  /** A held; a read sent; the 401's request sent and its 401 arrived: the page is out. */
  function locked() {
    noteSessionView(A, session.mark());
    const before = session.mark();
    noteUnauthenticated("session_expired", session.mark());
    expect(session.get()).toBe("expired");
    return before;
  }

  it.each([
    ["another session", B],
    ["the same session", A],
    ["a session the page doesn't know", C],
  ])("a read sent before the 401 arrived, showing %s, never signs it in: it asks core once", async (_, shows) => {
    const before = locked();
    core = () => ({ ended: "session_expired" });
    noteSessionView(shows, before);
    expect(session.get()).toBe("expired");
    await idle();
    expect(checks).toBe(1);
    expect(session.get()).toBe("expired");
  });

  it.each([
    ["a view: signed in, showing it", (): Confirmation => ({ view: B }), "ok"],
    ["a 401: still out", (): Confirmation => ({ ended: "session_expired" }), "expired"],
    ["no answer: still out", (): Confirmation => null, "expired"],
    ["a page that isn't a view: still out", (): Confirmation => ({ view: "<html>unavailable</html>" }), "expired"],
  ])("the check it asks for decides; core answers %s", async (_, answer, final) => {
    const before = locked();
    core = answer;
    noteSessionView(B, before);
    await idle();
    expect(checks).toBe(1);
    expect(session.get()).toBe(final);
    if (final === "ok") expect(session.view()).toEqual(B);
  });

  it("a read sent after the 401 arrived signs it in, whichever session it shows", () => {
    locked();
    noteSessionView(A, session.mark());
    expect(session.get()).toBe("ok");
    expect(checks).toBe(0);
  });

  it("requires a fresh check after two decisive 401s arrive in reverse request order", async () => {
    noteSessionView(A, session.mark());
    const earlier = session.mark();
    const later = session.mark();
    noteUnauthenticated("session_expired", later);
    const between = session.mark();
    noteUnauthenticated("unauthenticated", earlier);
    core = () => null;
    noteSessionView(B, between);
    await idle();
    expect(session.get()).toBe("expired");
    expect(checks).toBe(1);
    noteSessionView(B, session.mark());
    expect(session.get()).toBe("ok");
  });

  it("a failed or unreadable read sent after it arrived changes nothing", async () => {
    locked();
    expect(noteSessionView("<html>unavailable</html>", session.mark())).toBe(false);
    await idle();
    expect(session.get()).toBe("expired");
    expect(checks).toBe(0);
  });

  it("a sign-out made here leaves no lock: no read signs it in, and none asks", async () => {
    noteSessionView(A, session.mark());
    const before = session.mark();
    session.set("signed_out");
    noteSessionView(B, before);
    noteSessionView(B, session.mark());
    await idle();
    expect(session.get()).toBe("signed_out");
    expect(checks).toBe(0);
  });

  it("a newer 401 moves the cut-off: a read sent before it arrived doesn't sign the page in", async () => {
    locked();
    const between = session.mark();
    core = () => null;
    noteUnauthenticated("session_expired", session.mark());
    noteSessionView(B, between);
    await idle();
    expect(session.get()).toBe("expired");
    noteSessionView(B, session.mark());
    expect(session.get()).toBe("ok");
  });

  it("a cookie change made here sets aside replies to reads sent before it; one sent after it signs the page in", async () => {
    const before = locked();
    await session.changeCookie(() => Promise.resolve());
    expect(noteSessionView(B, before)).toBe(false);
    await idle();
    expect(checks).toBe(0);
    expect(session.get()).toBe("expired");
    noteSessionView(B, session.mark());
    expect(session.get()).toBe("ok");
  });

  it("many earlier reads coalesce into few checks, paced; none once they stop, and a check never asks for another", async () => {
    vi.useFakeTimers();
    try {
      const before = locked();
      core = () => null;
      for (let i = 0; i < 40; i++) {
        noteSessionView(B, before);
        await vi.advanceTimersByTimeAsync(25);
      }
      expect(checks).toBeGreaterThanOrEqual(2);
      expect(checks).toBeLessThanOrEqual(4);
      await vi.advanceTimersByTimeAsync(60_000);
      const after = checks;
      await vi.advanceTimersByTimeAsync(60_000);
      expect(checks).toBe(after);
      expect(session.get()).toBe("expired");
    } finally {
      vi.useRealTimers();
    }
  });

  it("a check already waiting its paced turn when the page is signed out still goes for the lock", async () => {
    vi.useFakeTimers();
    try {
      await session.confirm();
      const waiting = session.confirm();
      const before = locked();
      core = () => ({ view: B });
      noteSessionView(B, before);
      await vi.advanceTimersByTimeAsync(1000);
      await waiting;
      await vi.advanceTimersByTimeAsync(1000);
      expect(session.get()).toBe("ok");
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("telling listeners and waiting for idle", () => {
  it("the listeners attached when a view is told each hear it once, whatever they attach or detach meanwhile", async () => {
    const heard: string[] = [];
    let offSecond = () => {};
    session.onConfirmedView(() => {
      heard.push("first");
      offSecond();
      session.onConfirmedView(() => heard.push("third"));
    });
    offSecond = session.onConfirmedView(() => heard.push("second"));
    await session.confirm();
    expect(heard).toEqual(["first", "second"]);
    heard.length = 0;
    offSecond = () => {};
    await session.confirm();
    expect(heard.slice(0, 2)).toEqual(["first", "third"]);
  });

  it("idle waits for a cookie change and for the check it lets go, without spinning", async () => {
    let finishCheck!: () => void;
    session.setConfirmer(() => new Promise<Confirmation>((resolve) => (finishCheck = () => resolve({ view: A }))));
    const change = renewal();
    // Held behind the change: a check once it settles.
    noteUnauthenticated("session_expired", session.mark());
    let idleDone = false;
    const waiting = session.idle().then(() => (idleDone = true));
    change.fail();
    await change.done;
    await vi.waitFor(() => expect(finishCheck).toBeDefined());
    expect(idleDone).toBe(false);
    finishCheck();
    await waiting;
    expect(idleDone).toBe(true);
    expect(session.get()).toBe("ok");
  });
});

describe("a check's decision and what happens around it", () => {
  /** A held; a read sent; a decisive 401 arrived: the page is out. Returns the read's mark. */
  function locked() {
    noteSessionView(A, session.mark());
    const before = session.mark();
    noteUnauthenticated("session_expired", session.mark());
    expect(session.get()).toBe("expired");
    return before;
  }
  const ticks = async (n: number) => {
    for (let i = 0; i < n; i++) await Promise.resolve();
  };

  it.each(Array.from({ length: 12 }, (_, k) => k))(
    "a view sent before the 401 arrived, landing %i microtasks after a run's cookie change settled, still gets the lock's check",
    async (k) => {
      core = () => ({ view: B });
      const before = locked();
      const change = renewal();
      // A run waits for the change to settle, with nothing to decide yet.
      const run = session.confirm();
      change.fail();
      await ticks(k);
      noteSessionView(B, before);
      await run;
      await idle();
      expect(checks).toBe(1);
      expect(session.get()).toBe("ok");
    },
  );

  it.each([
    ["its owner retired", () => session.setConfirmer(null)],
    ["the session reset", () => session.reset()],
    ["a sign-out made here", () => session.set("signed_out")],
    ["a newer 401 (the lock wants no check)", () => noteUnauthenticated("session_expired", session.mark())],
  ])("a run waiting its turn sends nothing once %s", async (_, happen) => {
    vi.useFakeTimers();
    try {
      await session.confirm();
      const sent = checks;
      const waiting = session.confirm();
      await vi.advanceTimersByTimeAsync(0);
      happen();
      await vi.advanceTimersByTimeAsync(10_000);
      await waiting;
      expect(checks).toBe(sent);
    } finally {
      vi.useRealTimers();
    }
  });

  it("a run whose turn comes while a cookie change was queued meanwhile waits for it, then sends once", async () => {
    vi.useFakeTimers();
    try {
      await session.confirm();
      const waiting = session.confirm();
      await vi.advanceTimersByTimeAsync(0);
      const change = renewal();
      await vi.advanceTimersByTimeAsync(10_000);
      expect(checks).toBe(1);
      change.ok();
      await change.done;
      await vi.advanceTimersByTimeAsync(10_000);
      await waiting;
      expect(checks).toBe(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("the lock's check answered 401 while a sign-in was out is kept: once the sign-in fails, it goes again", async () => {
    let answer!: (c: Confirmation) => void;
    const answers: Confirmation[] = [];
    session.setConfirmer(() => {
      checks++;
      return answers.length ? Promise.resolve(answers.shift()!) : new Promise<Confirmation>((resolve) => (answer = resolve));
    });
    const before = locked();
    noteSessionView(B, before);
    await vi.waitFor(() => expect(checks).toBe(1));
    // A sign-in goes out; the check's 401 comes while it is out: unclear.
    const signIn = renewal();
    answers.push({ view: B });
    answer({ ended: "session_expired" });
    await ticks(5);
    expect(session.get()).toBe("expired");
    signIn.fail();
    await signIn.done;
    await idle();
    expect(checks).toBe(2);
    expect(session.get()).toBe("ok");
  });

  it("the lock's check whose owner detaches before it is answered goes again with the owner now current", async () => {
    session.setConfirmer(() => (checks++, Promise.resolve({ view: B })));
    let answerNewer!: (c: Confirmation) => void;
    const detachNewer = session.setConfirmer(() => new Promise<Confirmation>((resolve) => (answerNewer = resolve)));
    const before = locked();
    const sent = checks;
    noteSessionView(B, before);
    await vi.waitFor(() => expect(answerNewer).toBeDefined());
    detachNewer();
    answerNewer({ ended: "session_expired" });
    await idle();
    expect(checks).toBe(sent + 1);
    expect(session.get()).toBe("ok");
  });

  it("…but not once a fresh read already freed the page", async () => {
    session.setConfirmer(() => (checks++, Promise.resolve({ view: B })));
    let answerNewer!: (c: Confirmation) => void;
    const detachNewer = session.setConfirmer(() => new Promise<Confirmation>((resolve) => (answerNewer = resolve)));
    const before = locked();
    const sent = checks;
    noteSessionView(B, before);
    await vi.waitFor(() => expect(answerNewer).toBeDefined());
    noteSessionView(B, session.mark());
    expect(session.get()).toBe("ok");
    detachNewer();
    await idle();
    expect(checks).toBe(sent);
  });
});

describe("a sign-out's Try again after a cookie change made here", () => {
  it("can't be tied to a session when sent before the first view since the change: retired, whichever session that view shows", async () => {
    for (const shows of [A, B]) {
      session.reset();
      noteSessionView(A, session.mark());
      await session.changeCookie(() => Promise.resolve());
      const deleteSent = session.mark();
      noteSessionView(shows, session.mark());
      expect(session.isCurrent(deleteSent)).toBe(false);
    }
  });

  it("is tied once a view since the change came before it, and retired by another tab's replacement after", async () => {
    noteSessionView(A, session.mark());
    await session.changeCookie(() => Promise.resolve());
    noteSessionView(B, session.mark());
    const deleteSent = session.mark();
    expect(session.isCurrent(deleteSent)).toBe(true);
    noteSessionView({ ...B, created_at: "2026-11-24T04:00:00.000000Z" }, session.mark());
    expect(session.isCurrent(deleteSent)).toBe(false);
  });
});

describe("deadlines", () => {
  it("a whole answer that doesn't come in time is the deadline's error; a late one is ignored", async () => {
    vi.useFakeTimers();
    try {
      let late!: (v: string) => void;
      let aborted = false;
      const waited = withDeadline(new Promise<string>((resolve) => (late = resolve)), 1000, () => new Error("too late"), () => (aborted = true));
      const caught = waited.catch((e: unknown) => (e instanceof Error ? e.message : String(e)));
      await vi.advanceTimersByTimeAsync(1000);
      await expect(caught).resolves.toBe("too late");
      expect(aborted).toBe(true);
      late("answer");
      await expect(caught).resolves.toBe("too late");
      await expect(withDeadline(Promise.resolve("in time"), 1000, () => new Error("x"))).resolves.toBe("in time");
    } finally {
      vi.useRealTimers();
    }
  });

  it("a cookie change whose outcome is unknown releases the queue, sets aside what was known and asks core", async () => {
    noteSessionView(A, session.mark());
    const before = session.mark();
    const unknown = session.changeCookie(() => Promise.reject(new OutcomeUnknown("no answer in time")));
    const next = session.changeCookie(() => {
      expect(session.view()).toBeNull();
      expect(session.isCurrent(before)).toBe(false);
      return Promise.resolve("sent");
    });
    await expect(unknown).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect(next).resolves.toBe("sent");
    expect(session.isCurrent(before)).toBe(false);
    await idle();
    expect(checks).toBeGreaterThanOrEqual(1);
  });
});
