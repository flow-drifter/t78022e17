// #131: the page's sign-in state when a sign-in, a password change or a sign-out made here, or
// another tab's, changes this browser's session cookie while other requests are out, and the order
// those changes are sent and applied in (api/session.ts). The page's state only: core's cookie
// handling (a `session_expired` sets no cookie) is core's tests/sessions.rs. Core's answer to the
// page's own check of its session (`confirm`, an idle-neutral `GET session`) is modelled by `core`.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { noteSessionView, noteUnauthenticated, session, SKIPPED, type Confirmation } from "./session";

const A = { user: "admin", provider: "local", created_at: "2026-11-24T01:00:00.000000Z", expires_at: "x", idle_timeout_s: 3600 };
const B = { ...A, created_at: "2026-11-24T02:30:00.000000Z" };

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
    // An answer that can't be read can't show the same session.
    noteSessionView(null, session.mark());
    expect(session.generation()).toBe(g + 3);
    // Nothing to compare with: no move.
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

describe("a page a 401 signed out", () => {
  it("is signed in again when a request sent after that 401 shows another session (another tab's replacement)", () => {
    noteSessionView(A, session.mark());
    noteUnauthenticated("session_expired", session.mark());
    expect(session.get()).toBe("expired");
    noteSessionView(B, session.mark());
    expect(session.get()).toBe("ok");
  });

  it("stays signed out when a request sent before the 401 arrived shows the same session (that 401 may be its end); a fresh one signs it in", () => {
    noteSessionView(A, session.mark());
    const refused = session.mark();
    const later = session.mark();
    noteUnauthenticated("session_expired", refused);
    noteSessionView({ ...A, expires_at: "y" }, later);
    expect(session.get()).toBe("expired");
    // Sent after the 401 arrived: the session lives, whatever the 401 said.
    noteSessionView({ ...A, expires_at: "z" }, session.mark());
    expect(session.get()).toBe("ok");
  });

  it("stays signed out when the request that shows another session was sent before the 401's", () => {
    noteSessionView(A, session.mark());
    const before = session.mark();
    noteUnauthenticated("session_expired", session.mark());
    noteSessionView(B, before);
    expect(session.get()).toBe("expired");
  });

  it("stays signed out when it signed out deliberately, or knew no session to compare with", () => {
    noteSessionView(A, session.mark());
    session.set("signed_out");
    noteSessionView(B, session.mark());
    expect(session.get()).toBe("signed_out");
    session.reset();
    const refused = session.mark();
    const later = session.mark();
    noteUnauthenticated("session_expired", refused);
    noteSessionView(B, later);
    expect(session.get()).toBe("expired");
    // A fresh read: the cookie the browser holds names a live session.
    noteSessionView(B, session.mark());
    expect(session.get()).toBe("ok");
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

describe("the newest 401 that signed the page out", () => {
  it("a second one, sent after a read that shows another session, keeps the page out whichever lands last", () => {
    // The read lands last.
    noteSessionView(A, session.mark());
    noteUnauthenticated("session_expired", session.mark());
    const read = session.mark();
    const second = session.mark();
    const sameAfter = session.mark();
    noteUnauthenticated("session_expired", second);
    noteSessionView(B, read);
    expect(session.get()).toBe("expired");
    // The delayed read identified the cookie already in use at the second 401; another read of
    // it, sent before that 401 arrived, keeps the page out.
    noteSessionView(B, sameAfter);
    expect(session.get()).toBe("expired");

    // The read lands first: the page is signed in again, then the second 401 signs it out again.
    session.reset();
    session.setConfirmer(() => Promise.resolve(core()));
    noteSessionView(A, session.mark());
    noteUnauthenticated("session_expired", session.mark());
    const read2 = session.mark();
    const second2 = session.mark();
    const sameB = session.mark();
    const otherC = session.mark();
    noteSessionView(B, read2);
    expect(session.get()).toBe("ok");
    noteUnauthenticated("session_expired", second2);
    expect(session.get()).toBe("expired");
    // It concerned B: B again (sent before it arrived) keeps the page out, another session signs it in.
    noteSessionView({ ...B, expires_at: "y" }, sameB);
    expect(session.get()).toBe("expired");
    noteSessionView({ ...B, created_at: "2026-11-24T04:00:00.000000Z" }, otherC);
    expect(session.get()).toBe("ok");
  });

  it.each([true, false])("uses the session view from before the 401 when the startup reply arrives first: %s", (startupFirst) => {
    const startup = session.mark();
    const refused = session.mark();
    const latest = session.mark();
    noteUnauthenticated("session_expired", refused);
    if (startupFirst) {
      noteSessionView(A, startup);
      noteSessionView(B, latest);
    } else {
      noteSessionView(B, latest);
      expect(session.get()).toBe("expired");
      expect(noteSessionView(A, startup)).toBe(false);
    }
    expect(session.view()).toEqual(B);
    expect(session.get()).toBe("ok");
  });

  it("keeps the newest evidence about the session that got the 401", () => {
    const oldest = session.mark();
    noteSessionView(B, session.mark());
    const refused = session.mark();
    const later = session.mark();
    noteUnauthenticated("session_expired", refused);
    noteSessionView(B, later);
    expect(noteSessionView(A, oldest)).toBe(false);
    expect(session.view()).toEqual(B);
    expect(session.get()).toBe("expired");
  });

  it("a late view from before a cookie change made here neither replaces the view held nor tells which session the 401 concerned", async () => {
    noteSessionView(A, session.mark());
    const beforeChange = session.mark();
    noteUnauthenticated("session_expired", session.mark());
    expect(session.get()).toBe("expired");
    await session.changeCookie(() => Promise.resolve());
    expect(noteSessionView(B, beforeChange)).toBe(false);
    expect(session.view()).toBeNull();
    expect(session.get()).toBe("expired");
    // A read sent after the change shows the new cookie works: that, not the late view, signs it in.
    noteSessionView(A, session.mark());
    expect(session.get()).toBe("ok");
  });

  it("a late view of the same session as a later one keeps the page out", () => {
    const startup = session.mark();
    const refused = session.mark();
    const later = session.mark();
    noteUnauthenticated("session_expired", refused);
    noteSessionView(B, later);
    expect(noteSessionView(B, startup)).toBe(false);
    expect(session.get()).toBe("expired");
  });

  describe("a check sent before the 401 and a read sent after it, replying in either order", () => {
    /** A held, then a check (p), the 401 (i) and a read (r), sent in that order; the 401 replies first. */
    function sent() {
      noteSessionView(A, session.mark());
      const p = session.mark();
      const i = session.mark();
      const r = session.mark();
      noteUnauthenticated("session_expired", i);
      expect(session.get()).toBe("expired");
      return { p, r };
    }

    it.each([
      ["the check first", "p"],
      ["the read first", "r"],
    ])("both show B, so the 401 concerned B: the page stays out (%s)", (_, first) => {
      const { p, r } = sent();
      if (first === "p") {
        noteSessionView(B, p);
        noteSessionView(B, r);
      } else {
        noteSessionView(B, r);
        noteSessionView(B, p);
      }
      expect(session.get()).toBe("expired");
      expect(session.view()).toEqual(B);
    });

    it.each([
      ["the check first", "p"],
      ["the read first", "r"],
    ])("the check shows C, the read B: B replaced the session the 401 concerned (%s)", (_, first) => {
      const C = { ...A, created_at: "2026-11-24T03:00:00.000000Z" };
      const { p, r } = sent();
      if (first === "p") {
        noteSessionView(C, p);
        noteSessionView(B, r);
      } else {
        noteSessionView(B, r);
        noteSessionView(C, p);
      }
      expect(session.get()).toBe("ok");
      expect(session.view()).toEqual(B);
    });

    it("a sign-out made in between stays one", () => {
      const { p, r } = sent();
      noteSessionView(B, r);
      expect(session.get()).toBe("ok");
      session.set("signed_out");
      noteSessionView(B, p);
      expect(session.get()).toBe("signed_out");
    });

    it("a cookie change made here in between makes the check's reply moot", async () => {
      const { p, r } = sent();
      noteSessionView(B, r);
      await session.changeCookie(() => Promise.resolve());
      expect(noteSessionView(B, p)).toBe(false);
      expect(session.get()).toBe("ok");
    });

    it("a successful read sent after receipt of the 401 settles the replacement", () => {
      noteSessionView(A, session.mark());
      const earlier = session.mark();
      const refused = session.mark();
      const concurrent = session.mark();
      noteUnauthenticated("session_expired", refused);
      noteSessionView(B, concurrent);
      noteSessionView(B, session.mark());
      noteSessionView(B, earlier);
      expect(session.get()).toBe("ok");
    });

    it.each([
      ["shows the same session: the page stays out, never having opened", B, "expired"],
      ["shows another session: the page opens", { ...A, created_at: "2026-11-24T03:00:00.000000Z" }, "ok"],
      ["gets no answer: the page opens", null, "ok"],
    ])("an earlier read still out holds back the release until it settles; it %s", (_, shows, final) => {
      noteSessionView(A, session.mark());
      const p = session.mark();
      const done = session.trackRead(p);
      const i = session.mark();
      const r = session.mark();
      noteUnauthenticated("session_expired", i);
      noteSessionView(B, r);
      expect(session.get()).toBe("expired");
      if (shows) noteSessionView(shows, p);
      done();
      expect(session.get()).toBe(final);
      expect(session.pendingWaits().reads).toBe(0);
    });

    it("a read sent after the 401 arrived releases it at once, an earlier read still out or not", () => {
      noteSessionView(A, session.mark());
      const p = session.mark();
      const done = session.trackRead(p);
      noteUnauthenticated("session_expired", session.mark());
      noteSessionView(B, session.mark());
      expect(session.get()).toBe("ok");
      noteSessionView(B, p);
      done();
      expect(session.get()).toBe("ok");
    });

    it("leaves no read out after a retirement, a sign-in, a cookie change or a reset", async () => {
      let answer!: (c: Confirmation) => void;
      session.setConfirmer(() => new Promise<Confirmation>((resolve) => (answer = resolve)));
      const check = session.confirm();
      await vi.waitFor(() => expect(answer).toBeDefined());
      expect(session.pendingWaits().reads).toBe(1);
      session.setConfirmer(null);
      await check;
      expect(session.pendingWaits().reads).toBe(0);

      const ordinary = session.trackRead(session.mark());
      session.set("ok");
      await session.changeCookie(() => Promise.resolve());
      ordinary();
      expect(session.pendingWaits().reads).toBe(0);

      session.trackRead(session.mark());
      session.reset();
      expect(session.pendingWaits().reads).toBe(0);
    });

    it.each([
      ["the earlier check, then the fresh read", "check"],
      ["the fresh read, then the earlier check", "fresh"],
    ])("a fresh read showing B signs the page in, the earlier check showing B or not: %s", (_, first) => {
      // A held; a check (passive, out), the 401's request and a read sent; the 401 arrives, then
      // the read (B), held back while the check is out; then a read sent after the 401 arrived.
      noteSessionView(A, session.mark());
      const p = session.mark();
      const checkDone = session.trackRead(p);
      const i = session.mark();
      const r = session.mark();
      noteUnauthenticated("session_expired", i);
      noteSessionView(B, r);
      expect(session.get()).toBe("expired");
      const fresh = session.mark();
      if (first === "check") {
        noteSessionView(B, p);
        checkDone();
        expect(session.get()).toBe("expired");
        noteSessionView(B, fresh);
      } else {
        noteSessionView(B, fresh);
        expect(session.get()).toBe("ok");
        noteSessionView(B, p);
        checkDone();
      }
      expect(session.get()).toBe("ok");
      expect(session.view()).toEqual(B);
    });

    it("a fresh read that gets no answer, or a newer decisive 401, leaves the page out", () => {
      noteSessionView(A, session.mark());
      const p = session.mark();
      const checkDone = session.trackRead(p);
      const i = session.mark();
      const r = session.mark();
      noteUnauthenticated("session_expired", i);
      noteSessionView(B, r);
      const freshDone = session.trackRead(session.mark());
      freshDone();
      expect(session.get()).toBe("expired");
      noteSessionView(B, p);
      checkDone();
      // A newer 401, sent after a fresh read went out, arrives before it: that read isn't fresh for it.
      const fresh = session.mark();
      noteUnauthenticated("session_expired", session.mark());
      noteSessionView(B, fresh);
      expect(session.get()).toBe("expired");
    });

    it("a later read alone never restores the lock a replacement released", () => {
      const { r } = sent();
      noteSessionView(B, r);
      expect(session.get()).toBe("ok");
      noteSessionView(A, session.mark());
      expect(session.get()).toBe("ok");
    });
  });

  it("an older one doesn't move what a later read must come after", () => {
    noteSessionView(A, session.mark());
    const older = session.mark();
    noteUnauthenticated("session_expired", session.mark());
    noteUnauthenticated("session_expired", older);
    noteSessionView(B, session.mark());
    expect(session.get()).toBe("ok");
  });

  it("a sign-out made here gets no lock from a 401 after it, and no read undoes it", () => {
    noteSessionView(A, session.mark());
    session.set("signed_out");
    noteUnauthenticated("unauthenticated", session.mark());
    noteSessionView(B, session.mark());
    expect(session.get()).toBe("signed_out");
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
      expect(session.pendingWaits()).toEqual({ retire: 1, settled: 1, reads: 0 });
      change.ok();
      await change.done;
      await c;
      expect(session.pendingWaits()).toEqual({ retire: 0, settled: 0, reads: 0 });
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
