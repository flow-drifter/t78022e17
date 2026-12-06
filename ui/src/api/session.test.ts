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
  await session.settled();
  for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0));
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
