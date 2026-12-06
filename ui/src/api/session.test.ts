// #131: the page's sign-in state when a sign-in, a password change or a sign-out made here changes
// this browser's session cookie while other requests are out, and the order those changes are
// sent and applied in (api/session.ts). The page's state only:
// core's cookie handling (a `session_expired` sets no cookie) is core's tests/sessions.rs.
import { describe, expect, it, vi } from "vitest";
import { noteSessionView, noteUnauthenticated, session, SKIPPED } from "./session";

/** A renewal the test settles: `ok()` as core's 204 with the new cookie, `fail()` as a refusal. */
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

describe("the page's session across a renewal", () => {
  it("applies a current 401 when a queued cookie change fails after an earlier change succeeded", async () => {
    const first = renewal();
    const second = renewal();
    noteUnauthenticated("session_expired", session.mark());
    first.ok();
    await first.done;
    noteUnauthenticated("unauthenticated", session.mark());
    second.fail();
    await second.done;
    expect(session.get()).toBe("signed_out");
  });

  it("a 401 for the cookie a renewal replaced leaves the page signed in", async () => {
    const before = session.mark();
    const r = renewal();
    r.ok();
    await r.done;
    // A read sent before the password change, answered after it: about the ended cookie.
    noteUnauthenticated("session_expired", before);
    expect(session.get()).toBe("ok");
    // One sent with the new cookie speaks for the page.
    noteUnauthenticated("session_expired", session.mark());
    expect(session.get()).toBe("expired");
  });

  it("a 401 that arrives while a renewal is out waits for it: kept when it fails, dropped when it succeeds", async () => {
    let r = renewal();
    noteUnauthenticated("session_expired", session.mark());
    expect(session.get()).toBe("ok");
    r.ok();
    await r.done;
    expect(session.get()).toBe("ok");

    r = renewal();
    noteUnauthenticated("unauthenticated", session.mark());
    noteUnauthenticated("session_expired", session.mark());
    noteUnauthenticated("unauthenticated", session.mark());
    r.fail();
    await r.done;
    // The renewal changed nothing: the strongest answer held applies.
    expect(session.get()).toBe("expired");
  });

  it("the renewal's own 401 (its session had ended) signs the page out once it settles", async () => {
    const answered = session.changeCookie(() => {
      noteUnauthenticated("session_expired", session.mark());
      expect(session.get()).toBe("ok");
      return Promise.reject(new Error("401"));
    });
    await expect(answered).rejects.toThrow("401");
    expect(session.get()).toBe("expired");
  });

  it("settled() waits for every renewal out, and resolves at once without one", async () => {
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

  it("codes that are not about the session change nothing", () => {
    noteUnauthenticated("invalid_credentials", session.mark());
    expect(session.get()).toBe("ok");
  });

  it("cookie changes are sent one at a time in the order asked, each applied before the next is sent", async () => {
    const log: string[] = [];
    const held: Record<string, () => void> = {};
    const step = (name: string) => () => {
      log.push(`send ${name}`);
      return new Promise<string>((resolve) => (held[name] = () => resolve(name)));
    };
    // A password change is out; a sign-out is asked meanwhile.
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

  it("a change that fails is not applied, and the one queued after it is still sent", async () => {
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
    noteUnauthenticated("session_expired", before);
    expect(session.get()).toBe("signed_out");
  });

  it("a change whose condition no longer holds at its turn is skipped: nothing sent, the cookie's epoch and held answers untouched", async () => {
    const before = session.mark();
    const generation = session.generation();
    let sent = false;
    const skipped = session.changeCookie(
      () => ((sent = true), Promise.resolve("sent")),
      () => session.set("signed_out"),
      () => false,
    );
    noteUnauthenticated("session_expired", session.mark());
    await expect(skipped).resolves.toBe(SKIPPED);
    expect(sent).toBe(false);
    expect(session.mark().epoch).toBe(before.epoch);
    // The answer held while it waited speaks for the cookie the browser still holds: the page
    // signs out, which alone moves the generation on.
    expect(session.get()).toBe("expired");
    expect(session.generation()).toBe(generation + 1);
  });

  it("core telling of another session moves the generation on; the same one, or none, doesn't", () => {
    const view = { user: "admin", provider: "local", created_at: "2026-11-24T01:00:00.000000Z", expires_at: "x", idle_timeout_s: 3600 };
    noteSessionView(view);
    const g = session.generation();
    // The same account, provider and start: the same session, as far as the page can tell.
    noteSessionView({ ...view, expires_at: "y" });
    expect(session.generation()).toBe(g);
    // Another tab's password change: a session that began later.
    noteSessionView({ ...view, created_at: "2026-11-24T01:00:00.000001Z" });
    expect(session.generation()).toBe(g + 1);
    noteSessionView({ ...view, created_at: "2026-11-24T01:00:00.000001Z", user: "someone" });
    expect(session.generation()).toBe(g + 2);
    // An answer that can't be read can't show the same session.
    noteSessionView(null);
    expect(session.generation()).toBe(g + 3);
    // Nothing to compare with: no move.
    noteSessionView(view);
    expect(session.generation()).toBe(g + 3);
  });

  const A = { user: "admin", provider: "local", created_at: "2026-11-24T01:00:00.000000Z", expires_at: "x", idle_timeout_s: 3600 };
  const B = { ...A, created_at: "2026-11-24T02:30:00.000000Z" };

  it("a replacement core shows sets aside what requests sent with the cookie before say, 401s and views, once", () => {
    const sentWithA = session.mark();
    expect(noteSessionView(A, session.mark())).toBe(true);
    const g = session.generation();
    const probe = session.mark();
    // The socket's check, sent after, tells of B: another tab replaced the cookie.
    expect(noteSessionView(B, probe)).toBe(true);
    expect(session.generation()).toBe(g + 1);
    expect(session.view()).toEqual(B);
    // A read sent with A answers late, with a 401 or with A: older news, nothing changes.
    noteUnauthenticated("session_expired", sentWithA);
    expect(session.get()).toBe("ok");
    expect(noteSessionView(A, sentWithA)).toBe(false);
    expect(session.generation()).toBe(g + 1);
    expect(session.view()).toEqual(B);
    // What is sent now speaks for B.
    expect(noteSessionView(B, session.mark())).toBe(true);
    expect(session.generation()).toBe(g + 1);
    noteUnauthenticated("session_expired", session.mark());
    expect(session.get()).toBe("expired");
  });

  it("an answer to a request sent before the one whose view the page holds is older news, a 401 included", () => {
    const early = session.mark();
    const later = session.mark();
    expect(noteSessionView(B, later)).toBe(true);
    const g = session.generation();
    // No view of this cookie was known before B: an earlier request's A is no replacement.
    expect(noteSessionView(A, early)).toBe(false);
    expect(session.generation()).toBe(g);
    noteUnauthenticated("session_expired", early);
    expect(session.get()).toBe("ok");
  });

  it("the first view after a cookie change made here is what the new cookie holds, not a replacement", async () => {
    expect(noteSessionView(A, session.mark())).toBe(true);
    await session.changeCookie(() => Promise.resolve());
    const g = session.generation();
    expect(session.view()).toBeNull();
    expect(noteSessionView(B, session.mark())).toBe(true);
    expect(session.generation()).toBe(g);
  });
});

