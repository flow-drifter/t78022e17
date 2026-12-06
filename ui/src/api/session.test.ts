// #131: the page's sign-in state when a sign-in or a password change made here replaces this
// browser's session cookie while other requests are out (api/session.ts). The page's state only:
// core's cookie handling (a `session_expired` sets no cookie) is core's tests/sessions.rs.
import { describe, expect, it } from "vitest";
import { noteUnauthenticated, session } from "./session";

/** A renewal the test settles: `ok()` as core's 204 with the new cookie, `fail()` as a refusal. */
function renewal() {
  let ok!: () => void;
  let fail!: () => void;
  const answered = new Promise<void>((resolve, reject) => {
    ok = resolve;
    fail = () => reject(new Error("refused"));
  });
  const done = session.renew(() => answered).catch(() => undefined);
  return { ok, fail, done };
}

describe("the page's session across a renewal", () => {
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
    const answered = session.renew(() => {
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
});
