// #131: the page's sign-in state when a sign-in, a password change or a sign-out made here changes
// this browser's session cookie while other requests are out, and the order those changes are
// sent and applied in (api/session.ts). The page's state only:
// core's cookie handling (a `session_expired` sets no cookie) is core's tests/sessions.rs.
import { describe, expect, it, vi } from "vitest";
import { noteUnauthenticated, session } from "./session";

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
});
