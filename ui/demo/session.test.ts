// The demo's session answers in the shape the UI accepts as a session view (api/session.ts
// `isSessionView`), with an id that lasts as long as its session and changes with the next one.
import { describe, expect, it } from "vitest";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import { isSessionView } from "../src/api/session";
import { handle } from "./api";
import { seed } from "./seed";

describe("the demo session", () => {
  it("answers GET and POST session with readable views whose id follows the session", () => {
    const state = seed({ ...wave5, ...core });
    const at = (now: number) => (method: string, body?: unknown) => handle(state, method, "/session", new URLSearchParams(), body, now);
    const t0 = state.startedAt + 1000;
    const first = at(t0)("GET").body;
    expect(isSessionView(first)).toBe(true);
    expect(at(t0 + 60_000)("GET").body).toEqual(first);
    const signedIn = at(t0 + 120_000)("POST", { user: "admin", password: "anything" }).body;
    expect(isSessionView(signedIn)).toBe(true);
    expect((signedIn as { id: string }).id).not.toBe((first as { id: string }).id);
    expect(at(t0 + 180_000)("GET").body).toEqual(signedIn);
    // Signing in again within the same millisecond is another session, with another id.
    const again = at(t0 + 180_000)("POST", { user: "admin", password: "anything" }).body;
    expect((again as { id: string }).id).not.toBe((signedIn as { id: string }).id);
    expect(at(t0 + 180_000)("GET").body).toEqual(again);
  });
});
