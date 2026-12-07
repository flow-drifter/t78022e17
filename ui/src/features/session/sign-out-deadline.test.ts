// #131: a sign-out waits for core's whole answer only so long: a body that stalls after the headers
// counts, and a late answer claims nothing (features/session/sign-in.tsx `signOutConfirmed`).
import { afterEach, describe, expect, it, vi } from "vitest";
import { signOutConfirmed, signOutDeadline } from "./sign-in";

/** A response whose headers arrived and whose body never ends. */
const stalledBody = (status: number) =>
  new Response(new ReadableStream<Uint8Array>({ start: () => undefined }), { status, headers: { "content-type": "application/json" } });

describe("signOutConfirmed's deadline", () => {
  const before = signOutDeadline.timeoutMs;
  afterEach(() => {
    signOutDeadline.timeoutMs = before;
    vi.unstubAllGlobals();
  });

  it.each([
    ["an error whose body stalls", 503],
    ["a success other than 204 whose body stalls", 200],
  ])("%s: unconfirmed at the deadline", async (_, status) => {
    signOutDeadline.timeoutMs = 100;
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(stalledBody(status))));
    await expect(signOutConfirmed()).rejects.toThrow("did not answer the sign-out in time");
  });

  it("headers that never come: unconfirmed at the deadline; core's 204 in time confirms", async () => {
    signOutDeadline.timeoutMs = 100;
    vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>(() => undefined)));
    await expect(signOutConfirmed("c2Vzc2lvbi1BLWlkLTAwMQ")).rejects.toThrow("did not answer the sign-out in time");
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(new Response(null, { status: 204 }))));
    await expect(signOutConfirmed("c2Vzc2lvbi1BLWlkLTAwMQ")).resolves.toBeUndefined();
  });
});
