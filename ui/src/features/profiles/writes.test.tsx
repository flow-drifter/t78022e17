// Writes to one profile take turns (api.md §7: core has no version check). The profile's form and
// a trial's Enforce both save with the profile they were made from as `base`; this is what keeps
// one from undoing the other when both are under way.
import { describe, expect, it, vi } from "vitest";
import { QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import { StaleEntity, useSaveEntity } from "@/api/queries";
import type { ProfileDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { enforceTrial } from "./model";
import { T, core, puts } from "./testing";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Holds the first request `match` takes until `release()`; the rest go through. */
function holdFirst(fetchMock: (req: Request) => Promise<Response>, match: (req: Request) => boolean) {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  let held = false;
  vi.stubGlobal("fetch", async (req: Request) => {
    if (!held && match(req)) {
      held = true;
      await gate;
    }
    return fetchMock(req);
  });
  return { release: () => release(), held: () => held };
}

describe("writes to one profile", () => {
  it("runs Enforce after a form save still in flight, and refuses it rather than undo the save", async () => {
    const c = core();
    const hold = holdFirst(c.fetchMock, (req) => req.method === "PUT" && new URL(req.url).pathname.endsWith("/profiles/kids"));
    const queryClient = makeQueryClient({ retry: false });
    const { result } = renderHook(() => useSaveEntity("profiles"), { wrapper: ({ children }) => <QueryClientProvider client={queryClient}>{children}</QueryClientProvider> });
    // What a read of it answers: the profile as it runs (#71).
    const base = c.profile("kids") as ProfileDef;
    let rename!: Promise<unknown>;
    let enforce!: Promise<unknown>;
    act(() => {
      rename = result.current.mutateAsync({ id: "kids", body: { ...base, name: "Kids renamed" }, base });
    });
    await waitFor(() => expect(hold.held()).toBe(true), T);
    act(() => {
      enforce = result.current.mutateAsync({ id: "kids", body: enforceTrial(base, "block-new")!, base }).catch((e: unknown) => e);
    });
    // Enforce waits its turn: it reads the profile only after the save's PUT has landed.
    await sleep(150);
    expect(c.calls.filter((x) => x.method === "GET" && x.path === "/profiles/kids")).toHaveLength(1);
    expect(c.profile("kids")).toMatchObject({ name: "Kids", trial_bundles: ["block-new"] });
    await act(async () => {
      hold.release();
      await rename;
    });
    // The profile is no longer the one Enforce was made from: nothing is sent, and it says so.
    expect(await enforce).toBeInstanceOf(StaleEntity);
    expect(puts(c.calls)).toHaveLength(1);
    expect(c.profile("kids")).toMatchObject({ name: "Kids renamed", block: ["block-common"], trial_bundles: ["block-new"] });
  });
});
