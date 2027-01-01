// Writes to one profile take turns (api.md §7: core has no version check). The profile's form and
// a trial's Enforce both save with the profile they were made from as `base`; this is what keeps
// one from undoing the other when both are under way.
import { describe, expect, it, vi } from "vitest";
import { QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import { StaleEntity, useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries";
import type { ProfileDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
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
  it.each(["PUT", "DELETE"])("refreshes trial bundle ownership after profile %s", async (method) => {
    const c = core(undefined, [
      {
        method: "GET",
        path: "/bundles",
        body: () => {
          const profile = c.profile("kids") as ProfileDef | undefined;
          const owner = profile?.trial_bundles?.includes("block-new") ? "kids" : null;
          return { items: [{ id: "block-new", trial_profile: owner }], next_cursor: null };
        },
      },
    ]);
    const qc = makeQueryClient({ retry: false });
    const { result } = renderHook(
      () => ({ bundles: useEntities("bundles"), save: useSaveEntity("profiles"), remove: useDeleteEntity("profiles") }),
      { wrapper: ({ children }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider> },
    );
    await waitFor(() => expect(result.current.bundles.data?.[0]?.trial_profile).toBe("kids"), T);
    await act(async () => {
      if (method === "DELETE") await result.current.remove.mutateAsync("kids");
      else await result.current.save.mutateAsync({ id: "kids", body: { ...c.profile("kids"), trial_bundles: [] } });
    });
    await waitFor(() => expect(result.current.bundles.data?.[0]?.trial_profile).toBeNull(), T);
  });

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
      enforce = result.current.mutateAsync({ id: "kids", body: { ...base, trial_bundles: [], block: [...(base.block ?? []), "block-new"] }, base }).catch((e: unknown) => e);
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
