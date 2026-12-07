// Writes to one profile take turns (api.md §7: core has no version check). The profile's form and
// a trial's Enforce both save with the profile they were made from as `base`; this is what keeps
// one from undoing the other when both are under way.
import { afterEach, describe, expect, it, vi } from "vitest";
import { QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { StaleEntity, useSaveEntity } from "@/api/queries";
import type { ProfileDef } from "@/api/types";
import { clearFollows, reserveFollow, startFollow, useFollow } from "@/features/rollout/follow";
import { makeQueryClient } from "@/lib/query-client";
import { reply } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { enforceTrial } from "./model";
import { T, core, puts } from "./testing";

afterEach(() => clearFollows());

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

  it("keeps a newer writer's follow on profile:kids when an in-flight profile-form save fails or finishes late", async () => {
    const user = userEvent.setup();
    const c = core(undefined, [
      { method: "PUT", path: "/profiles/kids", refuses: true, body: () => reply(503, { error: { code: "unavailable", message: "core is busy" } }) },
    ]);
    const hold = holdFirst(c.fetchMock, (req) => req.method === "PUT" && new URL(req.url).pathname.endsWith("/profiles/kids"));
    try {
      renderApp("/profiles/kids?tab=settings");
      const nameInput = await screen.findByLabelText("Name", undefined, T);
      await user.clear(nameInput);
      await user.type(nameInput, "Kids edited");
      await user.click(screen.getByRole("button", { name: "Save profile" }));
      await waitFor(() => expect(hold.held()).toBe(true), T);

      // While the profile-form save is in flight, a newer writer takes over `profile:kids`.
      act(() => {
        startFollow("profile:kids", { what: "block-new enforced" });
      });

      // The older profile-form save now fails; its scoped endFollow(key, followId) must leave the newer follow intact.
      await act(async () => hold.release());
      expect(await screen.findByText(/core is busy/, undefined, T)).toBeInTheDocument();
      expect(renderHook(() => useFollow("profile:kids")).result.current).toMatchObject({ what: "block-new enforced" });
    } finally {
      vi.stubGlobal("fetch", c.fetchMock);
    }
  });

  it("reserves profile follow ownership on action start so a late-succeeding profile-form or trial write cannot replace a newer follow", async () => {
    const user = userEvent.setup();
    // Case 1: profile-form starts, a newer writer takes ownership while PUT is in flight, then profile-form succeeds late.
    const c1 = core();
    const hold1 = holdFirst(c1.fetchMock, (req) => req.method === "PUT" && new URL(req.url).pathname.endsWith("/profiles/kids"));
    try {
      const view1 = renderApp("/profiles/kids?tab=settings");
      const nameInput = await screen.findByLabelText("Name", undefined, T);
      await user.clear(nameInput);
      await user.type(nameInput, "Kids renamed late");
      await user.click(screen.getByRole("button", { name: "Save profile" }));
      await waitFor(() => expect(hold1.held()).toBe(true), T);

      act(() => {
        startFollow("profile:kids", { what: "block-new enforced" });
      });

      await act(async () => hold1.release());
      // Wait for the client-side profile save to finish (heading updates and Save profile exits busy state) before asserting ownership.
      await waitFor(() => expect(screen.getByRole("heading", { name: "Kids renamed late", level: 1 })).toBeInTheDocument(), T);
      await waitFor(() => expect(screen.getByRole("button", { name: "Save profile" })).toBeEnabled(), T);
      expect(screen.queryByText(/Saving/)).toBeNull();
      // Late-succeeding profile-form save must NOT overwrite the newer trial follow.
      expect(renderHook(() => useFollow("profile:kids")).result.current).toMatchObject({ what: "block-new enforced" });
      view1.unmount();
    } finally {
      vi.stubGlobal("fetch", c1.fetchMock);
    }

    clearFollows();

    // Case 2: trial Enforce starts (reserves ownership), a newer writer reserves/starts while Enforce PUT is in flight, then Enforce succeeds late.
    const c2 = core();
    const hold2 = holdFirst(c2.fetchMock, (req) => req.method === "PUT" && new URL(req.url).pathname.endsWith("/profiles/kids"));
    try {
      renderApp("/profiles/kids/trials/block-new");
      await user.click(await screen.findByRole("button", { name: "Enforce…" }, T));
      const dialog = await screen.findByRole("alertdialog", undefined, T);
      await user.click(within(dialog).getByRole("button", { name: "Enforce for the whole profile" }));
      await waitFor(() => expect(hold2.held()).toBe(true), T);

      let newerId = 0;
      act(() => {
        newerId = reserveFollow("profile:kids");
        startFollow("profile:kids", { what: "Profile saved" }, newerId);
      });

      await act(async () => hold2.release());
      // Wait for the client-side trial Enforce action to finish before asserting newer follow still owns the key.
      expect(await screen.findByText("block-new now blocks for this profile", undefined, T)).toBeInTheDocument();
      // Late-succeeding trial Enforce must NOT replace the newer profile-form follow.
      expect(renderHook(() => useFollow("profile:kids")).result.current).toMatchObject({ id: newerId, what: "Profile saved" });
    } finally {
      vi.stubGlobal("fetch", c2.fetchMock);
    }
  });
});
