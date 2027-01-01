import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { createEntity, updateEntity } from "@/api/entities";
import { session } from "@/api/session";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveProvider, useLiveSession } from "./provider";
import { SubdomainsReviewDialog } from "./subdomains-review";

const review = {
  total: 1,
  accept: "a1",
  feeds: [
    {
      feed: "wide",
      places: [
        { role: "allow", bundle: "passes" },
        { role: "lookup_exclusion", bundle: "passes", provider: "lp", profile: "kids" },
      ],
      options: ["domains_as", "all_as_dns", "important_all_as_dns"],
      names: { names: 1200, suffixes: 0, samples: ["example.com"], suffix_samples: [] },
      all_rules: { names: 2, important: 1, samples: ["ads.example"], important_samples: ["cdn.example"], important_exceptions: 1, important_exception_samples: ["shared.example"] },
    },
  ],
};

function SignedIn() {
  return useLiveSession().signedIn ? <p>signed in</p> : null;
}

/** Core, which accepts a save that names `opens`: what it lets through by then. It has the entity at `revision`. */
async function core(opens: { now: typeof review; revision?: string } = { now: review }) {
  const answer = (c: Call) => {
    const base = c.query.get("base_revision");
    if (base !== null && base !== opens.revision) return reply(409, { error: { code: "intent_changed", message: "changed" } });
    return c.query.get("accept_subdomains") === opens.now.accept
      ? { revision: 2, warnings: [], effects: [] }
      : reply(409, { error: { code: "subdomains_review", message: "review", details: opens.now } });
  };
  const api = mockApi([
    { method: "PUT", path: "/bundles/passes", body: answer },
    { method: "POST", path: "/bundles", body: answer },
    { path: "/feeds", body: { items: [{ id: "wide", name: "Wide list" }] } },
    { path: "/bundles", body: { items: [{ id: "passes", name: "Passes" }] } },
    { path: "/lookup-providers", body: { items: [{ id: "lp", name: "Reputation" }] } },
    { path: "/profiles", body: { items: [{ id: "kids", name: "Kids" }] } },
  ]);
  render(
    <LiveProvider queryClient={makeQueryClient({ retry: false })}>
      <SubdomainsReviewDialog />
      <SignedIn />
    </LiveProvider>,
  );
  await screen.findByText("signed in");
  return () => api.calls.filter((c) => c.method !== "GET").map((c) => [c.method, c.query.get("accept_subdomains"), c.body]);
}

describe("the review of the subdomains a save lets through", () => {
  const body = { id: "passes", name: "Passes" };

  it("names the feeds and places, and sends the same save again once accepted", async () => {
    const sent = await core();
    let saved: Promise<unknown> = Promise.resolve();
    act(() => void (saved = updateEntity("bundles", "passes", body)));
    expect(await screen.findByText("Let subdomains through?")).toBeVisible();
    expect(await screen.findByText("Wide list")).toBeVisible();
    expect(await screen.findByText("Not looked up by Reputation for profile Kids (excludes bundle Passes)")).toBeVisible();
    expect(screen.getByText(/1,200 names, such as example\.com/)).toBeVisible();
    expect(screen.getByText("2 $all, $document and $popup rules, such as ads.example with anything.ads.example")).toBeVisible();
    expect(screen.getByText("2 $all, $document and $popup rules with $important, such as cdn.example with anything.cdn.example")).toBeVisible();
    expect(screen.getByText(/leave \$all, \$document and \$popup rules to browsers/)).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Accept and save" }));
    await expect(saved).resolves.toMatchObject({ revision: 2 });
    expect(sent()).toEqual([["PUT", null, body], ["PUT", "a1", body]]);
    await waitFor(() => expect(screen.queryByText("Let subdomains through?")).toBeNull());
  });

  it("sends the accepted save on the same read, which Core refuses if the entity changed meanwhile", async () => {
    const state = { now: review, revision: "r1" };
    const sent = await core(state);
    let saved: Promise<unknown> = Promise.resolve();
    act(() => {
      saved = updateEntity("bundles", "passes", body, { base_revision: "r1" });
      saved.catch(() => undefined);
    });
    const accept = await screen.findByRole("button", { name: "Accept and save" });
    state.revision = "r2";
    fireEvent.click(accept);
    await expect(saved).rejects.toMatchObject({ code: "intent_changed" });
    expect(sent()).toEqual([["PUT", null, body], ["PUT", "a1", body]]);
  });

  it("saves nothing when it is cancelled", async () => {
    const sent = await core();
    let saved: Promise<unknown> = Promise.resolve();
    act(() => {
      saved = createEntity("bundles", body);
      saved.catch(() => undefined);
    });
    fireEvent.click(await screen.findByRole("button", { name: "Cancel" }));
    await expect(saved).rejects.toThrow("Not saved.");
    expect(sent()).toEqual([["POST", null, body]]);
  });

  it("asks again when the save lets through more by the time it is accepted", async () => {
    const opens = { now: review };
    const sent = await core(opens);
    let saved: Promise<unknown> = Promise.resolve();
    act(() => void (saved = updateEntity("bundles", "passes", body)));
    const accept = await screen.findByRole("button", { name: "Accept and save" });
    expect(screen.queryByText(/changed since you accepted it/)).toBeNull();
    const [first] = review.feeds;
    opens.now = { total: 2, accept: "b2", feeds: [first!, { ...first!, feed: "also" }] };
    fireEvent.click(accept);
    expect(await screen.findByText(/changed since you accepted it/)).toBeVisible();
    expect(screen.getByText("also")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Accept and save" }));
    await expect(saved).resolves.toMatchObject({ revision: 2 });
    expect(sent()).toEqual([["PUT", null, body], ["PUT", "a1", body], ["PUT", "b2", body]]);
  });

  it("closes as cancelled when the session ends", async () => {
    const sent = await core();
    let saved: Promise<unknown> = Promise.resolve();
    act(() => {
      saved = createEntity("bundles", body);
      saved.catch(() => undefined);
    });
    expect(await screen.findByText("Let subdomains through?")).toBeVisible();
    act(() => session.set("expired"));
    await expect(saved).rejects.toThrow("Not saved.");
    expect(screen.queryByText("Let subdomains through?")).toBeNull();
    expect(sent()).toEqual([["POST", null, body]]);
  });
});
