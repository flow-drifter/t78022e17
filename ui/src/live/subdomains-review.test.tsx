import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { QueryClientProvider } from "@tanstack/react-query";
import { createEntity, updateEntity } from "@/api/entities";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { SubdomainsReviewDialog } from "./subdomains-review";

const review = {
  total: 1,
  feeds: [
    {
      feed: "wide",
      places: [
        { role: "allow", bundle: "passes" },
        { role: "lookup_exclusion", bundle: "passes", provider: "lp", profile: "kids" },
      ],
      options: ["domains_as", "all_as_dns", "important_all_as_dns"],
      names: { names: 1200, suffixes: 0, samples: ["example.com"], suffix_samples: [] },
      all_rules: { names: 2, important: 1, samples: ["ads.example"], important_samples: ["cdn.example"] },
    },
  ],
};

function core() {
  const answer = (c: Call) =>
    c.query.get("accept_subdomains") === "true"
      ? { revision: 2, warnings: [], effects: [] }
      : reply(409, { error: { code: "subdomains_review", message: "review", details: review } });
  const api = mockApi([
    { method: "PUT", path: "/bundles/passes", body: answer },
    { method: "POST", path: "/bundles", body: answer },
    { path: "/feeds", body: { items: [{ id: "wide", name: "Wide list" }] } },
    { path: "/bundles", body: { items: [{ id: "passes", name: "Passes" }] } },
    { path: "/lookup-providers", body: { items: [{ id: "lp", name: "Reputation" }] } },
    { path: "/profiles", body: { items: [{ id: "kids", name: "Kids" }] } },
  ]);
  render(
    <QueryClientProvider client={makeQueryClient({ retry: false })}>
      <SubdomainsReviewDialog />
    </QueryClientProvider>,
  );
  return () => api.calls.filter((c) => c.method !== "GET").map((c) => [c.method, c.query.get("accept_subdomains"), c.body]);
}

describe("the review of the subdomains a save lets through", () => {
  const body = { id: "passes", name: "Passes" };

  it("names the feeds and places, and sends the same save again once accepted", async () => {
    const sent = core();
    let saved: Promise<unknown> = Promise.resolve();
    act(() => void (saved = updateEntity("bundles", "passes", body)));
    expect(await screen.findByText("Let subdomains through?")).toBeVisible();
    expect(await screen.findByText("Wide list")).toBeVisible();
    expect(await screen.findByText("Not looked up by Reputation for profile Kids (excludes bundle Passes)")).toBeVisible();
    expect(screen.getByText(/1,200 names, such as example\.com/)).toBeVisible();
    expect(screen.getByText("2 $all rules, such as ads.example with anything.ads.example")).toBeVisible();
    expect(screen.getByText("1 $important,all rules, such as cdn.example with anything.cdn.example")).toBeVisible();
    expect(screen.getByText(/leave \$all rules to browsers/)).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Accept and save" }));
    await expect(saved).resolves.toMatchObject({ revision: 2 });
    expect(sent()).toEqual([["PUT", null, body], ["PUT", "true", body]]);
    await waitFor(() => expect(screen.queryByText("Let subdomains through?")).toBeNull());
  });

  it("looks again, before it sends the accepted save, whether the entity changed meanwhile", async () => {
    const sent = core();
    let changed = false;
    const check = async () => {
      if (changed) throw new Error("changed elsewhere");
    };
    let saved: Promise<unknown> = Promise.resolve();
    act(() => {
      saved = updateEntity("bundles", "passes", body, {}, check);
      saved.catch(() => undefined);
    });
    const accept = await screen.findByRole("button", { name: "Accept and save" });
    changed = true;
    fireEvent.click(accept);
    await expect(saved).rejects.toThrow("changed elsewhere");
    expect(sent()).toEqual([["PUT", null, body]]);
  });

  it("saves nothing when it is cancelled", async () => {
    const sent = core();
    let saved: Promise<unknown> = Promise.resolve();
    act(() => {
      saved = createEntity("bundles", body);
      saved.catch(() => undefined);
    });
    fireEvent.click(await screen.findByRole("button", { name: "Cancel" }));
    await expect(saved).rejects.toThrow("Not saved.");
    expect(sent()).toEqual([["POST", null, body]]);
  });
});
