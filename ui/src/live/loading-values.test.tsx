import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import core from "@/test/fixtures/core.json";
import { mockApi, reply } from "@/test/mock-api";
import { LiveApp } from "./app";

/** Opens a page while Core has yet to answer one read. */
function renderHolding(page: string, path: string) {
  let answer: (value: unknown) => void = () => undefined;
  const reading = new Promise((resolve) => { answer = resolve; });
  mockApi([{ method: "GET", path, body: () => reading }]);
  window.history.replaceState(null, "", page);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
  return answer;
}

const cells = (row: HTMLElement) => within(row).getAllByRole("cell").map((cell) => cell.textContent);
const feed = core["/feeds"].items[0]!;
const bundle = core["/bundles"].items[0]!;
const group = core["/upstream-groups"].items[0]!;
const gateway = core["/edges"].items[0]!;

describe("a value that still loads is shown as loading", () => {
  it.each([
    ["/feeds", "/feed-status", feed.name],
    ["/bundles", "/bundle-status", bundle.name],
  ])("not as a dash: %s", async (page, path, name) => {
    const answer = renderHolding(page, path);
    const row = (await screen.findByRole("link", { name: new RegExp(`^${name}`) })).closest("tr")!;
    expect(within(row).getAllByText(/^Loading (feed|bundle) status…$/).length).toBeGreaterThan(1);
    expect(cells(row)).not.toContain("—");
    answer(reply(500, { error: { code: "internal", message: "broken" } }));
    expect((await within(row).findAllByText("—")).length).toBeGreaterThan(1);
    expect(within(row).queryByText(/^Loading/)).not.toBeInTheDocument();
  });

  it("not as an unknown or missing upstream", async () => {
    const answer = renderHolding(`/upstream-groups/${group.id}/settings`, "/upstreams");
    const settings = await screen.findByRole("tabpanel", { name: "Settings" });
    expect(await within(settings).findByText("Loading upstream group settings…")).toBeInTheDocument();
    expect(await screen.findByText("Loading upstreams…")).toBeInTheDocument();
    expect(screen.queryByText(/\(unknown\)|Missing upstream|Invalid route/)).not.toBeInTheDocument();
    answer(core["/upstreams"]);
    expect(await within(settings).findByLabelText("Selection strategy")).toBeInTheDocument();
    expect(screen.queryByText("Loading upstreams…")).not.toBeInTheDocument();
  });

  it("not as a gateway without a report", async () => {
    renderHolding(`/unifi/${gateway.id}/performance`, "/edges");
    const panel = await screen.findByRole("tabpanel", { name: "Performance" });
    expect(await within(panel).findByText("Loading memory…")).toBeInTheDocument();
    expect(screen.queryByText(/Waiting for the first gateway report|Never connected/)).not.toBeInTheDocument();
  });

  it("not as a client that UniFi doesn't list", async () => {
    renderHolding("/clients", "/unifi/clients");
    expect(await screen.findByText("Loading client devices…")).toBeInTheDocument();
    expect(screen.queryByText(/^Observed$|Not listed by Picket/)).not.toBeInTheDocument();
  });
});
