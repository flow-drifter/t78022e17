import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { qk } from "@/api/queries/keys";
import { makeQueryClient } from "@/lib/query-client";
import fixtures from "@/test/fixtures/core.json";
import { mockApi, reply } from "@/test/mock-api";
import { LiveApp } from "./app";

const BANNER = "Picket Core can't be reached";

/** The console over a core that `failing` turns off: every read then ends without an answer. */
async function renderLive(path: string, routes: Parameters<typeof mockApi>[0] = []) {
  mockApi(routes);
  const core = { down: false };
  const answering = globalThis.fetch;
  vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) =>
    core.down ? Promise.reject(new TypeError("Failed to fetch")) : answering(input, init),
  );
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  render(<LiveApp queryClient={qc} />);
  await screen.findByRole("main");
  return { core, qc, readAgain: () => act(() => qc.refetchQueries({ type: "active" })) };
}

const kinds = {
  dns_exact: 2,
  dns_subdomains: 0,
  dns_pattern: 0,
  dns_regex: 0,
  dns_rewrite: 0,
  dns_exception: 0,
  ip_literal: 0,
  ip_range: 0,
  browser_network: 0,
  browser_cosmetic: 0,
  browser_other: 0,
};

const main = () => within(document.querySelector<HTMLElement>("main.workspace")!);
const inspector = () => within(screen.getByRole("complementary", { name: "Details" }));

afterEach(() => vi.useRealTimers());

describe("Core can't be reached", () => {
  it("shows one notice in the main column, one in the inspector, keeps what was loaded, and recovers", async () => {
    const { core, readAgain } = await renderLive("/feeds/manual-block", [
      { path: "/feeds/manual-block/status", body: { ...fixtures["/feeds/manual-block/status"], active_by_kind: kinds } },
    ]);
    expect(await main().findByText("Manual allow")).toBeInTheDocument();
    expect(await inspector().findByText("Exact domains")).toBeInTheDocument();

    core.down = true;
    await readAgain();
    const banner = (await main().findByText(BANNER)).closest<HTMLElement>('[role="alert"]')!;
    expect(banner).toHaveTextContent(
      "Check the network or whether picket-core is running. This page may be out of date.",
    );
    expect(document.querySelectorAll("main .note")).toHaveLength(1);
    expect(document.querySelectorAll("main .log-gap")).toHaveLength(0);
    // The inspector says it once itself, as it covers the page on a phone.
    expect(inspector().getAllByText(BANNER)).toHaveLength(1);
    expect(document.querySelectorAll("aside .note")).toHaveLength(1);
    expect(inspector().getByText("Exact domains")).toBeInTheDocument();
    expect(main().getByText("Manual allow")).toBeInTheDocument();

    // Another failed read leaves the same notice, so it isn't announced again.
    await readAgain();
    expect(main().getByText(BANNER).closest('[role="alert"]')).toBe(banner);

    core.down = false;
    fireEvent.click(within(banner).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.queryByText(BANNER)).not.toBeInTheDocument());
    expect(document.querySelectorAll("main .note")).toHaveLength(0);
  });

  it("says it once in a gateway's inspector, its hidden Settings tab included", async () => {
    const { core, readAgain } = await renderLive("/unifi-devices/e-cacc845b");
    expect(await inspector().findByText("Software")).toBeInTheDocument();
    core.down = true;
    await readAgain();
    expect(await inspector().findByText(BANNER)).toBeInTheDocument();
    expect(inspector().queryByText(/Showing last loaded|Could not (load|refresh)/)).not.toBeInTheDocument();
    expect(inspector().getByRole("heading", { name: "Status" })).toBeInTheDocument();
  });

  it("reads everything that failed again once one read is answered", async () => {
    const { core, qc, readAgain } = await renderLive("/feeds");
    expect(await main().findByText("Manual allow")).toBeInTheDocument();
    core.down = true;
    await readAgain();
    expect(await main().findByText(BANNER)).toBeInTheDocument();

    core.down = false;
    // The next poll, not Retry: any one read that reaches Core.
    await act(() => qc.refetchQueries({ queryKey: qk.attention }));
    await waitFor(() => expect(screen.queryByText(BANNER)).not.toBeInTheDocument());
  });

  it("never says a list is empty when it could not be read", async () => {
    const { core, readAgain } = await renderLive("/feeds");
    expect(await main().findByText("Manual allow")).toBeInTheDocument();
    core.down = true;
    await readAgain();
    const found: string[] = [];
    for (const page of [
      "queries", "alerts", "client-devices", "unifi-devices", "networks", "profiles", "bundles", "feed-providers", "lookup-providers", "upstreams",
      "upstream-groups", "forward-zones", "trust-stores", "proxies", "secrets", "sqs-queues", "ids-integration", "diagnostics",
    ]) {
      const href = `/${page}`;
      act(() => {
        window.history.pushState(null, "", href);
        window.dispatchEvent(new PopStateEvent("popstate"));
      });
      expect(await main().findByText(BANNER)).toBeInTheDocument();
      await waitFor(() => expect(main().queryAllByText(/^Loading/)).toHaveLength(0));
      expect(main().getByRole("heading", { level: 1 })).toBeInTheDocument();
      found.push(...main().queryAllByText(/^(No |Nothing |Showing 0)/).map((el) => `${href}: ${el.textContent}`));
    }
    expect(found).toEqual([]);
  });

  it("leaves an error that Core answered to the page", async () => {
    await renderLive("/feeds", [
      { path: "/feeds", body: () => reply(500, { error: { code: "internal", message: "feeds broke" } }) },
    ]);
    expect(await main().findByText("Could not load feeds")).toBeInTheDocument();
    expect(main().getByText("feeds broke")).toBeInTheDocument();
    expect(screen.queryByText(BANNER)).not.toBeInTheDocument();
  });

  it("keeps the overview's data although its window had moved on", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const { core } = await renderLive("/overview");
    const figure = async () => (await main().findByText("Active devices")).parentElement!;
    await waitFor(async () => expect(await figure()).toHaveTextContent(/\d/));
    await waitFor(() => expect(main().queryByText(/^Loading/)).not.toBeInTheDocument());
    const before = (await figure()).textContent;
    const cards = document.querySelectorAll("main .bars").length;

    core.down = true;
    await act(() => vi.advanceTimersByTimeAsync(60_000));
    expect(await main().findByText(BANNER)).toBeInTheDocument();
    expect(main().queryByText(/Could not load/)).not.toBeInTheDocument();
    expect((await figure()).textContent).toBe(before);
    expect(document.querySelectorAll("main .bars")).toHaveLength(cards);
    expect(main().queryByText("Not available")).not.toBeInTheDocument();
  });
});
