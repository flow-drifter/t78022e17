import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { mockApi, reply, type Route } from "@/test/mock-api";
import { shownFilters } from "@/test/address";
import { makeQueryClient } from "@/lib/query-client";
import { LiveApp } from "./app";
import { baseQueryRoutes, renderLive } from "./queries-test-helpers";

const network = (edge: string, id: string, name: string) => ({
  edge, id, name, generation: "g1", bindings: [], subnets: ["192.0.2.0/24"],
});

function routes(networks: unknown, extra: Route[] = []): Route[] {
  return [
    ...extra,
    { path: "/unifi/networks", body: networks },
    { path: "/unifi/bindings", body: [] },
    { path: "/unifi/network-policies", body: [] },
    ...baseQueryRoutes([], {
      edges: [{ id: "e-home", name: "Home" }, { id: "e-office", name: "Office" }],
    }),
  ];
}

afterEach(() => vi.useRealTimers());

describe("addresses with a UniFi ID alone", () => {
  it("opens the network on the gateway that has it and keeps the address", async () => {
    mockApi(routes([network("e-home", "net-lan", "Family LAN"), network("e-office", "net-work", "Work LAN")]));
    renderLive("/networks/net-work");
    const details = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(details).findByRole("heading", { name: /Work LAN/ })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/networks/net-work");
  });

  it("asks which gateway when two have the same ID", async () => {
    mockApi(routes([network("e-home", "net-lan", "Family LAN"), network("e-office", "net-lan", "Work LAN")]));
    renderLive("/networks/net-lan");
    const choice = (await screen.findByText("More than one gateway has this ID")).closest("aside")!;
    expect(within(choice).getByRole("link", { name: /Family LAN.*Home/ })).toBeInTheDocument();
    fireEvent.click(within(choice).getByRole("link", { name: /Work LAN.*Office/ }));
    expect(await screen.findByRole("heading", { name: /Work LAN/ })).toBeInTheDocument();
    expect(screen.queryByText("More than one gateway has this ID")).not.toBeInTheDocument();
  });

  it("shows the network page when the networks can't be read", async () => {
    mockApi(routes(reply(500, { error: { code: "internal", message: "Networks unavailable" } })));
    renderLive("/networks/net-lan");
    const details = await screen.findByRole("complementary", { name: "Details" });
    await waitFor(() => expect(within(details).queryByText("Loading details…")).not.toBeInTheDocument());
    expect(screen.queryByText("More than one gateway has this ID")).not.toBeInTheDocument();
  });
});

describe("times of a preset on Queries", () => {
  it("leaves them out of the address and reads the same ones after a reload", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: Date.parse("2026-11-24T02:00:00Z") });
    mockApi(baseQueryRoutes());
    const first = renderLive("/queries");
    fireEvent.click(await screen.findByRole("button", { name: "Time range" }));
    fireEvent.click(await screen.findByRole("button", { name: "Last 6 hours" }));
    await waitFor(() => expect(window.location.search).toBe("?window=6h"));
    expect(shownFilters().get("to")).toBe("2026-11-24T02:00:00Z");
    const kept: unknown = window.history.state;
    first.unmount();

    vi.setSystemTime(Date.parse("2026-11-24T05:00:00Z"));
    const again = mockApi(baseQueryRoutes());
    window.history.replaceState(kept, "", "/queries?window=6h");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    await waitFor(() =>
      expect(again.calls.some((c) => c.path === "/logs" && c.query.get("to") === "2026-11-24T02:00:00Z")).toBe(true),
    );
  });
});
