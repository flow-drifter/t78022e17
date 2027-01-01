// A filter that goes by something which couldn't be read says so, rather than match every row or none.
import { act, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { mockApi, reply, type Route } from "@/test/mock-api";
import { deferred, makeClient, makeClientRoutes, renderLive } from "./clients-test-fixtures";

const NETWORK = { edge: "e1", generation: "g1", id: "lan", name: "Home LAN", purpose: "corporate", enabled: true, vlan: 10, subnets: [], ipv6_pd: false, bindings: [] };
const failing = (path: string): Route => ({
  path,
  refuses: true,
  body: () => reply(503, { error: { code: "unavailable", message: "busy" } }),
});

describe("a filter whose values can't be read", () => {
  it.each(["state=unassigned", "state=assigned", "state=attention", "profile=home"])("is one of Networks: %s", async (filter) => {
    mockApi([failing("/unifi/bindings"), { path: "/unifi/networks", body: [NETWORK] }, { path: "/unifi/network-policies", body: [] }, ...makeClientRoutes({})]);
    renderLive(`/networks?${filter}`);
    expect(await screen.findByText("Network assignments could not be loaded. Retry above to use this filter.")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Home LAN/ })).toBeNull();
  });

  it("waits for the assignments", async () => {
    const answer = deferred();
    mockApi([
      { path: "/unifi/bindings", body: () => answer.promise.then(() => []) },
      { path: "/unifi/networks", body: [NETWORK] },
      { path: "/unifi/network-policies", body: [] },
      ...makeClientRoutes({}),
    ]);
    renderLive("/networks?state=unassigned");
    expect(await screen.findByText("Loading network assignments…")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Home LAN/ })).toBeNull();
    await act(async () => answer.resolve());
    expect(await screen.findByRole("link", { name: /Home LAN/ })).toBeInTheDocument();
  });

  it.each([
    ["active", "/temp-allows", "Temporary allows"],
    ["any", "/temp-allows", "Temporary allows"],
    ["any", "/allow-grants", "Temporary allow requests"],
    ["refused", "/allow-grants", "Temporary allow requests"],
  ])("is one of Client Devices: %s without %s", async (filter, path, noun) => {
    mockApi([failing(path), ...makeClientRoutes({ clients: () => [makeClient()] })]);
    renderLive(`/client-devices?temporary=${filter}`);
    await waitFor(() => expect(screen.getByText(`${noun} could not be loaded. Retry above to use this filter.`)).toBeInTheDocument());
    expect(screen.queryByText("No matching client devices.")).toBeNull();
  });
});
