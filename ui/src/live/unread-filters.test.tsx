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

describe("IDs in a list whose names can't be read", () => {
  it.each([
    ["/client-devices", "/profiles", "profile"],
    ["/client-devices", "/unifi/networks", "network"],
    ["/client-devices", "/edges", "gateway"],
    ["/unifi-devices", "/profiles", "profile"],
    ["/networks", "/profiles", "profile"],
    ["/networks", "/edges", "gateway"],
  ])("are explained on %s without %s", async (page, path, noun) => {
    mockApi([failing(path), { path: "/unifi/networks", body: [NETWORK] }, { path: "/unifi/network-policies", body: [] }, ...makeClientRoutes({ clients: () => [makeClient()] })]);
    renderLive(page);
    const note = (await screen.findByText(`Could not load ${noun} names`)).closest('[role="alert"]');
    expect(note).toHaveTextContent("The IDs are shown instead: busy");
  });
});

it("tells a filter without matches from a list without providers", async () => {
  const providers = (items: unknown[]): Route[] => [
    { path: "/feed-providers", body: { items, next_cursor: null } },
    { path: "/feed-provider-status", body: { items: [] } },
  ];
  mockApi(providers([{ id: "p1", name: "Partner", module: "http", enabled: true }]));
  const first = renderLive("/feed-providers?state=disabled");
  expect(await screen.findByText("No matching feed providers.")).toBeInTheDocument();
  first.unmount();
  mockApi(providers([]));
  renderLive("/feed-providers");
  expect(await screen.findByText("No feed providers configured.")).toBeInTheDocument();
});
