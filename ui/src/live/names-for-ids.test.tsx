// A provider, feed, bundle, group or gateway is shown by its name. Its ID stands in while no name is known.
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import fixtures from "@/test/fixtures/core.json";
import { mockApi, reply, type Route } from "@/test/mock-api";
import { LiveApp } from "./app";

const list = (...items: object[]) => ({ items, next_cursor: null });
const feed = (id: string, name: string, provider?: string) => ({ id, name, provider, format: "adblock", category: "mixed", enabled: true });
const FEEDS = [feed("f1", "Ads", "gh-lists"), feed("f2", "Trackers", "gone-lists"), feed("f3", "Own rules")];

function open(path: string, routes: Route[] = []) {
  mockApi([
    ...routes,
    { method: "GET", path: "/feeds", body: list(...FEEDS) },
    { method: "GET", path: "/feed-providers", body: list({ id: "gh-lists", name: "GitHub lists" }) },
    { method: "GET", path: "/feed-status", body: [] },
    { method: "GET", path: "/bundles", body: list({ id: "b1", name: "Everyday", purpose: "block", feeds: [{ feed: "f1" }, { feed: "f2" }] }) },
  ]);
  window.history.replaceState(null, "", path);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
}

describe("the Feeds list", () => {
  const source = async (name: string) => (await screen.findByText(name)).closest("tr")!.querySelectorAll("td")[2];

  it("names each feed's provider", async () => {
    open("/feeds");
    await screen.findByText("GitHub lists");
    expect(await source("Ads")).toHaveTextContent(/^GitHub lists$/);
    // Deleted: nothing but the ID is known.
    expect(await source("Trackers")).toHaveTextContent(/^gone-lists$/);
    expect(await source("Own rules")).toHaveTextContent(/^Manual$/);
  });

  it("falls back to the ID when the providers can't be read", async () => {
    open("/feeds", [{ method: "GET", path: "/feed-providers", body: () => reply(503, { error: { code: "unavailable", message: "Busy" } }) }]);
    expect(await source("Ads")).toHaveTextContent(/^gh-lists$/);
  });
});

it("finds a bundle's feeds by provider, and names it where two feeds have the same name", async () => {
  const feeds = [...FEEDS, feed("f4", "Ads")];
  open("/bundles/b1/feeds", [{ method: "GET", path: "/feeds", body: list(...feeds) }]);
  const ads = await screen.findByRole("button", { name: /^Ads/ });
  await waitFor(() => expect(ads).toHaveTextContent(/^AdsGitHub lists · DNS, IP$/));
  expect(screen.getByRole("button", { name: /^Trackers/ })).toHaveTextContent(/^TrackersDNS, IP$/);
  expect(screen.getByRole("button", { name: "Add Ads" }).closest("tr")).toHaveTextContent("Manual · DNS, IP");
  fireEvent.change(screen.getByRole("searchbox", { name: "Find or add feeds…" }), { target: { value: "github" } });
  expect(screen.queryByText("Trackers")).not.toBeInTheDocument();
  expect(ads).toBeInTheDocument();
});

it("names the gateway of each network and device that uses a profile", async () => {
  const binding = { object: "lan", name: "Home", name_at_bind: "Home", additional: false, state: "active", profile: "kids", renamed: false, created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" };
  open("/profiles/kids/assignments", [
    { method: "GET", path: "/profiles", body: list({ id: "kids", name: "Kids", upstream_group: "g1" }) },
    { method: "GET", path: "/edges", body: list({ id: "e1", name: "Attic gateway" }) },
    {
      method: "GET",
      path: "/unifi/profile-usage",
      body: [{
        profile: "kids",
        bindings: [{ ...binding, id: "b1", edge: "e1" }, { ...binding, id: "b2", edge: "e-gone" }],
        members: [
          { edge: "e1", kind: "client_group", id: "c1", mac: "02:00:00:00:00:01", name: "Tablet", role: "profile" },
          { edge: "e1", kind: "client_group", id: "c2", mac: "02:00:00:00:00:02", name: "Laptop", role: "allow" },
        ],
        objects: [{ edge: "e1", kind: "client_group", role: "profile", state: "missing" }],
      }],
    },
  ]);
  expect(await screen.findAllByText("Attic gateway · Default")).toHaveLength(2);
  expect(screen.getByText("e-gone · Default")).toBeInTheDocument();
  expect(screen.getByText("Attic gateway · Additional (named)")).toBeInTheDocument();
  expect(screen.getByText("Attic gateway · Client group")).toBeInTheDocument();
});

it("names the group that manages an upstream", async () => {
  open("/upstreams/u1", [
    { method: "GET", path: "/upstreams", body: list({ id: "u1", name: "Server 1", protocol: "dot", ip: "192.0.2.53", port: 853, tls_host: "dns.example", owner: "g1" }) },
    { method: "GET", path: "/upstream-groups", body: list({ id: "g1", name: "Family DNS", members: ["u1"] }) },
  ]);
  expect(await screen.findByText(/Managed by group Family DNS/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Family DNS" })).toHaveAttribute("href", "/upstream-groups/g1");
  expect(screen.getByText("Group · Family DNS")).toBeInTheDocument();
});

it("names the queue of a feed provider's schedule, in the list and in its panel", async () => {
  const provider = (id: string, name: string, queue: string) => ({ id, name, module: "github", enabled: true, trigger: { kind: "sqs", queue } });
  open("/feed-providers", [
    { method: "GET", path: "/feed-providers", body: list(provider("p1", "First", "q1"), provider("p2", "Second", "gone-queue")) },
    { method: "GET", path: "/sqs-queues", body: list({ id: "q1", name: "Partner events", queue_url: "https://sqs.eu-west-1.amazonaws.com/123456789012/q" }) },
  ]);
  expect(await screen.findByText("SQS · Partner events")).toBeInTheDocument();
  expect(screen.getByText("SQS · gone-queue")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("link", { name: "First" }));
  await waitFor(() => expect(screen.getAllByText("SQS · Partner events")).toHaveLength(2));
});

describe("a preset", () => {
  const preset = (id: string, title: string) => ({ id, title, description: "", params_schema: {} });

  it("has its title in the Source of upstreams", async () => {
    open("/upstreams", [
      { method: "GET", path: "/upstream-presets", body: [preset("quad9", "Quad9 DNS")] },
      {
        method: "GET",
        path: "/upstreams",
        body: list({ id: "u1", name: "First", preset: { id: "quad9" } }, { id: "u2", name: "Second", preset: { id: "gone" } }),
      },
    ]);
    expect(await screen.findByText("Preset · Quad9 DNS")).toBeInTheDocument();
    expect(screen.getByText("Preset · gone")).toBeInTheDocument();
  });

  it("has its title in the Preset column of lookup providers", async () => {
    open("/lookup-providers", [
      { method: "GET", path: "/lookup-modules", body: [{ id: "dns", name: "DNS", presets: [preset("quad9", "Quad9 DNS")] }] },
      { method: "GET", path: "/lookup-providers", body: list({ id: "l1", name: "First", module: "dns", preset: { id: "quad9" } }, { id: "l2", name: "Second", module: "dns" }) },
    ]);
    const cell = async (name: string) => (await screen.findByText(name)).closest("tr")!.querySelector("td:last-child");
    await waitFor(async () => expect(await cell("First")).toHaveTextContent(/^Quad9 DNS$/));
    expect(await cell("Second")).toHaveTextContent(/^Custom$/);
  });
});

it("names Picket's default DNSSEC group in Settings", async () => {
  const settings = fixtures["/settings"];
  open("/settings", [
    { method: "GET", path: "/settings", body: { ...settings, stored: ["dnssec.group"], settings: { ...settings.settings, dnssec: { ...settings.settings.dnssec, group: "own" } } } },
    { method: "GET", path: "/upstream-groups", body: list({ id: "cloudflare", name: "Cloudflare DNS", upstreams: [] }, { id: "own", name: "Own DNS", upstreams: [] }) },
  ]);
  expect(await screen.findByTitle("Reset to Picket default · Cloudflare DNS")).toBeInTheDocument();
});

it("shows a lookup provider's category as the Feeds list does", async () => {
  open("/lookup-providers", [{ method: "GET", path: "/lookup-providers", body: list({ id: "risk", name: "Risk", module: "dns", category: "security" }) }]);
  const row = (await screen.findByText("Risk")).closest("tr")!;
  expect(row).toHaveTextContent("Security");
  expect(row).not.toHaveTextContent("security");
});

it("says gateways for a proxy that Core can't reach", async () => {
  const proxy = { id: "px", name: "Site proxy", protocol: "https", address: "192.0.2.10:443", reachable_from: { core: false, edges: "all" } };
  open("/proxies", [{ method: "GET", path: "/proxies", body: list(proxy) }]);
  expect((await screen.findByText("Site proxy")).closest("tr")).toHaveTextContent("Gateways only");
});
