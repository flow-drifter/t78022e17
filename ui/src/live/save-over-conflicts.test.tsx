// "Save mine over it" after a conflict: only the fields edited in the form replace what was saved elsewhere.
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { ForwardZoneDef, ProxyDef, SqsQueueDef, TrustStoreDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";

const LIST = { items: [], next_cursor: null };

/**
 * Core holding one entity of `kind`; `saved` is what it has now, `listed` what the list gives instead, `down` fails the list's
 * reads, and `between` is what someone else saves while the next write is on its way.
 */
function serve<T extends { id: string }>(kind: string, first: T) {
  const core = { saved: first, puts: 0, down: false, listDown: false, listed: null as T | null, between: null as Partial<T> | null };
  const revision = () => JSON.stringify(core.saved);
  const list = () => (core.down || core.listDown ? reply(500, { error: { code: "internal", message: "the list is away" } }) : { items: [{ ...(core.listed ?? core.saved), revision: revision() }], next_cursor: null });
  mockApi([
    { method: "GET", path: `/${kind}`, pure: true, body: list },
    { method: "GET", path: `/${kind}/${first.id}`, pure: true, body: () => ({ ...core.saved, revision: revision() }) },
    {
      method: "GET",
      path: `/${kind}/${first.id}/resolved`,
      pure: true,
      body: () => (core.down ? list() : { stored: core.saved, effective: core.saved, inherited: {}, provenance: {}, chain: [], revision: revision() }),
    },
    {
      method: "PUT",
      path: `/${kind}/${first.id}`,
      body: (c: Call) => {
        core.saved = { ...core.saved, ...core.between };
        core.between = null;
        const base = c.query.get("base_revision");
        if (base !== revision()) return reply(409, { error: { code: "intent_changed", message: `sent from ${base}` } });
        core.saved = c.body as T;
        delete (core.saved as { revision?: string }).revision;
        core.puts += 1;
        return { id: first.id, entity: core.saved, warnings: [] };
      },
    },
    { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
    { method: "GET", path: "/edges", pure: true, body: LIST },
    { method: "GET", path: /^\/sqs-queues\/[^/]+\/status$/, pure: true, body: reply(404, { error: { code: "not_found", message: "no status" } }) },
    { method: "GET", path: "/upstreams", pure: true, body: () => ({ items: [UPSTREAM], next_cursor: null }) },
    { method: "GET", path: /\/health$/, pure: true, body: { paths: [], members: [] } },
    { method: "GET", path: /presets$|^\/lookup-modules$/, pure: true, body: [] },
    { method: "GET", path: "/upstream-groups", pure: true, body: { items: [{ id: "router", name: "Router", upstreams: ["quad9-1"] }], next_cursor: null } },
    { method: "GET", path: "/secrets", pure: true, body: { items: [{ id: "aws_secret", name: "aws_secret", display_name: "AWS", set: true }], next_cursor: null } },
    ...["/alerts", "/feed-providers", "/sqs-queue-status", "/bundles", "/plugins", "/forward-zones", "/lookup-providers", "/profiles", ...["/proxies", "/trust-stores", "/feeds"].filter((p) => p !== `/${kind}`)].map((path) => ({
      method: "GET" as const,
      path,
      pure: true,
      body: LIST,
    })),
  ]);
  return core;
}

async function renameThenSaveOver<T extends { id: string }>(
  path: string,
  core: { saved: T; puts: number },
  elsewhere: Partial<T>,
  conflict: string,
) {
  window.history.replaceState(null, "", path);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Renamed here" } });
  core.saved = { ...core.saved, ...elsewhere };
  fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
  expect(await screen.findByText(conflict)).toBeInTheDocument();
  expect(core.puts).toBe(0);
  fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
  await waitFor(() => expect(core.puts).toBe(1));
}

const PROXY: ProxyDef = {
  id: "egress",
  name: "Egress",
  protocol: "https",
  address: "192.0.2.10:3128",
  reachable_from: { core: true, edges: "all" },
  authentication: { username: "picket", password_secret: "${secret:proxy_pass}" },
};

const STORE: TrustStoreDef = {
  id: "lan-ca", name: "LAN CA", mozilla_roots: true,
  pem: "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n",
};

describe("Save mine over it (#2138)", () => {
  it("keeps a proxy's address, reachability and login saved elsewhere", async () => {
    const core = serve("proxies", PROXY);
    const elsewhere: Partial<ProxyDef> = {
      address: "192.0.2.11:3128",
      reachable_from: { core: true, edges: [] },
      // The other kind of login: no field of the old one may stay beside it.
      authentication: { username_secret: "${secret:proxy_user}", password_secret: "${secret:new_pass}" },
    };
    await renameThenSaveOver("/proxies/egress/settings", core, elsewhere, "Proxy changed elsewhere");
    expect(core.saved).toEqual({ ...PROXY, ...elsewhere, name: "Renamed here" });
  });

  it("keeps a proxy's own protocol fields when the protocol changed elsewhere", async () => {
    const core = serve("proxies", { ...PROXY, tls_server_name: "proxy.example" });
    const elsewhere: Partial<ProxyDef> = { protocol: "socks5", tls_server_name: null };
    await renameThenSaveOver("/proxies/egress/settings", core, elsewhere, "Proxy changed elsewhere");
    expect(core.saved).toEqual({ ...PROXY, ...elsewhere, name: "Renamed here", trust_store: undefined });
  });

  it("keeps a trust store's root setting saved elsewhere", async () => {
    const core = serve("trust-stores", STORE);
    await renameThenSaveOver("/trust-stores/lan-ca/settings", core, { mozilla_roots: false }, "Trust store changed elsewhere");
    expect(core.saved).toEqual({ ...STORE, mozilla_roots: false, name: "Renamed here" });
  });
});

const ZONE: ForwardZoneDef = { id: "lan", zone: "lan.example", group: "router", fallback: "none" };
const QUEUE: SqsQueueDef = {
  id: "events", name: "Events", queue_url: "https://sqs.eu-west-1.amazonaws.com/123456789012/events",
  access_key_id: "AKIAIOSFODNN7EXAMPLE", secret_access_key: "${secret:aws_secret}",
};
const UPSTREAM = { id: "quad9-1", name: "Quad9", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9" };
const GROUP = { id: "resolvers", name: "Resolvers", upstreams: ["quad9-1"] };
const BUNDLE = { id: "ads", name: "Ads", purpose: "block", feeds: [] };
const PROFILE = { id: "kids", name: "Kids", dns_name: "kids", block: [], allow: [] };
const FEED = { id: "own", name: "Own", format: "domains", update_gates: { max_parse_error_ratio: 0.1 } };
const PROVIDER = { id: "lists", name: "Lists", module: "http", config: {}, trigger: { kind: "manual" } };

describe("Reload after a conflict", () => {
  it.each([
    ["Proxy", "proxies", "/proxies/egress/settings", "Name", PROXY, "name"],
    ["SQS queue", "sqs-queues", "/sqs-queues/events/settings", "Name", QUEUE, "name"],
    ["Forward zone", "forward-zones", "/forward-zones/lan/settings", "DNS zone", ZONE, "zone"],
  ] as const)("says for a %s when its values couldn't be read again, and keeps the edit", async (title, kind, path, label, saved, field) => {
    const core = serve<{ id: string }>(kind, saved as { id: string });
    window.history.replaceState(null, "", path);
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    fireEvent.change(await screen.findByLabelText(label), { target: { value: "here.example" } });
    core.saved = { ...core.saved, [field]: "elsewhere.example" };
    core.down = true;
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(title + " changed elsewhere")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reload" }));
    expect(await screen.findByText(/Could not reload: the list is away/)).toBeInTheDocument();
    expect(screen.getByLabelText(label)).toHaveValue("here.example");
    core.down = false;
    fireEvent.click(screen.getByRole("button", { name: "Reload" }));
    await waitFor(() => expect(screen.getByLabelText(label)).toHaveValue("elsewhere.example"));
    expect(screen.queryByText(title + " changed elsewhere")).toBeNull();
    expect(core.puts).toBe(0);
  });

  it("shows a feed's settings as they were read again, also when the list of feeds can't be", async () => {
    const core = serve<{ id: string; name: string }>("feeds", FEED);
    window.history.replaceState(null, "", "/feeds/own/settings");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Named here" } });
    core.saved = { ...core.saved, name: "Named elsewhere" };
    core.listDown = true;
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Feed changed elsewhere")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reload" }));
    await waitFor(() => expect(screen.getByLabelText("Name")).toHaveValue("Named elsewhere"));
  });

  it.each([
    ["Upstream", "upstreams", "/upstreams/quad9-1/settings", UPSTREAM, "Name"],
    ["Upstream group", "upstream-groups", "/upstream-groups/resolvers/settings", GROUP, "Name"],
    ["Bundle", "bundles", "/bundles/ads/settings", BUNDLE, "Name"],
    ["Profile", "profiles", "/profiles/kids/settings", PROFILE, "Profile name"],
    ["Feed", "feeds", "/feeds/own/settings", FEED, "Name"],
    ["Feed provider", "feed-providers", "/feed-providers/lists/settings", PROVIDER, "Name"],
  ])("keeps the edit of a %s until its settings were read again", async (title, kind, path, saved, label) => {
    const core = serve<{ id: string; name: string }>(kind, saved);
    window.history.replaceState(null, "", path);
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    fireEvent.change(await screen.findByLabelText(label), { target: { value: "Named here" } });
    core.saved = { ...core.saved, name: "Named elsewhere" };
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    // A bundle's Feeds and Settings tabs both show it.
    expect((await screen.findAllByText(title + " changed elsewhere")).length).toBeGreaterThan(0);
    core.down = true;
    fireEvent.click(screen.getByRole("button", { name: "Reload" }));
    expect((await screen.findAllByText(/Could not reload: the list is away/)).length).toBeGreaterThan(0);
    expect(screen.getByLabelText(label)).toHaveValue("Named here");
    core.down = false;
    fireEvent.click(screen.getByRole("button", { name: "Reload" }));
    await waitFor(() => expect(screen.getByLabelText(label)).toHaveValue("Named elsewhere"));
    expect(screen.queryByText(title + " changed elsewhere")).toBeNull();
    expect(core.puts).toBe(0);
  });
});

it.each([
  ["feed", "feeds", "/feeds/own/settings", FEED],
  ["feed provider", "feed-providers", "/feed-providers/lists/settings", PROVIDER],
])("keeps the space at the end of a %s's name, so that another word can follow", async (_, kind, path, saved) => {
  serve<{ id: string; name: string }>(kind, saved);
  window.history.replaceState(null, "", path);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
  const name = await screen.findByLabelText("Name");
  fireEvent.change(name, { target: { value: `${saved.name} ` } });
  expect(name).toHaveValue(`${saved.name} `);
  expect(screen.queryByRole("button", { name: "Apply Changes" })).toBeNull();
  fireEvent.blur(name);
  expect(name).toHaveValue(saved.name);

  // Beside another edit it stays, and goes with that one.
  fireEvent.click(screen.getByRole("switch", { name: "Enabled" }));
  fireEvent.change(name, { target: { value: `${saved.name} ` } });
  fireEvent.blur(name);
  expect(screen.getByRole("button", { name: "Apply Changes" })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("switch", { name: "Enabled" }));
  expect(name).toHaveValue(saved.name);
});

describe("A list that is older than the settings", () => {
  it("doesn't bring an upstream's old name back with another edit", async () => {
    const core = serve("upstreams", { ...UPSTREAM, name: "Named elsewhere" });
    core.listed = UPSTREAM;
    window.history.replaceState(null, "", "/upstreams/quad9-1/settings");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    expect(await screen.findByLabelText("Name")).toHaveValue("Named elsewhere");
    fireEvent.change(screen.getByLabelText("Port"), { target: { value: "8853" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(core.puts).toBe(1));
    expect(core.saved).toMatchObject({ name: "Named elsewhere", port: 8853 });
  });

  it("doesn't bring a group's old name or left-out members back with another edit", async () => {
    const core = serve<typeof GROUP & { exclude?: string[]; optimistic?: boolean }>("upstream-groups", { ...GROUP, name: "Named elsewhere" });
    core.listed = { ...GROUP, exclude: ["v6a"] };
    window.history.replaceState(null, "", "/upstream-groups/resolvers/settings");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    expect(await screen.findByLabelText("Name")).toHaveValue("Named elsewhere");
    fireEvent.click(screen.getByRole("switch", { name: "Optimistic mode" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(core.puts).toBe(1));
    expect(core.saved).toMatchObject({ name: "Named elsewhere", exclude: [] });
    expect(typeof core.saved.optimistic).toBe("boolean");
  });

  it("shows a feed's name as its settings have it", async () => {
    const feed = { id: "own", name: "Own", format: "domains", category: "mixed", enabled: true };
    const core = serve("feeds", { ...feed, name: "Named elsewhere" });
    core.listed = feed;
    window.history.replaceState(null, "", "/feeds/own/settings");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    expect(await screen.findByLabelText("Name")).toHaveValue("Named elsewhere");
  });
});

describe("A write that someone else's save overtakes", () => {
  it.each([
    ["Proxy", "proxies", "/proxies/egress/settings", "Name", PROXY, "name"],
    ["SQS queue", "sqs-queues", "/sqs-queues/events/settings", "Name", QUEUE, "name"],
    ["Trust store", "trust-stores", "/trust-stores/lan-ca/settings", "Name", STORE, "name"],
    ["Forward zone", "forward-zones", "/forward-zones/lan/settings", "DNS zone", ZONE, "zone"],
    ["Upstream", "upstreams", "/upstreams/quad9-1/settings", "Name", UPSTREAM, "name"],
    ["Upstream group", "upstream-groups", "/upstream-groups/resolvers/settings", "Name", GROUP, "name"],
  ] as const)("is refused for a %s, and the form shows the conflict", async (title, kind, path, label, saved, field) => {
    const core = serve<{ id: string }>(kind, saved as { id: string });
    window.history.replaceState(null, "", path);
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    fireEvent.change(await screen.findByLabelText(label), { target: { value: "here.example" } });
    core.between = { [field]: "elsewhere.example" };
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText(title + " changed elsewhere")).toBeInTheDocument();
    expect(core.puts).toBe(0);
    expect(core.saved).toEqual({ ...saved, [field]: "elsewhere.example" });
  });

  it.each([
    ["proxy", "proxies", "/proxies/egress", PROXY, { address: "192.0.2.11:3128" }],
    ["upstream", "upstreams", "/upstreams/quad9-1", UPSTREAM, { port: 8853 }],
  ])("ends the rename of a %s if it changed the name, and goes on if it changed something else", async (_, kind, path, saved, other) => {
    const core = serve<{ id: string; name: string; address?: string; port?: number }>(kind, saved);
    window.history.replaceState(null, "", path);
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    const rename = async (from: string, to: string) => {
      fireEvent.click(await screen.findByRole("button", { name: `Rename ${from}` }));
      const input = screen.getByRole("textbox", { name: "Rename" });
      fireEvent.change(input, { target: { value: to } });
      fireEvent.keyDown(input, { key: "Enter" });
      return input;
    };
    core.between = other;
    await rename(saved.name, "First");
    expect(await screen.findByRole("button", { name: "Rename First" })).toBeInTheDocument();
    expect(core.saved).toEqual({ ...saved, ...other, name: "First" });

    core.between = { name: "Elsewhere" };
    const input = await rename("First", "Second");
    expect(await screen.findByText("It was renamed to “Elsewhere” in the meantime.")).toBeInTheDocument();
    expect(input).toHaveValue("Second");
    expect(core.puts).toBe(1);
    expect(core.saved).toEqual({ ...saved, ...other, name: "Elsewhere" });
  });
});
