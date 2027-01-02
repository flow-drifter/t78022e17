import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import openapi from "@/api/openapi.json";
import { qk } from "@/api/queries/keys";
import { makeQueryClient } from "@/lib/query-client";
import { providerIntentView } from "@/test/feed-core";
import { resolveIntent } from "@/test/lookup-core";
import { GENERATED_ID } from "@/test/generated-id";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { viewOf } from "@/test/net-model";
import { LiveApp } from "./app";
import { copyName } from "./duplicate";

type Rec = Record<string, unknown>;
const list = (path: string, items: unknown[]): Route => ({ method: "GET", path, pure: true, body: { items, next_cursor: null } });

/** Opens the address over `routes` and keeps what the console sends to create a record of `kind`. */
function open(address: string, kind: string, routes: Route[]) {
  const posts: Rec[] = [];
  const { calls } = mockApi([
    ...routes,
    {
      method: "POST",
      path: `/${kind}`,
      status: 201,
      body: ({ body }: Call) => {
        posts.push(body as Rec);
        return { id: (body as Rec).id, entity: body };
      },
    },
  ]);
  window.history.replaceState(null, "", address);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
  return { posts, writes: () => calls.filter((c) => c.method !== "GET" && !c.path.endsWith("/resolve")) };
}

const panel = async (title: string) => (await screen.findByText(title, { selector: "strong" })).closest<HTMLElement>("aside, [role=complementary]")!;
const duplicate = async (noun: string) => fireEvent.click(await screen.findByRole("button", { name: `Duplicate ${noun}` }));
const create = (button: string) => fireEvent.click(screen.getByRole("button", { name: button }));

describe("the name of a copy", () => {
  it("takes the first that no other record has", () => {
    const records = [{ id: "quad9", name: "Quad9" }, { id: "quad9-copy", name: "QUAD9 copy " }];
    expect(copyName({ name: "Cloudflare" }, records)).toBe("Cloudflare copy");
    expect(copyName({ name: "Quad9" }, records)).toBe("Quad9 copy 2");
    expect(copyName({ name: "Quad9 copy" }, records)).toBe("Quad9 copy 2");
    expect(copyName({ name: "x".repeat(128) }, records)).toHaveLength(100);
  });
});

describe("duplicating an upstream group", () => {
  const stored = {
    id: "cloudflare",
    name: "Cloudflare",
    preset: { id: "cloudflare", params: {} },
    exclude: ["v6a"],
    upstreams: ["own-b", "own-a"],
    strategy: "failover",
    proxy: null,
  };
  const view = viewOf("group", stored);
  const effective = view.effective;
  const routes = (groups: unknown[] = [{ ...effective, system: true }]): Route[] => [
    list("/upstream-groups", groups),
    { method: "GET", path: "/upstream-groups/cloudflare/resolved", body: { ...view, stored: { ...stored, system: true } } },
    list("/upstreams", ["own-a", "own-b"].map((id) => ({ id, name: id, protocol: "dot", ip: "192.0.2.1", port: 853, tls_host: "dns.example", operator: "example" }))),
  ];

  it("copies what the group sets, under a name that is free and an ID of its own", async () => {
    const api = open("/upstream-groups/cloudflare/settings", "upstream-groups", routes([{ ...effective, system: true }, { id: "other", name: "Cloudflare copy" }]));
    await duplicate("upstream group");
    const form = within(await panel("Duplicate upstream group"));
    expect(window.location.pathname).toBe("/upstream-groups/cloudflare/duplicate");
    expect(form.getByLabelText("Name")).toHaveValue("Cloudflare copy 2");
    expect(api.writes()).toEqual([]);

    create("Create upstream group");
    expect(await screen.findByText("Upstream group duplicated")).toBeInTheDocument();
    // The preset stays a reference, and `optimistic`, which the original inherits, isn't sent.
    expect(api.posts).toEqual([{ ...stored, id: GENERATED_ID, name: "Cloudflare copy 2" }]);
    expect(api.writes()).toHaveLength(1);
    await waitFor(() => expect(window.location.pathname).toBe(`/upstream-groups/${String(api.posts[0]?.id)}`));
  });

  it("refuses a name that is taken, and goes back to the original by Cancel", async () => {
    const api = open("/upstream-groups/cloudflare/duplicate", "upstream-groups", routes());
    const form = within(await panel("Duplicate upstream group"));
    fireEvent.change(form.getByLabelText("Name"), { target: { value: "cloudflare" } });
    create("Create upstream group");
    expect(await screen.findByText("Another upstream group has this name.")).toBeInTheDocument();
    expect(api.writes()).toEqual([]);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(window.location.pathname).toBe("/upstream-groups/cloudflare/settings"));
    expect(await screen.findByLabelText("Name")).toHaveValue("Cloudflare");
  });

  it("waits until edits are applied or cancelled", async () => {
    open("/upstream-groups/cloudflare/settings", "upstream-groups", routes());
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Edited" } });
    expect(screen.getByRole("button", { name: "Duplicate upstream group" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("button", { name: "Duplicate upstream group" })).toBeEnabled();
  });

  it("opens no form for a group that is gone or can't be read", async () => {
    open("/upstream-groups/gone/duplicate", "upstream-groups", routes());
    expect(await screen.findByText("Upstream group not found")).toBeInTheDocument();
    expect(screen.queryByLabelText("Name")).toBeNull();
    cleanup();

    open("/upstream-groups/cloudflare/duplicate", "upstream-groups", [
      { method: "GET", path: "/upstream-groups/cloudflare/resolved", body: () => reply(503, { error: { code: "unavailable", message: "busy" } }) },
      ...routes(),
    ]);
    expect(await screen.findByText("Could not load upstream group settings")).toBeInTheDocument();
    expect(screen.queryByLabelText("Name")).toBeNull();
    cleanup();

    open("/upstream-groups/cloudflare/duplicate", "upstream-groups", [
      { method: "GET", path: "/upstream-groups/cloudflare/resolved", body: { ...view, stored: "<redacted>" } },
      ...routes(),
    ]);
    expect(await screen.findByText("This upstream group can’t be duplicated now")).toBeInTheDocument();
    expect(screen.queryByText("Duplicate upstream group")).toBeNull();
  });
});

describe("duplicating an upstream", () => {
  const copyOf = (stored: Rec, others: unknown[] = []) => {
    const view = viewOf("upstream", stored);
    return open(`/upstreams/${String(stored.id)}/settings`, "upstreams", [
      list("/upstreams", [view.effective, ...others]),
      { method: "GET", path: `/upstreams/${String(stored.id)}/resolved`, body: view },
    ]);
  };

  it("keeps a preset and what is set over it", async () => {
    const stored = { id: "q9", name: "Quad9", preset: { id: "quad9", params: { transport: "dot", address: "v4a" } }, port: 8853 };
    const api = copyOf(stored);
    await duplicate("upstream");
    await panel("Duplicate upstream");
    expect(screen.getByLabelText("Port")).toHaveValue(8853);
    create("Create upstream");
    expect(await screen.findByText("Upstream duplicated")).toBeInTheDocument();
    expect(api.posts).toEqual([{ ...stored, id: GENERATED_ID, name: "Quad9 copy" }]);
    await waitFor(() => expect(window.location.pathname).toBe(`/upstreams/${String(api.posts[0]?.id)}`));
  });

  it("keeps every setting of one without a preset", async () => {
    const stored = {
      id: "lan", name: "LAN", preset: null, protocol: "doh", ip: "192.0.2.53", port: 8443, tls_host: "dns.example",
      path: "/q", operator: "lan", trust_store: "roots", block_page_ips: ["192.0.2.99"],
    };
    const api = copyOf(stored);
    await duplicate("upstream");
    await panel("Duplicate upstream");
    create("Create upstream");
    expect(await screen.findByText("Upstream duplicated")).toBeInTheDocument();
    expect(api.posts).toEqual([{ ...stored, id: GENERATED_ID, name: "LAN copy" }]);
  });

  it("isn't offered for a member of a group's preset", async () => {
    open("/upstreams/cf--v4a/duplicate", "upstreams", [
      list("/upstreams", [{ id: "cf--v4a", name: "Cloudflare 1", owner: "cf", protocol: "dot", ip: "1.1.1.1" }]),
      { method: "GET", path: "/upstreams/cf--v4a/resolved", body: viewOf("upstream", { id: "cf--v4a", name: "Cloudflare 1" }) },
    ]);
    expect(await screen.findByText("Managed by upstream group")).toBeInTheDocument();
    expect(screen.queryByText("Duplicate upstream")).toBeNull();
  });
});

describe("duplicating a bundle", () => {
  it("copies its settings and members, and none of its state or Picket's switches", async () => {
    const settings = {
      purpose: "block",
      description: "For the children",
      feeds: [{ feed: "manual", tier: "hot" }, { feed: "ads", rule_types: ["dns"] }],
      hot_max_mib: 64,
      ignore: { bundle: null },
      max_shard_keys: 5000,
      pattern_budget_mib: 100,
    };
    // `picket` and `picket_off` say which entries of a system bundle are Picket's. An admin's bundle has neither.
    const bundle = { id: "kids", name: "Kids", ...settings, system: true, revision: "0".repeat(32), trial_profile: "teens", picket: ["ads"], picket_off: ["off"] };
    // A new setting of bundles has to be copied too, or to be named here as state.
    const state = ["id", "name", "system", "revision", "trial_profile", "picket", "picket_off"];
    expect(new Set(Object.keys(openapi.components.schemas.BundleDef.properties))).toEqual(new Set([...Object.keys(settings), ...state]));

    const api = open("/bundles/kids/settings", "bundles", [
      list("/bundles", [bundle, { id: "other", name: "Kids copy" }]),
      list("/feeds", ["manual", "ads", "off"].map((id) => ({ id, name: `Feed ${id}`, format: "adblock", enabled: true }))),
    ]);
    await duplicate("bundle");
    const form = within(await panel("Duplicate bundle"));
    expect(form.getByLabelText("Name")).toHaveValue("Kids copy 2");
    expect(form.getByLabelText("Memory cap (MiB)")).toHaveValue(64);
    fireEvent.click(await form.findByRole("button", { name: /^Feed ads/ }));
    expect(form.getByRole("button", { name: "Remove from bundle" })).toBeInTheDocument();
    expect(form.queryByRole("switch")).toBeNull();
    expect(form.getByRole("button", { name: "Add Feed off" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete bundle" })).toBeNull();

    create("Create bundle");
    expect(await screen.findByText("Bundle duplicated")).toBeInTheDocument();
    const id = String(api.posts[0]?.id);
    expect(id).toMatch(/^[0-9a-f-]{36}$/);
    expect(api.posts).toEqual([{ ...settings, id, name: "Kids copy 2" }]);
    await waitFor(() => expect(window.location.pathname).toBe(`/bundles/${id}`));
  });

  it("refuses a name that is taken, and saves what was changed in the form", async () => {
    const api = open("/bundles/kids/duplicate", "bundles", [
      list("/bundles", [{ id: "kids", name: "Kids", purpose: "allow", feeds: [{ feed: "manual" }] }]),
      list("/feeds", [{ id: "manual", name: "Manual", format: "adblock", enabled: true }]),
    ]);
    const form = within(await panel("Duplicate bundle"));
    fireEvent.change(form.getByLabelText("Name"), { target: { value: "Kids" } });
    create("Create bundle");
    expect(await screen.findByText("Another bundle has this name.")).toBeInTheDocument();
    fireEvent.change(form.getByLabelText("Name"), { target: { value: "Guests" } });
    fireEvent.click(await form.findByRole("button", { name: /^Manual/ }));
    fireEvent.click(form.getByRole("button", { name: "Remove from bundle" }));
    create("Create bundle");
    expect(await screen.findByText("Bundle duplicated")).toBeInTheDocument();
    expect(api.posts).toMatchObject([{ name: "Guests", purpose: "allow", feeds: [] }]);
  });
});

describe("duplicating a lookup provider", () => {
  const routes = (stored: Rec): Route[] => [
    list("/lookup-providers", [resolveIntent(stored).effective]),
    { method: "GET", path: `/lookup-providers/${String(stored.id)}/resolved`, body: resolveIntent(stored) },
    list("/secrets", [{ name: "key" }]),
    list("/upstream-groups", [{ id: "quad9", name: "Quad9", upstreams: ["q9"] }]),
    list("/upstreams", [{ id: "q9", name: "Quad9", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9" }]),
  ];

  it("copies what is set, with new IDs for the DNS verdict rules, and none of its state", async () => {
    const stored = {
      id: "q9", name: "Quad9", module: "dns", preset: { id: "quad9", params: {} }, category: "privacy",
      config: {
        servers: { group: "quad9" },
        rules: [{ id: "1".repeat(32), verdict: "block", when: { rcode: ["NXDOMAIN"] } }, { id: "2".repeat(32), verdict: "clean", when: { rcode: ["NOERROR"] } }],
      },
      scope: { exclude_bundles: ["lookup-exclude"] }, limits: { rps: 5 },
      cache_generation: "00000000000000aa", last_self_test: { at: "2026-12-31T10:00:00Z", result: "pass" },
    };
    const { cache_generation: _generation, last_self_test: _test, ...settings } = stored;
    const api = open("/lookup-providers/q9/settings", "lookup-providers", routes(stored));
    await duplicate("lookup provider");
    const form = within(await panel("Duplicate lookup provider"));
    expect(form.getByLabelText("Name")).toHaveValue("Quad9 copy");
    expect(form.queryByText("Clear cached verdicts on save")).toBeNull();
    create("Create provider");
    expect(await screen.findByText("Lookup provider duplicated")).toBeInTheDocument();

    const sent = api.posts[0] as typeof settings;
    const ids = sent.config.rules.map((rule) => rule.id);
    expect(new Set([...ids, ...stored.config.rules.map((rule) => rule.id)]).size).toBe(4);
    expect(sent.id).toMatch(/^[0-9a-f-]{36}$/);
    expect(sent).toEqual({
      ...settings, id: sent.id, name: "Quad9 copy",
      config: { ...stored.config, rules: stored.config.rules.map((rule, i) => ({ ...rule, id: ids[i] })) },
    });
    await waitFor(() => expect(window.location.pathname).toBe(`/lookup-providers/${sent.id}`));
  });

  it("copies the rules of a plugin as they are", async () => {
    const stored = { id: "names", name: "Names", module: "name_check", preset: null, config: { rules: ["spam", "phishing"] } };
    const schema = { type: "object", properties: { rules: { type: "array", items: { type: "string" }, title: "Rules" } } };
    const api = open("/lookup-providers/names/duplicate", "lookup-providers", [
      { method: "GET", path: "/lookup-modules", body: [{ id: "name_check", plugin: true, waiting: null, config_schema: schema, presets: [] }] },
      ...routes(stored),
    ]);
    await panel("Duplicate lookup provider");
    create("Create provider");
    expect(await screen.findByText("Lookup provider duplicated")).toBeInTheDocument();
    expect(api.posts).toMatchObject([{ name: "Names copy", module: "name_check", config: stored.config }]);
  });

  const http = (headers: Rec, url = "https://api.example/{domain}") => ({
    id: "risk", name: "Risk", module: "http_json", preset: null, dns_group: "quad9",
    config: { method: "GET", url, headers, verdict: { path: "$.score", block_if: ">= 7" } },
  });

  it("refers to the same stored secret", async () => {
    const stored = http({ "X-Key": "${secret:key}" });
    const api = open("/lookup-providers/risk/duplicate", "lookup-providers", routes(stored));
    await panel("Duplicate lookup provider");
    expect(screen.queryByText("Enter these values again")).toBeNull();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: " risk " } });
    create("Create provider");
    expect((await screen.findAllByText("Another lookup provider has this name.")).length).toBeGreaterThan(0);
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Risk two" } });
    create("Create provider");
    expect(await screen.findByText("Lookup provider duplicated")).toBeInTheDocument();
    expect(api.posts).toMatchObject([{ name: "Risk two", config: { headers: { "X-Key": "${secret:key}" } } }]);
  });

  it("asks again for what Core keeps hidden, and never sends the placeholder", async () => {
    const api = open("/lookup-providers/risk/duplicate", "lookup-providers", routes(http({ "X-Key": "<redacted>" }, "https://api.example/{domain}?apikey=<redacted>")));
    await panel("Duplicate lookup provider");
    expect(screen.getByText("Enter these values again").closest(".note")).toHaveTextContent("url, headers › X-Key");
    expect(document.body).not.toHaveTextContent("<redacted>");
    create("Create provider");
    await waitFor(() => expect(screen.getAllByRole("alert").length).toBeGreaterThan(0));
    fireEvent.change(screen.getByLabelText("URL template"), { target: { value: "https://api.example/{domain}" } });
    create("Create provider");
    expect((await screen.findAllByText("Enter a value for headers › X-Key.")).length).toBeGreaterThan(0);
    expect(api.writes()).toEqual([]);
    fireEvent.change(screen.getByLabelText("Header 1 value"), { target: { value: "${secret:key}" } });
    create("Create provider");
    expect(await screen.findByText("Lookup provider duplicated")).toBeInTheDocument();
    expect(api.posts).toMatchObject([{ config: { url: "https://api.example/{domain}", headers: { "X-Key": "${secret:key}" } } }]);
  });
});

describe("duplicating a feed provider", () => {
  const stored = {
    id: "lists", name: "Lists", module: "github", preset: null, enabled: false,
    config: { owner: "example", repo: "lists", token: "${secret:key}" },
    trigger: { kind: "sqs", queue: "pushes", match: [], backstop: "2h" },
    files: [{ match: "ads.txt", feed: { format: "adblock" } }, { match: "lists/*.txt", feed: { format: "adblock" } }],
    exclude: ["LICENSE"], proxy: "gateway", trust_store: "roots",
  };
  const routes = (intent: Rec = stored): Route[] => [
    list("/feed-providers", [{ ...providerIntentView(intent).effective, system: true }]),
    { method: "GET", path: "/feed-providers/lists/resolved", body: { ...providerIntentView(intent), stored: { ...intent, system: true } } },
    list("/feeds", [{ id: "ads", name: "Ads", provider: "lists", file: "ads.txt" }, { id: "own", name: "Own", provider: null }]),
    list("/secrets", [{ name: "key" }]),
    list("/sqs-queues", [{ id: "pushes", name: "Pushes" }]),
    list("/proxies", [{ id: "gateway", name: "Gateway" }]),
    list("/trust-stores", [{ id: "roots", name: "Roots" }]),
  ];

  it("copies its source, schedule, secret and exclusions, and leaves the feeds to the original", async () => {
    const api = open("/feed-providers/lists/settings", "feed-providers", routes());
    await duplicate("feed provider");
    const form = within(await panel("Duplicate feed provider"));
    expect(form.getByLabelText("Name")).toHaveValue("Lists copy");
    const note = form.getByText("The copy starts without feeds").closest(".note");
    expect(note).toHaveTextContent("Lists keeps its 1 feed.");
    expect(note).toHaveTextContent("lists/*.txt");
    create("Create provider");
    expect(await screen.findByText("Feed provider duplicated")).toBeInTheDocument();
    const id = String(api.posts[0]?.id);
    expect(id).toMatch(/^[0-9a-f-]{36}$/);
    expect(api.posts).toEqual([{ ...stored, id, name: "Lists copy", files: [] }]);
    // Nothing else is written: no feed, no bundle, and not the original.
    expect(api.writes()).toHaveLength(1);
    await waitFor(() => expect(window.location.pathname).toBe(`/feed-providers/${id}`));
  });

  it("shows what Core answers, and not what the list of providers had before", async () => {
    // Somebody has removed the proxy, and renamed the provider, since the list was read.
    const view = providerIntentView(stored);
    const { proxy: _, ...effective } = view.effective;
    const { proxy: __, ...intent } = stored;
    open("/feed-providers/lists/duplicate", "feed-providers", [
      list("/feed-providers", [{ ...view.effective, name: "Before", proxy: "gateway" }]),
      { method: "GET", path: "/feed-providers/lists/resolved", body: { ...view, stored: intent, effective } },
      list("/feeds", []),
      list("/proxies", [{ id: "gateway", name: "Gateway", reachable_from: { core: true, edges: "all" } }]),
    ]);
    const form = within(await panel("Duplicate feed provider"));
    expect(await form.findByRole("combobox", { name: "Proxy" })).toHaveTextContent("Direct HTTPS");
    expect(form.getByLabelText("Name")).toHaveValue("Lists copy");
  });

  it("keeps the preset as a reference, and takes a pattern typed for the copy", async () => {
    const preset = { id: "lists", name: "Lists", module: "emerging_threats", preset: { id: "et-open" }, files: [] };
    const view = providerIntentView({ ...preset, preset: null });
    const api = open("/feed-providers/lists/duplicate", "feed-providers", [
      list("/feed-providers", [{ ...(view.effective), preset: preset.preset }]),
      { method: "GET", path: "/feed-providers/lists/resolved", body: { ...view, stored: preset } },
      list("/feeds", []),
    ]);
    await panel("Duplicate feed provider");
    create("Create provider");
    expect(await screen.findByText("Feed provider duplicated")).toBeInTheDocument();
    expect(api.posts).toEqual([{ ...preset, id: api.posts[0]?.id, name: "Lists copy" }]);
  });

  it("marks no credential as optional that the copy needs", async () => {
    open("/feed-providers/lists/duplicate", "feed-providers", routes({ ...stored, config: { ...stored.config, token: "<redacted>" } }));
    const form = within(await panel("Duplicate feed provider"));
    expect(await form.findByRole("combobox", { name: "Credential secret" })).toBeInTheDocument();
    expect(form.getByText("GitHub token secret")).not.toHaveTextContent("(optional)");
    expect(form.getByRole("textbox", { name: "Branch (optional)" })).toBeInTheDocument();
  });

  it("marks no credential of a plugin as optional that the copy needs", async () => {
    const properties = { key: { type: "string", format: "password", title: "Access key" }, note: { type: "string", title: "Note" } };
    open("/feed-providers/lists/duplicate", "feed-providers", [
      { method: "GET", path: "/download-modules", body: [{ id: "example_list", lists_files: true, formats: ["plain"], plugin: true, waiting: null, config_schema: { type: "object", properties } }] },
      ...routes({ ...stored, module: "example_list", config: { key: "<redacted>" } }),
    ]);
    const form = within(await panel("Duplicate feed provider"));
    expect(await form.findByRole("combobox", { name: "Access key" })).toBeInTheDocument();
    expect(form.getByRole("textbox", { name: "Note (optional)" })).toBeInTheDocument();
  });

  it("asks again for what Core keeps hidden, and refuses a name that is taken", async () => {
    const intent = { ...stored, module: "http", config: { url: "https://lists.example/a.txt", headers: { Authorization: "<redacted>" } } };
    const api = open("/feed-providers/lists/duplicate", "feed-providers", routes(intent));
    const form = within(await panel("Duplicate feed provider"));
    expect(form.getByText("Enter these values again").closest(".note")).toHaveTextContent("headers › Authorization");
    create("Create provider");
    expect(await screen.findByText("Enter a value for headers › Authorization.")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("combobox", { name: "Credential secret" }));
    const key = await screen.findByRole("option", { name: "key" });
    fireEvent.pointerDown(key);
    fireEvent.mouseUp(key);
    fireEvent.click(key);
    fireEvent.change(form.getByLabelText("Name"), { target: { value: "Lists" } });
    create("Create provider");
    expect((await screen.findAllByText("Another feed provider has this name.")).length).toBeGreaterThan(0);
    expect(api.writes()).toEqual([]);
    fireEvent.change(form.getByLabelText("Name"), { target: { value: "More lists" } });
    create("Create provider");
    expect(await screen.findByText("Feed provider duplicated")).toBeInTheDocument();
    expect(JSON.stringify(api.posts)).toContain("${secret:key}");
    expect(JSON.stringify(api.posts)).not.toContain("redacted");
  });
});

describe("duplicating a forward zone", () => {
  const home = { id: "home", zone: "home.arpa", group: "lan", fallback: "default" };
  const routes = [
    list("/forward-zones", [home, { id: "lab-example", zone: "example.net", group: "lan", fallback: "none" }]),
    list("/upstream-groups", [{ id: "lan", name: "LAN", upstreams: [] }]),
    list("/profiles", [{ id: "kids", name: "Kids", upstream_group: "lan", forward_zones: ["home"] }]),
  ];

  it("keeps the group and the fallback, and asks for the domain", async () => {
    const api = open("/forward-zones/home/settings", "forward-zones", routes);
    await duplicate("forward zone");
    const form = within(await panel("Duplicate forward zone"));
    expect(window.location.pathname).toBe("/forward-zones/home/duplicate");
    expect(form.getByLabelText("DNS zone")).toHaveValue("");
    expect(form.queryByLabelText("ID")).toBeNull();
    expect(form.getByText(/Profiles that use home\.arpa keep the original\./)).toBeInTheDocument();
    create("Create forward zone");
    expect(await screen.findByText("Enter a DNS zone, such as home.arpa or 2.0.192.in-addr.arpa.")).toBeInTheDocument();
    expect(api.writes()).toEqual([]);

    fireEvent.change(form.getByLabelText("DNS zone"), { target: { value: "2.0.192.in-addr.arpa" } });
    create("Create forward zone");
    expect(await screen.findByText("Forward zone duplicated")).toBeInTheDocument();
    expect(api.posts).toEqual([{ id: GENERATED_ID, zone: "2.0.192.in-addr.arpa", group: "lan", fallback: "default" }]);
    // No profile is changed.
    expect(api.writes()).toHaveLength(1);
    await waitFor(() => expect(window.location.pathname).toBe(`/forward-zones/${String(api.posts[0]?.id)}`));
  });

  it("takes the original's domain too, which another profile can send elsewhere", async () => {
    const api = open("/forward-zones/home/duplicate", "forward-zones", [list("/forward-zones", [{ ...home, id: "home-arpa" }]), ...routes]);
    // The address names a zone that isn't there.
    expect(await screen.findByText("Forward zone not found")).toBeInTheDocument();
    expect(api.writes()).toEqual([]);
    cleanup();

    const again = open("/forward-zones/home-arpa/duplicate", "forward-zones", [list("/forward-zones", [{ ...home, id: "home-arpa" }]), ...routes]);
    const form = within(await panel("Duplicate forward zone"));
    fireEvent.change(form.getByLabelText("DNS zone"), { target: { value: "home.arpa" } });
    create("Create forward zone");
    expect(await screen.findByText("Forward zone duplicated")).toBeInTheDocument();
    expect(again.posts).toMatchObject([{ id: GENERATED_ID, zone: "home.arpa" }]);
  });
});

describe("duplicating a proxy", () => {
  const egress = {
    id: "egress", name: "Egress", protocol: "https", address: "192.0.2.10:3128",
    reachable_from: { core: false, edges: ["gw-1"] },
    authentication: { username: "picket", password_secret: "${secret:key}" },
    tls_server_name: "proxy.example", trust_store: "roots",
  };
  const routes = (proxy: Rec = egress): Route[] => [
    list("/proxies", [proxy, { id: "egress-copy", name: "Other", address: "192.0.2.11:3128" }]),
    list("/trust-stores", [{ id: "roots", name: "Roots" }]),
    list("/secrets", [{ name: "key" }]),
  ];

  it("copies every setting and refers to the same stored secret", async () => {
    const api = open("/proxies/egress/settings", "proxies", routes());
    await duplicate("proxy");
    const form = within(await panel("Duplicate proxy"));
    expect(form.getByLabelText("Name")).toHaveValue("Egress copy");
    expect(form.queryByLabelText("ID")).toBeNull();
    create("Create proxy");
    expect(await screen.findByText("Proxy duplicated")).toBeInTheDocument();
    expect(api.posts).toEqual([{ ...egress, id: GENERATED_ID, name: "Egress copy" }]);
    // Nothing that uses the original is changed, and the copy isn't tested.
    expect(api.writes()).toHaveLength(1);
    await waitFor(() => expect(window.location.pathname).toBe(`/proxies/${String(api.posts[0]?.id)}`));
  });

  it("copies the client certificate of an mTLS tunnel with its key's secret", async () => {
    const certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
    const relay = { ...egress, protocol: "mtls_tunnel", reachable_from: { core: true, edges: "all" }, authentication: { client_certificate: certificate, client_key_secret: "${secret:key}" } };
    const api = open("/proxies/egress/duplicate", "proxies", routes(relay));
    await panel("Duplicate proxy");
    create("Create proxy");
    expect(await screen.findByText("Proxy duplicated")).toBeInTheDocument();
    expect(api.posts).toEqual([{ ...relay, id: GENERATED_ID, name: "Egress copy" }]);
  });

  it("discards a private key that is pasted with the client certificate", async () => {
    const certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    const relay = { ...egress, protocol: "mtls_tunnel", authentication: { client_certificate: certificate, client_key_secret: "${secret:key}" } };
    open("/proxies/egress/duplicate", "proxies", routes(relay));
    await panel("Duplicate proxy");
    const field = screen.getByLabelText("Client certificate (PEM)");
    const key = "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n";
    fireEvent.change(field, { target: { value: certificate + key } });
    expect(field).toHaveValue(certificate);
    expect(screen.getByText(/That text holds a private key, so it was discarded/)).toBeInTheDocument();
    fireEvent.change(field, { target: { value: certificate.replace("AAAA", "BBBB") } });
    expect(screen.queryByText(/private key, so it was discarded/)).toBeNull();
  });

  const discardKey = async () => {
    const certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    const relay = { ...egress, protocol: "mtls_tunnel", authentication: { client_certificate: certificate, client_key_secret: "${secret:key}" } };
    const api = open("/proxies/egress/duplicate", "proxies", routes(relay));
    await panel("Duplicate proxy");
    const key = "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n";
    fireEvent.change(screen.getByLabelText("Client certificate (PEM)"), { target: { value: key } });
    return { api, relay };
  };

  const choose = async (protocol: string) => {
    const trigger = screen.getByRole("combobox", { name: "Protocol" });
    fireEvent.click(trigger);
    const option = await screen.findByRole("option", { name: protocol });
    fireEvent.pointerDown(option);
    fireEvent.mouseDown(option);
    fireEvent.click(option);
    await waitFor(() => expect(trigger).toHaveTextContent(protocol));
  };

  it("refuses to save once after a key was discarded, and then saves with the certificate that was there", async () => {
    const { api, relay } = await discardKey();
    // The message is about the certificate, which the other protocols only hide.
    await choose("HTTPS");
    expect(screen.queryByText(/That text holds a private key/)).toBeNull();
    await choose("mTLS tunnel");
    create("Create proxy");
    await screen.findByText("Could not create proxy");
    expect(screen.getByText(/That text holds a private key, so it was discarded/)).toBeInTheDocument();
    expect(api.writes()).toEqual([]);
    create("Create proxy");
    expect(await screen.findByText("Proxy duplicated")).toBeInTheDocument();
    expect(api.posts).toEqual([{ ...relay, id: GENERATED_ID, name: "Egress copy" }]);
  });

  it("saves at once after a key was discarded if the proxy then uses no client certificate", async () => {
    const { api } = await discardKey();
    await choose("HTTPS");
    create("Create proxy");
    expect(await screen.findByText("Proxy duplicated")).toBeInTheDocument();
    expect(api.posts).toMatchObject([{ protocol: "https" }]);
  });

  it("asks for a password that isn't a stored secret, and refuses a name that is taken", async () => {
    const api = open("/proxies/egress/duplicate", "proxies", routes({ ...egress, authentication: { username: "picket", password_secret: "<redacted>" } }));
    const form = within(await panel("Duplicate proxy"));
    fireEvent.change(form.getByLabelText("Name"), { target: { value: "egress" } });
    create("Create proxy");
    expect(await screen.findByText("Select a secret holding the proxy password.")).toBeInTheDocument();
    expect(screen.getByText("Another proxy has this name.")).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent("<redacted>");
    expect(api.writes()).toEqual([]);
  });
});

describe("a new profile", () => {
  it("doesn't become another one when its ID was taken since the name was typed", async () => {
    const profiles = [{ id: "guests", name: "Guests" }];
    const qc = makeQueryClient({ retry: false });
    const api = mockApi([
      { method: "GET", path: "/profiles", body: () => ({ items: [...profiles], next_cursor: null }) },
      { method: "POST", path: "/profiles", body: {} },
    ]);
    window.history.replaceState(null, "", "/profiles/new");
    render(<LiveApp queryClient={qc} />);
    const name = await screen.findByLabelText("Profile name");
    await waitFor(() => expect(qc.getQueryData(qk.config("profiles"))).toBeDefined());
    fireEvent.change(name, { target: { value: "Guests" } });
    expect(screen.getByLabelText("DNS name")).toHaveValue("guests-2");
    fireEvent.change(name, { target: { value: "Attic" } });
    expect(screen.getByLabelText("DNS name")).toHaveValue("attic");

    profiles.push({ id: "attic", name: "Attic" });
    await act(() => qc.invalidateQueries({ queryKey: qk.config("profiles") }));
    await within(screen.getByRole("table", { name: "Profiles" })).findByText("Attic");
    fireEvent.click(screen.getByRole("button", { name: "Create profile" }));
    expect(await screen.findByText(/There is a profile with the ID attic now/)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/profiles")).toEqual([]);
  });
});

describe("duplicating a profile", () => {
  it("suggests a name and an ID that are free", async () => {
    const kids = { id: "kids", name: "Kids", upstream_group: "cloudflare" };
    open("/profiles/kids/duplicate", "profiles", [
      list("/profiles", [kids, { id: "other", name: "Kids copy" }, { id: "kids-copy-2", name: "Guests" }]),
      { method: "GET", path: "/profiles/kids/resolved", body: { revision: "r1", stored: kids, inherited: {}, effective: kids } },
    ]);
    expect(await screen.findByLabelText("Profile name")).toHaveValue("Kids copy 2");
    expect(screen.getByLabelText("DNS name")).toHaveValue("kids-copy-2-2");
  });

  it("isn't made twice when the answer to the first try was lost", async () => {
    const kids = { id: "kids", name: "Kids", upstream_group: "cloudflare" };
    const profiles: { id: string; name: string }[] = [kids];
    const made: unknown[] = [];
    mockApi([
      { method: "GET", path: "/profiles", body: () => ({ items: [...profiles], next_cursor: null }) },
      { method: "GET", path: "/profiles/kids/resolved", body: { revision: "r1", stored: kids, inherited: {}, effective: kids } },
      {
        method: "POST",
        path: "/profiles",
        refuses: true,
        body: ({ body }: Call) => {
          made.push((body as Rec).id);
          profiles.push({ id: "kids-copy", name: "Kids copy" });
          return reply(503, { error: { code: "unavailable", message: "the answer was lost" } });
        },
      },
    ]);
    window.history.replaceState(null, "", "/profiles/kids/duplicate");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    fireEvent.click(await screen.findByRole("button", { name: "Create profile" }));
    await within(screen.getByRole("table", { name: "Profiles" })).findByText("Kids copy");
    fireEvent.click(await screen.findByRole("button", { name: "Create profile" }));
    expect(await screen.findByText(/There is a profile with the ID kids-copy now/)).toBeInTheDocument();
    expect(made).toEqual(["kids-copy"]);
  });

  it("copies what was saved last, and nothing while that can't be read", async () => {
    let kids = { id: "kids", name: "Kids", upstream_group: "cloudflare" };
    let fails = false;
    mockApi([
      { path: "/profiles", pure: true, body: () => ({ items: [kids], next_cursor: null }) },
      {
        path: "/profiles/kids/resolved",
        refuses: true,
        body: () => (fails ? reply(503, { error: { code: "unavailable", message: "busy" } }) : { revision: "r1", stored: kids, inherited: {}, effective: kids }),
      },
    ]);
    window.history.replaceState(null, "", "/profiles/kids/settings");
    const qc = makeQueryClient({ retry: false });
    render(<LiveApp queryClient={qc} />);
    await screen.findByRole("button", { name: "Duplicate profile" });

    // Another name was saved, and the read after the save fails.
    kids = { ...kids, name: "Teens" };
    fails = true;
    await act(() => qc.invalidateQueries());
    expect(await screen.findByText("This profile can’t be duplicated now")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Duplicate profile" })).toBeNull();

    fails = false;
    await act(() => qc.invalidateQueries());
    await duplicate("profile");
    expect(await screen.findByLabelText("Profile name")).toHaveValue("Teens copy");
  });
});
