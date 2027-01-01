// The global search finds the settings of bundles, providers, upstreams and the like, and opens them.
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, type Call, type Route } from "@/test/mock-api";
import { livePathOf, type Page } from "../../console/routes";
import { revealSetting } from "../../console/setting-focus";
import { LiveApp } from "./app";
import { buildFinderResults, collectChosenSettingTargets, LIVE_INDEXED_SETTINGS, type FinderData } from "./finder-index";
import { makeProviderStatus, makeProxy, makeSecret } from "./provider-test-helpers";

const list = (items: unknown) => ({ items, next_cursor: null });
const provider = (id: string, module: string, config: object) => ({ id, name: `From ${id}`, module, enabled: true, trigger: { kind: "dynamic" }, config });

const DATA = {
  bundles: [{ id: "ads", name: "Ads", purpose: "block", feeds: [] }, { id: "safe", name: "Safe", purpose: "allow", feeds: [] }, { id: "rules", name: "Rules", purpose: "ids", feeds: [] }],
  providers: [
    provider("hub", "github", { owner: "o", repo: "r" }),
    provider("lab", "gitlab", { project: "g/p" }),
    provider("et", "emerging_threats", {}),
    provider("am", "alphamountain_threat_1000", {}),
    provider("web", "http", { url: "https://lists.example/a.txt" }),
    provider("misp", "misp", { url: "https://misp.example" }),
  ],
  upstreams: [
    { id: "doh", name: "DoH server", protocol: "doh", ip: "192.0.2.1", port: 443, tls_host: "dns.example", path: "/q", operator: "example" },
    { id: "q9", name: "Quad9", preset: { id: "quad9", params: {} }, protocol: "udp", ip: "192.0.2.2", port: 53, operator: "quad9" },
    { id: "g--v4a", name: "Member", owner: "g", protocol: "dot", ip: "192.0.2.3", port: 853, operator: "quad9" },
  ],
  groups: [{ id: "g", name: "Group", upstreams: ["doh"], strategy: "fastest" }],
  zones: [{ id: "z", zone: "home.arpa", group: "g", fallback: "none" }],
  stores: [{ id: "ca", name: "Lab CA", mozilla_roots: true, pem: "", certificates: [] }],
  proxies: [
    makeProxy({ id: "relay", name: "Relay", protocol: "mtls_tunnel" }),
    makeProxy({ id: "hidden", name: "Hidden login", protocol: "https", authentication: { username_secret: "${secret:key}", password_secret: "${secret:key}" } }),
    makeProxy({ id: "login", name: "Login", protocol: "https", authentication: { username: "picket", password_secret: "${secret:key}" } }),
  ],
  secrets: [makeSecret({ name: "key" }), makeSecret({ name: "vault", source: "file" })],
  queues: [
    { id: "q", name: "Queue", queue_url: "https://sqs.eu-west-1.amazonaws.com/123456789012/q", access_key_id: "AKIAIOSFODNN7EXAMPLE", secret_access_key: "${secret:key}" },
    { id: "q2", name: "Other queue", queue_url: "https://sqs.eu-west-1.amazonaws.com/123456789012/q2", access_key_id: "${secret:key}", secret_access_key: "${secret:key}" },
  ],
  downloadModules: [{ id: "github", name: "GitHub", lists_files: true }],
} as unknown as FinderData;

const PATHS = {
  bundles: "/bundles", providers: "/feed-providers", upstreams: "/upstreams", groups: "/upstream-groups", zones: "/forward-zones",
  stores: "/trust-stores", proxies: "/proxies", secrets: "/secrets", queues: "/sqs-queues",
} as const;
const RESOLVED = new RegExp(`^(${PATHS.providers}|${PATHS.upstreams}|${PATHS.groups})/([^/]+)/resolved$`);

const routes: Route[] = [
  ...Object.entries(PATHS).map(([kind, path]) => ({ path, body: list(DATA[kind as keyof typeof PATHS]) })),
  {
    path: RESOLVED,
    body: ({ path }: Call) => {
      const [, kind, id] = RESOLVED.exec(path) ?? [];
      const records = Object.entries(PATHS).flatMap(([key, of]) => (of === kind ? (DATA[key as keyof typeof PATHS] as { id?: string }[]) : []));
      const stored = records.find((record) => record.id === id);
      return { stored, effective: stored, inherited: {}, provenance: {}, chain: [], revision: "1" };
    },
  },
  {
    path: /^\/feed-providers\/[^/]+\/status$/,
    body: ({ path }: Call) => {
      const id = path.split("/")[2] ?? "";
      return makeProviderStatus({ provider: id, name: id, lists_files: id === "hub" });
    },
  },
];

/** Who has each setting, by the page and the record. */
function settingsOfRecords() {
  const found = new Map<string, { page: Page; id: string; tab?: string; fields: string[] }>();
  for (const { page, field, name = field } of LIVE_INDEXED_SETTINGS.resource) {
    if (!Object.hasOwn(PATHS, page)) continue;
    const hit = buildFinderResults(name, DATA).find((r) => r.page === page && r.setting?.name === name)?.setting;
    expect(hit, `${page}: ${name}`).toBeDefined();
    for (const { id = "", tab } of collectChosenSettingTargets(hit!, "")) {
      const key = `${page}/${id}/${tab}`;
      const record = found.get(key) ?? { page, id, tab, fields: [] };
      record.fields.push(field);
      found.set(key, record);
    }
  }
  return [...found.values()];
}

it("offers a setting only for the records that have it", () => {
  const records = settingsOfRecords();
  const fieldsOf = (id: string, tab = "Settings") => records.find((r) => r.id === id && r.tab === tab)?.fields;
  expect(fieldsOf("ads")).toEqual(["Memory cap (MiB)", "Ignore bundle", "Pattern budget (MiB)"]);
  expect(fieldsOf("rules")).toBeUndefined();
  expect(fieldsOf("rules", "Feeds")).toEqual(["Feeds"]);
  expect(fieldsOf("q9")).toEqual(["Preset", "Protocol", "IP address", "Port"]);
  // Set in its group, and in its source.
  expect(fieldsOf("g--v4a")).toBeUndefined();
  expect(fieldsOf("vault")).toBeUndefined();
});

it("offers additional profiles once there are some", () => {
  const unifiClients = [{ edge: "e1", id: "c1", generation: "1", mac: "02:00:00:00:00:01", name: "Tablet", profiles: [], allowed: [], effective: [] }];
  const clients = (...profiles: object[]) =>
    buildFinderResults("Additional profiles", { unifiClients, profiles }).find((r) => r.page === "clients")?.setting?.targets;
  expect(clients({ id: "default", name: "Default" })).toBeUndefined();
  expect(clients({ id: "default", name: "Default" }, { id: "kids", name: "Kids" })?.map((t) => t.name)).toEqual(["Tablet"]);
});

it("offers the file patterns where a provider has or can have them", () => {
  const found = (provider: object) =>
    buildFinderResults("files to add", { providers: [{ id: "p", name: "P", ...provider }], downloadModules: DATA.downloadModules }).some((r) => r.setting?.field === "Files to add");
  expect(found({ module: "github" })).toBe(true);
  expect(found({ module: "http", config: { archive: "tar" } })).toBe(true);
  expect(found({ module: "http", files: [{ match: "lists/*.txt" }] })).toBe(true);
  expect(found({ module: "http", files: [{ match: "response" }] })).toBe(false);
});

it("opens a list at its first control that works", () => {
  render(<fieldset aria-label="Verdict rules"><button type="button" disabled>Move up</button><select aria-label="Verdict" /></fieldset>);
  expect(revealSetting(document.body, "Verdict rules")).toBe(true);
  expect(screen.getByRole("combobox", { name: "Verdict" })).toHaveFocus();
});

it("leaves out a field that the form doesn't have, as there is nothing to choose", () => {
  const fields = (data: Partial<FinderData>, term: string) => buildFinderResults(term, data).filter((r) => r.setting).map((r) => r.setting?.field);
  const profiles = [{ id: "default", name: "Default" }] as FinderData["profiles"];
  const bare = { profiles };
  expect(fields(bare, "bundles")).toEqual([]);
  expect(fields(bare, "lookup providers")).toEqual([]);
  const full = { profiles, bundles: DATA.bundles, lookups: [{ id: "l", name: "Lookup", module: "dns" }] as FinderData["lookups"] };
  expect(fields(full, "bundles")).toEqual(expect.arrayContaining(["Allow bundles", "Block bundles", "Trial bundles"]));
  expect(fields(full, "lookup providers")).toContain("Lookup providers");
  // The group has the only upstream that it could take.
  expect(fields({ upstreams: DATA.upstreams?.filter(({ id }) => id !== "q9"), groups: DATA.groups }, "add upstream")).toEqual([]);
  expect(fields({ upstreams: DATA.upstreams, groups: DATA.groups }, "add upstream")).toEqual(["Add upstream"]);
  const networks = [{ id: "n", edge: "gw", name: "Home", enabled: true, purpose: "corporate" }] as unknown as FinderData["networks"];
  const binding = (additional: boolean) => [{ id: "b", edge: "gw", object: "n", profile: "default", additional }] as unknown as FinderData["networkBindings"];
  const two = [...(profiles ?? []), { id: "kids", name: "Kids" }] as FinderData["profiles"];
  expect(fields({ networks, profiles: two, networkBindings: binding(true) }, "additional profiles")).toEqual([]);
  expect(fields({ networks, profiles: two, networkBindings: binding(false) }, "additional profiles")).toEqual(["Additional profiles"]);
});

it.each(Object.keys(PATHS) as Page[])("finds only settings that the forms have: %s", async (of) => {
  for (const { page, id, tab, fields } of settingsOfRecords().filter((r) => r.page === of && r.tab === "Settings")) {
    mockApi(routes);
    window.history.replaceState(null, "", livePathOf({ page, id, tab, search: "" }));
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    const panel = await screen.findByRole("complementary", { name: "Details" });
    await waitFor(() => expect(fields.filter((field) => !revealSetting(panel, field)), id).toEqual([]));
    cleanup();
  }
});

it("opens what a profile takes its bundles, zones and lookups from, and the rules of a lookup provider", async () => {
  const profile = { id: "kids", name: "Kids", upstream_group: "g", block: ["ads"], allow: [], lookup_providers: [] };
  const rule = { id: "1", verdict: "block", reason: "Listed", when: { rcode: ["NXDOMAIN"] } };
  const lookup = { id: "dnsbl", name: "DNS list", module: "dns", category: "security", config: { servers: { group: "g" }, qtype: "A", rules: [rule] } };
  const view = (stored: object) => ({ stored, effective: stored, inherited: {}, provenance: {}, chain: [], revision: "1" });
  const fields = { profiles: ["Block bundles", "Allow bundles", "Trial bundles", "Forward zones", "Lookup providers", "Feed categories that alert"], lookups: ["Verdict rules"] };
  const data = { ...DATA, profiles: [profile], lookups: [lookup] } as unknown as FinderData;
  for (const [page, id] of [["profiles", "kids"], ["lookups", "dnsbl"]] as const) {
    for (const field of fields[page]) {
      const hit = buildFinderResults(field, data).find((r) => r.page === page && r.setting?.field === field)?.setting;
      expect(hit?.targets?.map((target) => target.id), field).toEqual([id]);
    }
    mockApi([
      { path: "/profiles", body: list([profile]) },
      { path: "/lookup-providers", body: list([lookup]) },
      { path: "/lookup-providers/dnsbl/resolved", body: view(lookup) },
      { path: "/profiles/kids/resolved", body: view(profile) },
      ...routes,
    ]);
    window.history.replaceState(null, "", livePathOf({ page, id, tab: "Settings", search: "" }));
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    const panel = await screen.findByRole("complementary", { name: "Details" });
    await waitFor(() => expect(fields[page].filter((field) => !revealSetting(panel, field))).toEqual([]));
    cleanup();
  }
});

it("opens the Feeds tab of a bundle for its source feeds", async () => {
  mockApi(routes);
  window.history.replaceState(null, "", "/overview");
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
  await screen.findByRole("heading", { name: "Overview" });
  fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
  fireEvent.change(await screen.findByLabelText("Search everywhere"), { target: { value: "source feeds" } });
  fireEvent.click(await screen.findByRole("button", { name: /Source feeds/ }));
  fireEvent.click(await screen.findByRole("link", { name: /^Ads/ }));
  await waitFor(() => expect(window.location.pathname).toBe("/bundles/ads/feeds"));
});
