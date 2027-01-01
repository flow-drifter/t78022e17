import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { LookupProviderDef } from "@/api/types";
import { overlay } from "@/test/layers";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { chooseComboboxOption, emptyProfileSupportRoutes, makeTestProfile, makeTestResolved } from "./profile-test-helpers";
import { buildFinderResults } from "./finder-index";
import { renderLive } from "./queries-test-helpers";

const SCHEMA = {
  type: "object",
  properties: {
    server: { type: "string", title: "Server" },
    key: { type: "string", format: "password", title: "Access key" },
    minimum_score: { type: "integer", minimum: 1, default: 80, title: "Lowest score" },
    // Named like the settings of the built-in modules, which it has nothing to do with.
    self_test: { type: "object", title: "Sample", description: "What to try." },
  },
  required: ["server"],
};
const REMOVED = 'the plugin "name_reputation" was removed';
const plugin = (waiting: string | null = null) => ({ id: "name_reputation", plugin: true, waiting, config_schema: SCHEMA, presets: [] });
const BUILT_IN = [
  { id: "dns", plugin: false, waiting: null, config_schema: {}, presets: [] },
  { id: "http_json", plugin: false, waiting: null, config_schema: {}, presets: [] },
];
const EMPTY = { items: [], next_cursor: null };
const DEFAULTS = { category: "security", config: { minimum_score: 80 } };
const secret = (name: string, display_name: string) => ({ name, display_name, has_value: true, kind: "generic", used_by: [] });

type Provider = LookupProviderDef & { id: string };
const PROVIDER: Provider = {
  id: "rep", name: "Reputation", module: "name_reputation", preset: null,
  config: { server: "https://a.example", key: "${secret:rep-key}", self_test: { name: "" }, old_name: 1 },
};

function setUp({ modules = [...BUILT_IN, plugin()], provider = PROVIDER, routes = [] }: { modules?: unknown[]; provider?: Provider; routes?: Route[] } = {}) {
  const effective = { ...DEFAULTS, ...provider, config: { ...DEFAULTS.config, ...(provider.config as object) } };
  const { calls } = mockApi([
    ...routes,
    { path: "/lookup-modules", body: modules },
    { method: "POST", path: "/lookup-modules/name_reputation/resolve", body: (c: Call) => ({ stored: c.body, effective: DEFAULTS, inherited: DEFAULTS, provenance: {}, chain: [] }) },
    { path: "/lookup-providers", method: "GET", body: { items: [effective], next_cursor: null } },
    { path: "/lookup-providers", method: "POST", body: (c: Call) => ({ id: (c.body as Provider).id }) },
    { path: "/lookup-provider-status", body: EMPTY },
    { path: "/lookup-providers/rep/resolved", body: { stored: provider, effective, inherited: DEFAULTS, provenance: {}, chain: [], revision: "r1" } },
    { path: "/lookup-providers/rep", method: "PUT", body: { id: "rep" } },
    { path: "/secrets", body: { items: [secret("rep-key", "Reputation key"), secret("other-key", "Other key")], next_cursor: null } },
    ...["/upstream-groups", "/upstreams", "/proxies", "/profiles", "/bundles", "/trust-stores", "/edges"].map((path) => ({ path, body: EMPTY })),
  ]);
  return (method: string) => calls.filter((c: Call) => c.method === method && /^\/lookup-providers(\/rep)?$/.test(c.path)).map((c) => c.body as Provider);
}

const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const save = () => fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

describe("a lookup provider of a plugin", () => {
  it("is created with only what was set", async () => {
    const sent = setUp({ modules: [...BUILT_IN, plugin(), { ...plugin(REMOVED), id: "gone_plugin" }] });
    renderLive("/lookup-providers/new");
    const panel = await screen.findByRole("dialog", { name: "New lookup provider" });
    fireEvent.click(await within(panel).findByRole("combobox", { name: "Module" }));
    await screen.findByRole("option", { name: "name_reputation · plugin" });
    // The one that waits isn't offered.
    expect(screen.getAllByRole("option")).toHaveLength(3);
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "Escape" });
    await chooseComboboxOption("Module", "name_reputation · plugin");
    expect(await within(panel).findByLabelText("Lowest score")).toHaveValue(80);
    for (const name of ["Verdict rules", "Self-test", "HTTP JSON request", "DNS lookup configuration"]) {
      expect(within(panel).queryByText(name)).toBeNull();
    }
    expect(within(panel).queryByLabelText("Before-answer timeout (ms)")).toBeNull();
    expect(within(panel).getByRole("combobox", { name: "Outbound proxy" })).toBeInTheDocument();
    expect(within(panel).getByRole("combobox", { name: "Trust store" })).toBeInTheDocument();

    fireEvent.change(within(panel).getByLabelText("Name"), { target: { value: "New reputation" } });
    const create = within(panel).getByRole("button", { name: "Create provider" });
    fireEvent.click(create);
    await waitFor(() => expect(within(panel).getByLabelText("Server")).toHaveAccessibleDescription("Enter a value for Server."));
    expect(sent("POST")).toHaveLength(0);
    fireEvent.change(within(panel).getByLabelText("Server"), { target: { value: "https://b.example" } });
    await chooseComboboxOption("Access key (optional)", "Reputation key");
    fireEvent.click(create);
    await waitFor(() => expect(sent("POST")).toHaveLength(1));
    expect(sent("POST")[0]).toEqual({
      id: expect.any(String) as string,
      name: "New reputation",
      module: "name_reputation",
      preset: null,
      config: { server: "https://b.example", key: "${secret:rep-key}" },
    });
  });

  it.each([[false], [true]])("is created with the required switches that the plugin has by then, as they are shown (%s)", async (on) => {
    const withSwitch = (name: string) => ({ ...plugin(), config_schema: { type: "object", properties: { [name]: { type: "boolean", title: name } }, required: [name] } });
    let modules = [...BUILT_IN, withSwitch("Before")];
    // What Core said of the build before.
    const inherited = { ...DEFAULTS, config: { After: on } };
    const resolve = (c: Call) => ({ stored: c.body, effective: inherited, inherited, provenance: {}, chain: [] });
    const sent = setUp({ routes: [{ path: "/lookup-modules", body: () => modules }, { method: "POST", path: "/lookup-modules/name_reputation/resolve", body: resolve }] });
    const { qc } = renderLive("/lookup-providers/new");
    const panel = await screen.findByRole("dialog", { name: "New lookup provider" });
    await within(panel).findByRole("combobox", { name: "Module" });
    await chooseComboboxOption("Module", "name_reputation · plugin");
    await within(panel).findByRole("switch", { name: "Before" });
    fireEvent.change(within(panel).getByLabelText("Name"), { target: { value: "New reputation" } });
    modules = [...BUILT_IN, withSwitch("After")];
    await qc.invalidateQueries({ queryKey: ["modules", "lookup"] });
    expect(await within(panel).findByRole("switch", { name: "After" })).toHaveAttribute("aria-checked", String(on));
    fireEvent.click(within(panel).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(sent("POST")[0]?.config).toEqual({ After: on }));
  });

  it("is edited without anything of the built-in modules, and keeps what its plugin doesn't describe", async () => {
    const sent = setUp();
    renderLive("/lookup-providers/rep/settings");
    expect(await screen.findByLabelText("Server")).toHaveValue("https://a.example");
    expect(screen.getByText("Settings that this plugin doesn't describe")).toBeInTheDocument();
    expect(screen.queryByRole("switch", { name: "Enable self-test" })).toBeNull();
    expect(document.body.innerHTML).not.toContain("${secret:");
    type("Server", "https://b.example");
    type("Lowest score", "90");
    expect(screen.getByLabelText("Background timeout (ms)")).not.toBeVisible();
    type("Background timeout (ms)", "5000");
    expect(screen.getByText("Timeouts & failure handling").closest("summary")).toHaveTextContent(/1 overridden$/);
    save();
    await waitFor(() => expect(sent("PUT")).toHaveLength(1));
    expect(sent("PUT")[0]).toEqual({
      ...PROVIDER,
      after_answer_timeout_ms: 5000,
      config: { ...(PROVIDER.config as object), server: "https://b.example", minimum_score: 90 },
    });
  });

  it("goes back to a default without storing it, and refuses a wrong value", async () => {
    const provider = { ...PROVIDER, config: { server: "https://a.example", minimum_score: 95 } };
    const sent = setUp({ provider });
    renderLive("/lookup-providers/rep/settings");
    expect(await screen.findByLabelText("Lowest score")).toHaveValue(95);
    type("Lowest score", "0");
    save();
    await waitFor(() => expect(screen.getByLabelText("Lowest score")).toHaveAccessibleDescription("Lowest score: enter 1 or more."));
    expect(sent("PUT")).toHaveLength(0);
    fireEvent.click(screen.getByRole("button", { name: "Reset Lowest score to default" }));
    expect(screen.getByLabelText("Lowest score")).toHaveValue(80);
    save();
    await waitFor(() => expect(sent("PUT")[0]?.config).toEqual({ server: "https://a.example" }));
  });

  it("shows an object as Core merges it, and removes no entry that it inherits", async () => {
    const properties = {
      limits: { type: "object", properties: {}, title: "Limits" },
      fields: { type: "object", additionalProperties: { type: "string" }, title: "Fields" },
    };
    const defaults = { limits: { minimum: 80, strict: true }, fields: { lang: "en" } };
    const provider = { ...PROVIDER, config: { limits: { minimum: 90 }, fields: { mine: "1" } } };
    const body = { stored: provider, effective: overlay({ config: defaults }, provider), inherited: { config: defaults }, provenance: {}, chain: [], revision: "r1" };
    const sent = setUp({ provider, modules: [{ ...plugin(), config_schema: { type: "object", properties } }], routes: [{ path: "/lookup-providers/rep/resolved", body }] });
    renderLive("/lookup-providers/rep/settings");
    expect(JSON.parse((await screen.findByLabelText<HTMLTextAreaElement>("Limits")).value)).toEqual({ minimum: 90, strict: true });
    expect(screen.getByLabelText("Fields 1 name")).toHaveValue("lang");
    expect(screen.getByLabelText("Fields 1 name")).toHaveAttribute("readonly");
    expect(screen.queryByRole("button", { name: "Remove Fields 1" })).toBeNull();
    // What it only inherits stays so.
    type("Limits", '{"minimum": 95, "strict": true}');
    type("Fields 2 value", "2");
    save();
    await waitFor(() => expect(sent("PUT")[0]?.config).toEqual({ limits: { minimum: 95 }, fields: { mine: "2" } }));
    type("Fields 1 value", "de");
    fireEvent.click(await screen.findByRole("button", { name: "Remove Fields 2" }));
    save();
    await waitFor(() => expect(sent("PUT")[1]?.config).toEqual({ limits: { minimum: 90 }, fields: { lang: "de" } }));
  });

  it("saves and checks no edit of a setting that another build no longer has", async () => {
    let modules = [plugin()];
    const provider = { ...PROVIDER, config: { server: "https://a.example" } };
    const sent = setUp({ provider, routes: [{ path: "/lookup-modules", body: () => modules }] });
    const { qc } = renderLive("/lookup-providers/rep/settings");
    await screen.findByLabelText("Server");
    type("Server", "https://b.example");
    type("Lowest score", "0");
    type("Sample (optional)", '{"name": "dropped"}');
    modules = [{ ...plugin(), config_schema: { ...SCHEMA, properties: { server: SCHEMA.properties.server } } as unknown as typeof SCHEMA }];
    await qc.invalidateQueries({ queryKey: ["modules", "lookup"] });
    await waitFor(() => expect(screen.queryByLabelText("Sample (optional)")).toBeNull());
    save();
    await waitFor(() => expect(sent("PUT")[0]?.config).toEqual({ server: "https://b.example" }));
  });

  it("shows the settings that editing began from, also when somebody else saves others", async () => {
    let config = { server: "https://a.example", minimum_score: 10 };
    const body = () => ({ stored: { ...PROVIDER, config }, effective: { ...DEFAULTS, ...PROVIDER, config }, inherited: DEFAULTS, provenance: {}, chain: [], revision: "r1" });
    setUp({ routes: [{ path: "/lookup-providers/rep/resolved", body }] });
    const { qc } = renderLive("/lookup-providers/rep/settings");
    expect(await screen.findByLabelText("Lowest score")).toHaveValue(10);
    type("Server", "https://b.example");
    config = { ...config, minimum_score: 20 };
    await qc.invalidateQueries();
    expect(screen.getByLabelText("Lowest score")).toHaveValue(10);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.getByLabelText("Lowest score")).toHaveValue(20));
  });

  it("stores no old default of an object when the plugin's defaults change while it is edited", async () => {
    let defaults = { limits: { minimum: 80, strict: true } };
    const provider = { ...PROVIDER, config: { limits: { minimum: 90 } } };
    const body = () => ({ stored: provider, effective: overlay({ config: defaults }, provider), inherited: { config: defaults }, provenance: {}, chain: [], revision: "r1" });
    const sent = setUp({
      provider,
      modules: [{ ...plugin(), config_schema: { type: "object", properties: { limits: { type: "object", properties: {}, title: "Limits" } } } }],
      routes: [
        { path: "/lookup-providers/rep/resolved", body },
        { method: "POST", path: "/lookup-modules/name_reputation/resolve", body },
      ],
    });
    const { qc } = renderLive("/lookup-providers/rep/settings");
    await screen.findByLabelText("Limits");
    type("Background timeout (ms)", "5000");
    defaults = { limits: { minimum: 80, strict: false } };
    await qc.invalidateQueries();
    type("Limits", '{"minimum": 95, "strict": true}');
    // Core resolves the draft with the new defaults.
    fireEvent.click(screen.getByRole("button", { name: "Reset Background timeout (ms) to default" }));
    await waitFor(() => expect(screen.queryByText("Loading inherited defaults")).toBeNull());
    type("Limits", '{"minimum": 96, "strict": true}');
    save();
    await waitFor(() => expect(sent("PUT")[0]?.config).toEqual({ limits: { minimum: 96 } }));
  });

  it("doesn't bring back a name, module, trust store or preset that only the list still has", async () => {
    const stale = { ...PROVIDER, name: "Old name", module: "old_plugin", trust_store: "old-store", preset: { id: "old", params: {} } };
    const modules = [...BUILT_IN, plugin(), { ...plugin(), id: "old_plugin" }];
    const sent = setUp({ modules, routes: [{ path: "/lookup-providers", method: "GET", body: { items: [stale], next_cursor: null } }] });
    renderLive("/lookup-providers/rep/settings");
    await screen.findByLabelText("Server");
    type("Server", "https://b.example");
    save();
    await waitFor(() => expect(sent("PUT")[0]).toEqual({ ...PROVIDER, config: { ...(PROVIDER.config as object), server: "https://b.example" } }));
  });

  it("shows what the plugin refuses at the setting it is about", async () => {
    const issue = { entity: "lookup_provider", id: "rep", field: "config.server", severity: "error", code: "bad_config", message: "this server is unknown" };
    setUp({ routes: [{ path: "/lookup-providers/rep", method: "PUT", body: () => reply(422, { error: { code: "invalid", message: "refused", issues: [issue] } }) }] });
    renderLive("/lookup-providers/rep/settings");
    await screen.findByLabelText("Server");
    type("Server", "https://b.example");
    save();
    await waitFor(() => expect(screen.getByLabelText("Server")).toHaveAccessibleDescription("this server is unknown"));
  });

  it("shows its settings only while the plugin waits, and saves them unchanged", async () => {
    const sent = setUp({ modules: [...BUILT_IN, plugin(REMOVED)] });
    const first = renderLive("/lookup-providers/rep");
    expect(await screen.findByText("Waiting for its plugin")).toBeInTheDocument();
    expect(screen.getByRole("row", { name: /Reputation/ })).toHaveTextContent("Waiting for plugin");
    expect(screen.getByRole("link", { name: "name_reputation · plugin" })).toHaveAttribute("href", "/plugins/name_reputation");
    first.unmount();
    renderLive("/lookup-providers/rep/settings");
    expect(await screen.findByText("Plugin settings can't be changed now")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open plugin" })).toHaveAttribute("href", "/plugins/name_reputation");
    expect(screen.queryByLabelText("Server")).toBeNull();
    type("Name", "Renamed");
    save();
    await waitFor(() => expect(sent("PUT")).toEqual([{ ...PROVIDER, name: "Renamed" }]));
  });

  it("isn't taken for a DNS lookup when Picket doesn't have its module", async () => {
    const sent = setUp({ modules: BUILT_IN });
    renderLive("/lookup-providers/rep/settings");
    expect(await screen.findByText("Module not found")).toBeInTheDocument();
    expect(screen.queryByText("DNS lookup configuration")).toBeNull();
    type("Name", "Renamed");
    save();
    await waitFor(() => expect(sent("PUT")).toEqual([{ ...PROVIDER, name: "Renamed" }]));
  });
});

describe("two people who save the same lookup provider", () => {
  /** Core with the provider: `meanwhile` runs once, between the console's read and its save. */
  function setUpCore(meanwhile: (core: { stored: Provider; revision: string }) => void) {
    const core = { stored: { ...PROVIDER, after_answer_timeout_ms: 5000 } as Provider, revision: "r1", down: false };
    let first = true;
    const revisions: (string | null)[] = [];
    const sent = setUp({
      routes: [
        { path: "/lookup-providers/rep/resolved", body: () => core.down ? reply(500, { error: { code: "internal", message: "no settings" } }) : ({ ...core, effective: { ...DEFAULTS, ...core.stored }, inherited: DEFAULTS, provenance: {}, chain: [] }) },
        {
          path: "/lookup-providers/rep",
          method: "PUT",
          body: (c: Call) => {
            if (first) meanwhile(core);
            first = false;
            revisions.push(c.query.get("base_revision"));
            if (revisions.at(-1) !== core.revision) return reply(409, { error: { code: "intent_changed", message: "changed since" } });
            core.stored = c.body as Provider;
            return { id: "rep" };
          },
        },
      ],
    });
    return { core, revisions, sent };
  }

  it("says so when the other save came between, and keeps the other's changes when saved over it", async () => {
    const { core, revisions } = setUpCore((c) => Object.assign(c, { stored: { ...c.stored, after_answer_timeout_ms: 7000 }, revision: "r2" }));
    renderLive("/lookup-providers/rep/settings");
    await screen.findByLabelText("Server");
    type("Name", "Mine");
    save();
    expect(await screen.findByText("Lookup provider changed elsewhere")).toBeInTheDocument();
    expect(revisions).toEqual(["r1"]);
    expect(core.stored).toMatchObject({ name: "Reputation", after_answer_timeout_ms: 7000 });
    // The edit stays while the settings can't be read again.
    core.down = true;
    fireEvent.click(screen.getByRole("button", { name: "Reload" }));
    expect(await screen.findByText("Could not reload: no settings")).toBeInTheDocument();
    expect(screen.getByLabelText("Name")).toHaveValue("Mine");
    core.down = false;
    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(core.stored).toMatchObject({ name: "Mine", after_answer_timeout_ms: 7000 }));
    expect(revisions).toEqual(["r1", "r2"]);
  });

  it("saves with the new revision when only the defaults changed", async () => {
    const { core, revisions } = setUpCore((c) => Object.assign(c, { revision: "r2" }));
    renderLive("/lookup-providers/rep/settings");
    await screen.findByLabelText("Server");
    type("Name", "Mine");
    save();
    await waitFor(() => expect(core.stored.name).toBe("Mine"));
    expect(revisions).toEqual(["r1", "r2"]);
    expect(screen.queryByText("Lookup provider changed elsewhere")).toBeNull();
  });

  it("renames it on what the other save stored", async () => {
    const { core, revisions } = setUpCore((c) => Object.assign(c, { stored: { ...c.stored, after_answer_timeout_ms: 7000 }, revision: "r2" }));
    renderLive("/lookup-providers/rep");
    fireEvent.click(await screen.findByRole("button", { name: "Rename Reputation" }));
    const input = await screen.findByRole("textbox", { name: "Rename" });
    fireEvent.change(input, { target: { value: "Mine" } });
    fireEvent.keyDown(input, { key: "Enter" });
    await waitFor(() => expect(core.stored).toMatchObject({ name: "Mine", after_answer_timeout_ms: 7000 }));
    expect(revisions).toEqual(["r1", "r2"]);
  });
});

describe("the finder", () => {
  it("leads to no setting that a plugin's provider doesn't have", () => {
    const found = (term: string, module: string) => {
      const lookups = [{ ...PROVIDER, module, config: { self_test: { name: "a.example" } } }];
      return buildFinderResults(term, { lookups }).some((r) => r.setting?.page === "lookups" && r.setting.field === term);
    };
    for (const term of ["Failure mode", "Self-test schedule", "Block condition"]) {
      expect(found(term, "http_json")).toBe(true);
      expect(found(term, "name_reputation")).toBe(false);
    }
    expect(found("Outbound proxy", "name_reputation")).toBe(true);
  });
});

describe("a profile with a lookup provider of a plugin", () => {
  it.each([
    ["", [...BUILT_IN, plugin()]],
    [", also when the modules can't be read", () => reply(503, { error: { code: "unavailable", message: "try later" } })],
  ])("asks it after answering only, and says why%s", async (_, modules) => {
    const profile = makeTestProfile("home", "Home");
    const { calls } = mockApi([
      { path: "/lookup-modules", body: modules },
      { method: "GET", path: "/lookup-providers", body: { items: [PROVIDER, { id: "q9", name: "Quad9", module: "dns", config: {} }], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [profile], next_cursor: null } },
      { method: "GET", path: "/profiles/home/resolved", body: makeTestResolved(profile) },
      { method: "PUT", path: "/profiles/home", body: { id: "home" } },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare", upstreams: [] }], next_cursor: null } },
      { method: "GET", path: "/bundles", body: EMPTY },
      ...emptyProfileSupportRoutes("home"),
    ]);
    renderLive("/profiles/home/settings");
    fireEvent.click(await screen.findByRole("combobox", { name: "Lookup providers" }));
    fireEvent.click(await screen.findByRole("option", { name: "Reputation" }));
    fireEvent.click(screen.getByRole("option", { name: "Quad9" }));
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "Escape" });

    expect(await screen.findByRole("combobox", { name: "Phase for Reputation" })).toHaveTextContent("After answering");
    expect(screen.getByRole("combobox", { name: "Phase for Quad9" })).toHaveTextContent("Before answering");
    expect(screen.getAllByText(/it can only be asked after answering/)).toHaveLength(1);
    fireEvent.click(screen.getByRole("combobox", { name: "Phase for Reputation" }));
    expect((await screen.findAllByRole("option")).map((o) => o.textContent)).toEqual(["After answering"]);
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "Escape" });
    save();
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toMatchObject({
      lookup_providers: [{ provider: "rep", timing: "after_answer" }, { provider: "q9", timing: "before_answer" }],
    }));
  });
});
