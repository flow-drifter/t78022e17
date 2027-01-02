import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { FeedProviderDef } from "@/api/types";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { areaOfKind } from "@/test/alerts";
import builtInSettings from "@/lib/built-in-settings.json";
import { chooseComboboxOption, makeProviderStatus, makeSecret } from "./provider-test-helpers";
import { renderLive } from "./queries-test-helpers";

const SCHEMA = {
  type: "object",
  properties: {
    url: { type: "string", title: "List URL", description: "Where the list is." },
    key: { type: ["string", "null"], format: "password", title: "Access key" },
    region: { enum: ["world", "asia"], default: "world" },
    max_age: { type: "integer", minimum: 1, default: 30, title: "Longest age" },
    expired: { type: "boolean", default: false, title: "Include expired" },
    tags: { type: "array", items: { type: "string" }, title: "Tags" },
    parameters: { type: "object", additionalProperties: { type: "string" }, title: "Parameters" },
    filter: { type: "object", properties: {}, title: "Filter", description: "Which scores to take." },
  },
  required: ["url"],
};
const MODULES = [
  { id: "http", lists_files: false, formats: ["adblock"], plugin: false, waiting: null },
  { id: "example_list", lists_files: true, formats: ["plain"], plugin: true, waiting: null, config_schema: SCHEMA },
  { id: "office_lists", lists_files: true, formats: ["plain"], plugin: true, waiting: 'the plugin "office_lists" was removed', config_schema: SCHEMA },
];
/** A plugin with a setting for each control that is typed in. */
const TYPED: Route[] = [
  {
    path: "/download-modules",
    body: [
      {
        ...MODULES[1],
        config_schema: {
          type: "object",
          properties: {
            url: SCHEMA.properties.url,
            note: { type: "string" },
            tags: { type: "array", items: { type: "string" }, default: ["a"] },
            score: { type: "number", default: 1 },
            parameters: SCHEMA.properties.parameters,
          },
          required: ["url"],
        },
      },
    ],
  },
];
const DEFAULTS = { region: "world", max_age: 30, expired: false };
const EMPTY = { items: [], next_cursor: null };

const stored = (config: Record<string, unknown>): FeedProviderDef & { id: string } => ({
  id: "threats", name: "Example threats", module: "example_list", enabled: true, config, trigger: { kind: "dynamic", min_interval: "15m" }, files: [], exclude: [],
});

function setUp(config: Record<string, unknown>, put: () => unknown = () => ({ id: "threats" }), routes: Route[] = []) {
  const provider = stored(config);
  const effective = { ...provider, config: { ...DEFAULTS, ...config } };
  const provenance = Object.fromEntries(
    Object.entries(DEFAULTS).map(([key, value]) => [`config.${key}`, { source: Object.hasOwn(config, key) ? "override" : "default", inherited: value, inherited_from: "default" }]),
  );
  const status = makeProviderStatus({ provider: "threats", name: "Example threats", module: "example_list" });
  const { calls } = mockApi([
    ...routes,
    { path: "/download-modules", body: MODULES },
    { path: "/feed-providers", method: "GET", body: { items: [effective] } },
    { path: "/feed-provider-status", body: { items: [status] } },
    { path: "/feed-providers/threats/status", body: status },
    { path: "/feed-providers/threats/checks", body: EMPTY },
    { path: "/feed-providers/threats/resolved", body: { stored: provider, effective, inherited: { config: DEFAULTS }, provenance, chain: [], revision: "r1" } },
    { path: "/feed-providers/threats", method: "PUT", body: put },
    { path: "/secrets", body: { items: [makeSecret({ name: "list-key", display_name: "List key" }), makeSecret({ name: "other-key", display_name: "Other key" })], next_cursor: null } },
    { path: "/feeds", body: EMPTY },
    { path: "/bundles", body: EMPTY },
    { path: "/proxies", body: EMPTY },
    { path: "/trust-stores", body: EMPTY },
    { path: "/sqs-queues", body: EMPTY },
  ]);
  const sent = (method: string) => calls.filter((c: Call) => c.method === method && c.path.startsWith("/feed-providers")).map((c) => c.body as FeedProviderDef);
  return { provider, sent };
}

const save = () => fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label, { selector: "input, textarea" }), { target: { value } });
/** Types at the end of what the control holds then, one key after the other. */
const press = (label: string, keys: string) => {
  for (const key of keys) type(label, screen.getByLabelText<HTMLInputElement>(label).value + key);
};
const setting = (name: string) => screen.getByRole("group", { name: (found) => found.startsWith(`${name} · `) });

describe("the settings of a plugin's provider", () => {
  it("stores each kind of setting, and keeps the stored ones that the schema doesn't know", async () => {
    const { provider, sent } = setUp({ url: "https://lists.example/a", old_name: { deep: [1] } });
    renderLive("/feed-providers/threats/settings");
    expect(await screen.findByLabelText("List URL")).toHaveValue("https://lists.example/a");
    expect(screen.getByText("Settings that this plugin doesn't describe")).toBeInTheDocument();
    expect(screen.getByText('{"deep":[1]}')).toBeInTheDocument();
    expect(screen.getByText("List URL")).toBeInTheDocument();
    expect(screen.getByLabelText("List URL")).toHaveAttribute("aria-required", "true");
    expect(screen.getByRole("button", { name: "Help for List URL" })).toBeInTheDocument();

    type("List URL", "https://lists.example/b");
    type("Tags (optional)", "malware\nphishing\n");
    type("Longest age", "7");
    type("Filter (optional)", '{"minimum": 50}');
    fireEvent.click(screen.getByRole("switch", { name: "Include expired" }));
    await chooseComboboxOption("Region", "asia");
    await chooseComboboxOption("Access key (optional)", "List key");
    fireEvent.click(screen.getByRole("button", { name: "Add to Parameters" }));
    type("Parameters 1 name", "limit");
    type("Parameters 1 value", "100");
    save();
    await waitFor(() => expect(sent("PUT")).toHaveLength(1));
    expect(sent("PUT")[0]).toEqual({
      ...provider,
      config: {
        old_name: { deep: [1] },
        url: "https://lists.example/b",
        tags: ["malware", "phishing"],
        max_age: 7,
        filter: { minimum: 50 },
        expired: true,
        region: "asia",
        key: "${secret:list-key}",
        parameters: { limit: "100" },
      },
    });
  });

  it("shows what is a default, and goes back to it without storing it", async () => {
    const { sent } = setUp({ url: "https://lists.example/a", max_age: 5 });
    renderLive("/feed-providers/threats/settings");
    await screen.findByLabelText("List URL");
    expect(setting("Region")).toHaveAccessibleName("Region · Plugin default");
    expect(setting("Longest age")).toHaveAccessibleName("Longest age · Overridden");
    const reset = within(setting("Longest age")).getByRole("button", { name: "Reset Longest age to default" });
    expect(reset).toHaveAttribute("title", "Reset to Plugin default · 30");
    fireEvent.click(reset);
    expect(screen.getByLabelText("Longest age")).toHaveValue(30);
    expect(setting("Longest age")).toHaveAccessibleName("Longest age · Plugin default");
    save();
    await waitFor(() => expect(sent("PUT")[0]?.config).toEqual({ url: "https://lists.example/a" }));
  });

  it("has nothing to save once an edit is taken back", async () => {
    setUp({ url: "https://lists.example/a" });
    renderLive("/feed-providers/threats/settings");
    await screen.findByLabelText("List URL");
    type("Tags (optional)", "one");
    expect(screen.getByRole("button", { name: "Apply Changes" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("switch", { name: "Include expired" }));
    fireEvent.click(screen.getByRole("switch", { name: "Include expired" }));
    type("Tags (optional)", "");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Apply Changes" })).toBeNull());
  });

  it("keeps what is typed key by key, also while it reads the same as what is saved", async () => {
    const { sent } = setUp({ url: "https://lists.example/a", note: "one", tags: ["a"], parameters: { limit: "1" } }, undefined, TYPED);
    renderLive("/feed-providers/threats/settings");
    await screen.findByLabelText("Tags");
    press("Tags", "\nc");
    expect(screen.getByLabelText("Tags")).toHaveValue("a\nc");
    press("Note (optional)", " two");
    expect(screen.getByLabelText("Note (optional)")).toHaveValue("one two");
    // The browser gives no value for "1.".
    type("Score", "1.");
    type("Score", "1.0");
    press("Score", "5");
    expect(screen.getByLabelText("Score")).toHaveValue(1.05);
    press("Parameters 1 name", " b");
    expect(screen.getByLabelText("Parameters 1 name")).toHaveValue("limit b");
    save();
    await waitFor(() => expect(sent("PUT")[0]?.config).toEqual({ url: "https://lists.example/a", note: "one two", tags: ["a", "c"], score: 1.05, parameters: { "limit b": "1" } }));
  });

  it("stores nothing for a text that reads the same as a default, and has nothing to save once it is taken back", async () => {
    const { sent } = setUp({ url: "https://lists.example/a", note: "one" }, undefined, TYPED);
    renderLive("/feed-providers/threats/settings");
    await screen.findByLabelText("Tags");
    press("Note (optional)", " two");
    type("Note (optional)", "one ");
    expect(screen.getByRole("button", { name: "Apply Changes" })).toBeInTheDocument();
    type("Note (optional)", "one");
    await waitFor(() => expect(screen.queryByRole("button", { name: "Apply Changes" })).toBeNull());
    press("Tags", "\n");
    type("Score", "1.0");
    type("List URL", "https://lists.example/b");
    save();
    await waitFor(() => expect(sent("PUT")[0]?.config).toEqual({ url: "https://lists.example/b", note: "one" }));
  });

  it("names a stored secret and never shows the reference", async () => {
    const { sent } = setUp({ url: "https://lists.example/a", key: "${secret:list-key}" });
    renderLive("/feed-providers/threats/settings");
    await waitFor(() => expect(screen.getByRole("combobox", { name: "Access key (optional)" })).toHaveTextContent("List key"));
    expect(document.body.innerHTML).not.toContain("${secret:");
    await chooseComboboxOption("Access key (optional)", "None");
    save();
    await waitFor(() => expect(sent("PUT")[0]?.config).toEqual({ url: "https://lists.example/a", key: null }));
  });

  it("refuses wrong values at their field before anything is sent", async () => {
    const { sent } = setUp({ url: "https://lists.example/a" });
    renderLive("/feed-providers/threats/settings");
    await screen.findByLabelText("List URL");
    type("Filter (optional)", '{"minimum"');
    expect(screen.queryByRole("alert")).toBeNull();
    save();
    await waitFor(() => expect(screen.getByLabelText("Filter (optional)", { selector: "textarea" })).toHaveAccessibleDescription("Filter: this isn't valid JSON."));
    // The browser itself refuses a number out of its range.
    type("Filter (optional)", "");
    type("Longest age", "0");
    save();
    expect(screen.getByLabelText("Longest age")).toBeInvalid();
    expect(sent("PUT")).toHaveLength(0);
  });

  it("saves and checks no edit of a setting that another build no longer has", async () => {
    let modules: unknown[] = MODULES;
    const { sent } = setUp({ url: "https://lists.example/a" }, undefined, [{ path: "/download-modules", body: () => modules }]);
    const { qc } = renderLive("/feed-providers/threats/settings");
    await screen.findByLabelText("List URL");
    type("Tags (optional)", "dropped");
    type("Filter (optional)", '{"wrong"');
    type("List URL", "https://lists.example/b");
    modules = [{ ...MODULES[1], config_schema: { ...SCHEMA, properties: { url: SCHEMA.properties.url } } }];
    await qc.invalidateQueries({ queryKey: ["modules", "download"] });
    await waitFor(() => expect(screen.queryByLabelText("Tags (optional)")).toBeNull());
    save();
    await waitFor(() => expect(sent("PUT")[0]?.config).toEqual({ url: "https://lists.example/b" }));
  });

  it("shows a refusal of the plugin at the setting it is about, or above them all", async () => {
    let field = "config.filter.minimum";
    setUp({ url: "https://lists.example/a" }, () =>
      reply(422, { error: { code: "invalid", message: "refused", issues: [{ entity: "feed_provider", id: "threats", field, severity: "error", code: "invalid", message: "this list has no scores" }] } }),
    );
    renderLive("/feed-providers/threats/settings");
    await screen.findByLabelText("List URL");
    type("Filter (optional)", '{"minimum": 50}');
    save();
    await waitFor(() => expect(screen.getByLabelText("Filter (optional)", { selector: "textarea" })).toHaveAccessibleDescription("this list has no scores"));
    field = "config";
    type("Filter (optional)", '{"minimum": 51}');
    save();
    expect(await screen.findByText("The plugin refuses these settings")).toBeInTheDocument();
  });
});

describe("a plugin in the place of a built-in module", () => {
  const http = (waiting: string | null) => ({
    id: "http", lists_files: false, formats: ["adblock"], plugin: true, built_in: true, extra_settings: ["max_age", "tags"], waiting, config_schema: SCHEMA,
  });

  /** The provider as each answer of Core has it. */
  const ofHttp = (config: Record<string, unknown>): Route[] => {
    const provider = { ...stored(config), module: "http" };
    return [
      { path: "/feed-providers", method: "GET", body: { items: [provider] } },
      { path: "/feed-providers/threats/resolved", body: { stored: provider, effective: provider, inherited: { config: {} }, provenance: {}, chain: [], revision: "r1" } },
    ];
  };

  it("has the built-in module's fields, and below them the settings that only it has", async () => {
    const { sent } = setUp({ url: "https://lists.example/a", max_age: 5, tags: ["a"] }, undefined, [
      { path: "/download-modules", body: [http(null)] },
      ...ofHttp({ url: "https://lists.example/a", max_age: 5, tags: ["a"] }),
    ]);
    renderLive("/feed-providers/threats/settings");
    expect(await screen.findByLabelText("Download URL")).toHaveValue("https://lists.example/a");
    expect(screen.queryByLabelText("List URL")).toBeNull();
    expect(screen.getByRole("heading", { name: "Only with the plugin" })).toBeInTheDocument();
    expect(screen.queryByText("Settings that this plugin doesn't describe")).toBeNull();
    fireEvent.click(within(setting("Longest age")).getByRole("button", { name: "Reset Longest age to default" }));
    // Emptied it would be stored as an empty list, which the built-in module refuses too.
    fireEvent.click(screen.getByRole("button", { name: "Remove Tags" }));
    expect(screen.queryByRole("button", { name: "Remove Tags" })).toBeNull();
    save();
    await waitFor(() => expect(sent("PUT")[0]?.config).toEqual({ url: "https://lists.example/a" }));
  });

  it("shows a stored setting that the plugin no longer describes, and takes it out", async () => {
    const config = { url: "https://lists.example/a", max_age: 5, old_name: { deep: [1] }, older: "${secret:list-key}" };
    const { sent } = setUp(config, undefined, [
      { path: "/download-modules", body: [{ ...http(null), extra_settings: ["max_age"], config_schema: { type: "object", properties: { url: SCHEMA.properties.url, max_age: SCHEMA.properties.max_age } } }] },
      ...ofHttp(config),
    ]);
    renderLive("/feed-providers/threats/settings");
    expect(await screen.findByText("Settings that this plugin doesn't describe")).toBeInTheDocument();
    expect(screen.getByText('{"deep":[1]}')).toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain("${secret:");
    expect(screen.getAllByRole("button", { name: /^Remove / }).map((b) => b.getAttribute("aria-label"))).toEqual(["Remove old_name", "Remove older"]);
    fireEvent.click(screen.getByRole("button", { name: "Remove old_name" }));
    expect(screen.queryByRole("button", { name: "Remove old_name" })).toBeNull();
    save();
    await waitFor(() => expect(sent("PUT")[0]?.config).toEqual({ url: "https://lists.example/a", max_age: 5, older: "${secret:list-key}" }));
  });

  it("brings a setting back when its removal is cancelled", async () => {
    const config = { url: "https://lists.example/a", old_name: 1 };
    setUp(config, undefined, [{ path: "/download-modules", body: [{ ...http(null), extra_settings: [] }] }, ...ofHttp(config)]);
    renderLive("/feed-providers/threats/settings");
    fireEvent.click(await screen.findByRole("button", { name: "Remove old_name" }));
    // It was the only one.
    expect(screen.queryByText("Settings that this plugin doesn't describe")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(await screen.findByRole("button", { name: "Remove old_name" })).toBeInTheDocument();
  });

  it.each(Object.entries<string[]>(builtInSettings))("lists only settings that the built-in module %s doesn't have", async (id, settings) => {
    const config = { ...Object.fromEntries(settings.map((key) => [key, "any"])), old_name: "any" };
    const provider = { ...stored(config), module: id };
    setUp(config, undefined, [
      { path: "/download-modules", body: [{ ...http(null), id, extra_settings: [], config_schema: { type: "object", properties: {} } }] },
      { path: "/feed-providers", method: "GET", body: { items: [provider] } },
      { path: "/feed-providers/threats/resolved", body: { stored: provider, effective: { ...provider, config: { ...config, inherited_only: 1 } }, inherited: { config: { inherited_only: 1 } }, provenance: {}, chain: [], revision: "r1" } },
    ]);
    renderLive("/feed-providers/threats/settings");
    // Only the one that no module has.
    const block = (await screen.findByText("Settings that this plugin doesn't describe")).closest("section")!;
    expect(within(block).getAllByRole("button", { name: /^Remove / }).map((b) => b.getAttribute("aria-label"))).toEqual(["Remove old_name"]);
  });

  it("can be changed while neither of the two runs", async () => {
    setUp({ url: "https://lists.example/a" }, undefined, [
      { path: "/download-modules", body: [http('the plugin "http" can\'t run: its file is damaged')] },
      ...ofHttp({ url: "https://lists.example/a" }),
      { path: "/feed-providers/threats/status", body: makeProviderStatus({ provider: "threats", name: "Example threats", module: "http", waiting: 'the plugin "http" can\'t run: its file is damaged' }) },
    ]);
    renderLive("/feed-providers/threats/settings");
    expect(await screen.findByText("Neither the plugin nor Picket's own version runs")).toBeInTheDocument();
    expect(screen.queryByText("Source settings can't be changed now")).toBeNull();
    expect(screen.getByLabelText("Download URL")).toBeEnabled();
  });
});

describe("adding a provider with a plugin", () => {
  it("offers the plugins that run, marked as such, with their form", async () => {
    const { sent } = setUp({ url: "https://lists.example/a" }, undefined, [
      { path: "/feed-providers", method: "POST", body: (c: Call) => ({ id: (c.body as { id: string }).id }) },
      { path: "/feed-presets", body: [] },
    ]);
    renderLive("/feed-providers/new");
    const panel = await screen.findByRole("dialog", { name: "New feed provider" });
    fireEvent.click(await within(panel).findByRole("combobox", { name: "Module" }));
    await screen.findByRole("option", { name: "example_list · plugin" });
    expect(screen.getAllByRole("option").map((o) => o.textContent)).toEqual(["http", "example_list · plugin"]);
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "Escape" });
    await chooseComboboxOption("Module", "example_list · plugin");
    fireEvent.change(within(panel).getByLabelText("Name"), { target: { value: "New threats" } });
    expect(within(panel).getByLabelText("Longest age")).toHaveValue(30);
    expect(within(panel).queryByLabelText("Download URL")).toBeNull();

    fireEvent.click(within(panel).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(within(panel).getByLabelText("List URL")).toHaveAccessibleDescription("Enter a value for List URL."));
    expect(sent("POST")).toHaveLength(0);
    fireEvent.change(within(panel).getByLabelText("List URL"), { target: { value: "https://lists.example/new" } });
    expect(within(panel).getByLabelText("List URL")).not.toHaveAccessibleDescription();
    fireEvent.click(within(panel).getByRole("button", { name: "Create provider" }));
    // A default isn't stored, so that a later version of the plugin can change it.
    await waitFor(() => expect(sent("POST")[0]).toMatchObject({ name: "New threats", module: "example_list", config: { url: "https://lists.example/new" } }));
  });

  it("keeps what is typed key by key in a new provider, where the defaults stand at first", async () => {
    const { sent } = setUp({}, undefined, [...TYPED, { path: "/feed-presets", body: [] }, { path: "/feed-providers", method: "POST", body: { id: "new" }, status: 201 }]);
    renderLive("/feed-providers/new");
    const panel = await screen.findByRole("dialog", { name: "New feed provider" });
    await chooseComboboxOption("Module", "example_list · plugin");
    fireEvent.change(within(panel).getByLabelText("Name"), { target: { value: "New" } });
    press("List URL", "https://lists.example/new");
    press("Tags", "\nc");
    press("Note (optional)", " two words");
    type("Score", "1.0");
    fireEvent.click(within(panel).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(sent("POST")[0]?.config).toEqual({ url: "https://lists.example/new", tags: ["a", "c"], note: "two words" }));
  });

  /** Opens the form with a plugin in the place of the built-in module `id`, whose settings `properties` describe. */
  async function openInPlace(id: string, properties: Record<string, unknown>, required: string[], extra: string[] = []) {
    const inPlace = {
      id, lists_files: true, formats: ["plain"], plugin: true, built_in: true, waiting: null, extra_settings: extra, config_schema: { type: "object", properties, required },
    };
    const { sent } = setUp({}, undefined, [
      { path: "/download-modules", body: [MODULES[0], inPlace] },
      { path: "/feed-presets", body: [] },
      { path: "/feed-providers", method: "POST", body: { id: "new" }, status: 201 },
    ]);
    renderLive("/feed-providers/new");
    const panel = await screen.findByRole("dialog", { name: "New feed provider" });
    await chooseComboboxOption("Module", `${id} · plugin`);
    fireEvent.change(within(panel).getByLabelText("Name"), { target: { value: "New" } });
    const create = async () => {
      fireEvent.click(within(panel).getByRole("button", { name: "Create provider" }));
      await waitFor(() => expect(sent("POST")).toHaveLength(1));
      return sent("POST")[0]?.config;
    };
    return { panel, create };
  }

  const MISP = {
    url: { type: "string" },
    types: { type: "array", items: { enum: ["domain", "hostname", "ip-dst"] }, default: ["domain"] },
    published_only: { type: "boolean", default: true },
    to_ids_only: { type: "boolean" },
    archived: { type: "boolean" },
  };

  it("starts with the defaults and required switches of a plugin in the place of a built-in module", async () => {
    const { panel, create } = await openInPlace("misp", MISP, ["url", "to_ids_only", "archived"], ["archived"]);
    const published = within(panel).getByRole("switch", { name: "Published events only" });
    const ids = within(panel).getByRole("switch", { name: "IDS-flagged attributes only" });
    expect(published).toBeChecked();
    // The built-in module has it on. The plugin names no default, so nobody chose it.
    expect(ids).not.toBeChecked();
    fireEvent.change(within(panel).getByLabelText("MISP base URL"), { target: { value: "https://misp.example" } });
    fireEvent.click(published);
    fireEvent.click(ids);
    fireEvent.click(ids);
    expect(await create()).toEqual({ url: "https://misp.example", published_only: false, to_ids_only: false, archived: false });
  });

  it("stores no default of a plugin in the place of a built-in module", async () => {
    const { url, types, published_only } = MISP;
    const { panel, create } = await openInPlace("misp", { url, types, published_only }, ["url"]);
    const published = within(panel).getByRole("switch", { name: "Published events only" });
    fireEvent.click(published);
    fireEvent.click(published);
    expect(published).toBeChecked();
    fireEvent.change(within(panel).getByLabelText("MISP base URL"), { target: { value: "https://misp.example" } });
    expect(await create()).toEqual({ url: "https://misp.example" });
  });

  it("stores what the form shows where such a plugin names no default", async () => {
    const { panel, create } = await openInPlace("misp", { url: { type: "string" }, to_ids_only: { type: ["boolean", "null"], default: null }, published_only: { type: "boolean" } }, ["url"]);
    fireEvent.change(within(panel).getByLabelText("MISP base URL"), { target: { value: "https://misp.example" } });
    expect(within(panel).getByRole("switch", { name: "IDS-flagged attributes only" })).not.toBeChecked();
    fireEvent.click(within(panel).getByRole("switch", { name: "Published events only" }));
    expect(await create()).toEqual({ url: "https://misp.example", to_ids_only: false, published_only: true });
  });

  it("stores the server that the form shows where such a plugin requires one", async () => {
    const { panel, create } = await openInPlace("gitlab", { base_url: { type: "string" }, project: { type: "string" } }, ["base_url", "project"]);
    expect(within(panel).getByLabelText("GitLab server")).toHaveValue("https://gitlab.com");
    fireEvent.change(within(panel).getByLabelText("Project path"), { target: { value: "group/lists" } });
    expect(await create()).toEqual({ base_url: "https://gitlab.com", project: "group/lists" });
  });

  it("shows and stores no more than the plugin takes, however it describes a setting", async () => {
    // Without "items" the list is any JSON to the generic form.
    const { panel, create } = await openInPlace("misp", { url: { type: "string" }, types: { type: "array", default: ["domain"] } }, ["url"]);
    expect(within(panel).getByRole("combobox", { name: "Attribute types" })).toHaveTextContent(/^domain$/);
    fireEvent.change(within(panel).getByLabelText("MISP base URL"), { target: { value: "https://misp.example" } });
    expect(await create()).toEqual({ url: "https://misp.example" });
  });

  it("goes by the modules that Core names last, also after a choice and an edit", async () => {
    const emerging = (more: object) => ({ id: "emerging_threats", lists_files: true, formats: ["plain"], built_in: true, waiting: null, extra_settings: [], config_schema: {}, ...more });
    const inPlace = (properties: Record<string, unknown>, extra: string[]) =>
      emerging({ plugin: true, extra_settings: extra, config_schema: { type: "object", properties: { suricata_version: { type: "string", default: "9.0.0" }, ...properties } } });
    let modules = [MODULES[0], emerging({ plugin: false })];
    const { sent } = setUp({}, undefined, [
      { path: "/download-modules", body: () => modules },
      { path: "/feed-presets", body: [] },
      { path: "/feed-providers", method: "POST", body: { id: "new" }, status: 201 },
    ]);
    const { qc } = renderLive("/feed-providers/new");
    const panel = await screen.findByRole("dialog", { name: "New feed provider" });
    await chooseComboboxOption("Module", "emerging_threats");
    const version = () => within(panel).getByLabelText("Suricata version");
    expect(version()).toHaveValue("8.0.7");
    modules = [MODULES[0], inPlace({ mirror: { type: "string" } }, ["mirror"])];
    await qc.invalidateQueries({ queryKey: ["modules", "download"] });
    await waitFor(() => expect(version()).toHaveValue("9.0.0"));
    fireEvent.change(within(panel).getByLabelText("Mirror (optional)"), { target: { value: "dropped" } });
    modules = [MODULES[0], inPlace({}, [])];
    await qc.invalidateQueries({ queryKey: ["modules", "download"] });
    await waitFor(() => expect(within(panel).queryByLabelText("Mirror (optional)")).toBeNull());
    fireEvent.change(within(panel).getByLabelText("Name"), { target: { value: "New" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(sent("POST")[0]?.config).toEqual({}));
  });

  it("shows the version that such a plugin takes, and not the built-in module's", async () => {
    const { panel, create } = await openInPlace("emerging_threats", { suricata_version: { type: "string", default: "9.0.0" } }, []);
    expect(within(panel).getByLabelText("Suricata version")).toHaveValue("9.0.0");
    expect(await create()).toEqual({});
  });
});

describe("the way from a provider or an alert to the plugin", () => {
  it("marks the module in the list and links to its page", async () => {
    setUp({ url: "https://lists.example/a" });
    renderLive("/feed-providers/threats");
    await waitFor(() => expect(screen.getByRole("row", { name: /Example threats/ })).toHaveTextContent("example_list · plugin"));
    expect(await screen.findByRole("link", { name: "example_list · plugin" })).toHaveAttribute("href", "/plugins/example_list");
  });

  it("shows the plugin by its name, and finds its provider by that", async () => {
    const named = MODULES.map((m) => (m.id === "example_list" ? { ...m, name: "Example list" } : m));
    const waiting = 'the plugin "example_list" was removed';
    const status = makeProviderStatus({ provider: "threats", name: "Threats", module: "example_list", waiting });
    setUp({ url: "https://lists.example/a" }, undefined, [
      { path: "/download-modules", body: named },
      { path: "/feed-providers/threats/status", body: status },
    ]);
    renderLive("/feed-providers/threats");
    expect(await screen.findByRole("link", { name: "Example list · plugin" })).toHaveAttribute("href", "/plugins/example_list");
    expect(await screen.findByText('The plugin "Example list" was removed.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByText(/^The plugin "Example list" was removed\. The plugin has to check/)).toBeInTheDocument();
    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    const input = await screen.findByLabelText("Search everywhere");
    for (const [term, found] of [["example li", 1], ["example_li", 1], ["other", 0]] as const) {
      fireEvent.change(input, { target: { value: term } });
      await waitFor(() => expect(screen.queryAllByRole("link", { name: /^Example threats.*Feed providers · / })).toHaveLength(found));
    }
  });

  it("says that somebody switched the plugin off, and not that something is wrong", async () => {
    const waiting = 'the plugin "example_list" is switched off';
    const status = makeProviderStatus({ provider: "threats", name: "Threats", module: "example_list", waiting });
    setUp({ url: "https://lists.example/a" }, undefined, [
      { path: "/download-modules", body: MODULES.map((m) => (m.id === "example_list" ? { ...m, waiting, off: true } : m)) },
      { path: "/feed-provider-status", body: { items: [status] } },
      { path: "/feed-providers/threats/status", body: status },
    ]);
    renderLive("/feed-providers/threats");
    expect(await screen.findByText("Its plugin is switched off")).toBeInTheDocument();
    expect(screen.getByText(/They are updated again when the plugin is switched on\./)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("row", { name: /Example threats/ })).toHaveTextContent("Plugin switched off"));
    expect(screen.queryByText("Waiting for plugin")).toBeNull();
    expect(screen.queryByText("Waiting for its plugin")).toBeNull();
  });

  it("names the plugin that an alert is about", async () => {
    const alert = {
      id: 7, kind: "plugin_missing", type: "operational", area: areaOfKind("plugin_missing"), severity: "warning", state: "open", title: "Plugin Example list can't run",
      details: { module: "x", reason: "its file is damaged", count: 0, providers: [] }, count: 1, dedupe_key: "plugin_missing:x",
      first_seen: "2026-12-31T09:00:00Z", last_seen: "2026-12-31T09:00:00Z", resolved_by_hand: false, edge: null, feed: null, feed_provider: null, bundle: null,
    };
    mockApi([
      { path: "/alerts", body: { items: [alert], next_cursor: null } },
      { path: "/alerts/7", body: { alert, history: [] } },
      { path: "/plugins", body: { max_size: 1, items: [{ module: "x", name: "Example list", kind: "download", version: "1.0.0", file_name: "x", size: 1, uploaded_at: "2026-12-30T10:00:00Z", removed: false, providers: [] }] } },
    ]);
    renderLive("/alerts/7");
    expect(await screen.findByRole("link", { name: /^Example list/ })).toHaveAttribute("href", "/plugins/x");
  });

  it.each(["", "/settings"])("links a provider that waits to its plugin (%s)", async (tab) => {
    const status = makeProviderStatus({ provider: "threats", name: "Example threats", module: "example_list", waiting: 'the plugin "example_list" was removed' });
    setUp({ url: "https://lists.example/a" }, undefined, [
      { path: "/feed-provider-status", body: { items: [status] } },
      { path: "/feed-providers/threats/status", body: status },
    ]);
    renderLive(`/feed-providers/threats${tab}`);
    expect(await screen.findByRole("link", { name: "Open plugin" })).toHaveAttribute("href", "/plugins/example_list");
    expect(screen.queryByLabelText("List URL")).toBeNull();
  });

  it.each([
    ["plugin_missing", "Plugin example_list can't run", { module: "example_list", reason: "its file is damaged", count: 1, providers: [] }, "its file is damaged"],
    ["built_in_module", "Plugin example_list 1.5.0 stays", { module: "example_list", version: "1.5.0", file: "example_list-1.5.0", runs: "plugin", reason: "it refuses a provider" }, "it refuses a provider"],
    ["feed_provider_down", "Feed provider List: every check is failing", { plugin_in_place_of: "example_list", last_error: "no answer" }, /open it and go back to the\s+built-in version/],
  ])("links the alert %s to the plugin", async (kind, title, details, fact) => {
    const alert = {
      id: 7, kind, type: "operational", area: areaOfKind(kind), severity: "warning", state: "open", title, details, count: 1, dedupe_key: `${kind}:example_list`,
      first_seen: "2026-12-31T09:00:00Z", last_seen: "2026-12-31T09:00:00Z", resolved_by_hand: false, edge: null, feed: null, feed_provider: null, bundle: null,
    };
    mockApi([
      { path: "/alerts", body: { items: [alert], next_cursor: null } },
      { path: "/alerts/7", body: { alert, history: [] } },
    ]);
    renderLive("/alerts/7");
    expect(await screen.findByRole("link", { name: /^example_list/ })).toHaveAttribute("href", "/plugins/example_list");
    expect(screen.getByText(fact)).toBeInTheDocument();
  });

  it.each([
    ["lookup", "Lookup provider", "/lookup-providers/rep"],
    ["download", "Feed provider", "/feed-providers/rep"],
  ])("links the providers that wait for a %s plugin to their page", async (kind, meta, href) => {
    const alert = {
      id: 7, kind: "plugin_missing", type: "operational", area: areaOfKind("plugin_missing"), severity: "warning", state: "open", title: "Plugin x can't run",
      details: { module: "x", reason: "its file is damaged", count: 1, providers: [{ id: "rep", name: "Reputation" }] }, count: 1, dedupe_key: "plugin_missing:x",
      first_seen: "2026-12-31T09:00:00Z", last_seen: "2026-12-31T09:00:00Z", resolved_by_hand: false, edge: null, feed: null, feed_provider: null, bundle: null,
    };
    const named = { items: [{ id: "rep", name: "Reputation", module: "x" }], next_cursor: null };
    mockApi([
      { path: "/alerts", body: { items: [alert], next_cursor: null } },
      { path: "/alerts/7", body: { alert, history: [] } },
      { path: "/plugins", body: { max_size: 1, items: [{ module: "x", kind, version: "1.0.0", file_name: "x", size: 1, uploaded_at: "2026-12-30T10:00:00Z", removed: false, providers: [] }] } },
      { path: "/lookup-providers", body: named },
      { path: "/feed-providers", body: named },
    ]);
    renderLive("/alerts/7");
    expect(await screen.findByRole("link", { name: `Reputation${meta}` })).toHaveAttribute("href", href);
  });

  it("shows what a plugin that keeps crashing holds up, with its log and its providers", async () => {
    const alert = {
      id: 7, kind: "plugin_crashing", type: "operational", area: areaOfKind("plugin_crashing"), severity: "warning", state: "open", title: "Plugin x has crashed 12 times: 1 lookup provider waits for it",
      details: { module: "x", crashes: 12, count: 1, providers: [{ id: "rep", name: "Reputation" }], lookups_waiting: 1240, asked_again_at: "2026-12-31T09:05:00Z", steps: ["Look for the cause"] },
      count: 1, dedupe_key: "plugin_crashing:x", first_seen: "2026-12-31T09:00:00Z", last_seen: "2026-12-31T09:00:00Z", resolved_by_hand: false, edge: null, feed: null, feed_provider: null, bundle: null,
    };
    mockApi([
      { path: "/alerts", body: { items: [alert], next_cursor: null } },
      { path: "/alerts/7", body: { alert, history: [] } },
      { path: "/plugins", body: { max_size: 1, items: [{ module: "x", kind: "lookup", version: "1.0.0", file_name: "x", size: 1, uploaded_at: "2026-12-30T10:00:00Z", removed: false, providers: [] }] } },
      { path: "/lookup-providers", body: { items: [{ id: "rep", name: "Reputation", module: "x" }], next_cursor: null } },
    ]);
    renderLive("/alerts/7");
    expect(await screen.findByRole("link", { name: "ReputationLookup provider" })).toHaveAttribute("href", "/lookup-providers/rep");
    expect(screen.getByRole("link", { name: "xPlugin" })).toHaveAttribute("href", "/plugins/x");
    expect(screen.getByRole("link", { name: "View logs" })).toHaveAttribute("href", expect.stringMatching(/^\/diagnostics\?.*component=plugin:x/));
    const summary = screen.getByRole("complementary");
    for (const text of ["Crashes12", "Lookups waiting after the last crash1,240", "Asked again after", "Look for the cause"]) expect(summary).toHaveTextContent(text);
  });
});
