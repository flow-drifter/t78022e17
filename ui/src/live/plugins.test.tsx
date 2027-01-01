import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { PluginSummary, PluginView } from "@/api/types";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { mockUploads, type MockUpload } from "@/test/mock-xhr";
import { renderLive } from "./queries-test-helpers";

afterEach(() => vi.useRealTimers());

const EMPTY = { items: [], next_cursor: null };
const FILE = new File(["a program"], "example_list-1.5.0");

const plugin = (more: Partial<PluginView> = {}): PluginView => ({
  module: "example_list",
  kind: "download",
  version: "1.4.0",
  file_name: "example_list-1.4.0",
  size: 9_437_184,
  uploaded_at: "2026-12-30T10:00:00Z",
  waiting: null, off: false, removed: false, built_in: null, set_aside: false,
  providers: [{ id: "threats", name: "Example threats", enabled: true }],
  ...more,
});

const summary = (more: Partial<PluginSummary> = {}): PluginSummary => ({
  module: "example_list",
  kind: "download",
  version: "1.5.0",
  file_name: FILE.name,
  size: FILE.size,
  replaces: "1.4.0",
  built_in: null,
  already_installed: false,
  stays_off: false,
  older: false,
  providers: [],
  changed: [],
  moved: [],
  kept: [],
  ...more,
});

const refusal = (status: number, code: string, message: string) => reply(status, { error: { code, message } });

function setUp({ items = [plugin()], routes = [] }: { items?: PluginView[]; routes?: Route[] } = {}) {
  const uploads = mockUploads();
  const { calls } = mockApi([
    ...routes,
    { path: "/plugins", body: () => ({ max_size: 200 << 20, items }) },
    { method: "POST", path: "/plugin-uploads", status: 201, body: { id: "up1", until: "2026-12-31T10:15:00Z" } },
    { method: "PUT", path: "/plugin-uploads/up1", body: summary() },
    { method: "POST", path: "/plugin-uploads/up1/install", status: 204 },
    { method: "DELETE", path: "/plugin-uploads/up1", status: 204 },
    { path: "/feed-providers", body: EMPTY },
  ]);
  const made = (method: string, path: string) => calls.filter((c: Call) => c.method === method && c.path === path);
  return { uploads, made };
}

const uploadPanel = () => screen.findByRole("dialog", { name: "Upload plugin" });

/** Fills in the form and sends it. */
async function sendFile(panel: HTMLElement, file = FILE) {
  fireEvent.change(within(panel).getByLabelText("Plugin file"), { target: { files: [file] } });
  fireEvent.click(within(panel).getByRole("button", { name: "Upload" }));
  await waitFor(() => expect(within(panel).queryByRole("button", { name: "Upload" })).toBeNull());
}

async function begun(uploads: MockUpload[]): Promise<MockUpload> {
  await waitFor(() => expect(uploads).toHaveLength(1));
  const [upload] = uploads;
  if (!upload) throw new Error("no upload");
  return upload;
}

describe("the page Plugins", () => {
  it("lists each plugin with its version, whether it runs, its providers and its age", async () => {
    setUp({ items: [plugin(), plugin({ module: "office_lists", version: "0.9.2", waiting: 'the plugin "office_lists" was removed', providers: [] })] });
    renderLive("/plugins");
    const running = await screen.findByRole("row", { name: /example_list/ });
    expect(running).toHaveTextContent("1.4.0");
    expect(running).toHaveTextContent("Running");
    expect(running).toHaveTextContent("Example threats");
    const waiting = screen.getByRole("row", { name: /office_lists/ });
    expect(waiting).toHaveTextContent('WaitingThe plugin "office_lists" was removed.');
    expect(waiting).toHaveTextContent("None");
    expect(screen.getByText("Showing 2 plugins")).toBeInTheDocument();
  });

  it("shows a plugin's providers as links, the way to its log, and its file", async () => {
    setUp();
    renderLive("/plugins/example_list");
    expect(await screen.findByRole("link", { name: "Example threats" })).toHaveAttribute("href", "/feed-providers/threats");
    const logs = decodeURIComponent(screen.getByRole("link", { name: "Plugin logs" }).getAttribute("href") ?? "");
    expect(logs).toBe("/diagnostics?component=plugin:example_list");
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByText("example_list-1.4.0")).toBeInTheDocument();
    expect(screen.getByText("9.0 MiB")).toBeInTheDocument();
  });

  it("marks a disabled provider on the plugin's page, and not in the list", async () => {
    setUp({ items: [plugin({ providers: [{ id: "threats", name: "Example threats", enabled: false }, { id: "ads", name: "Example ads", enabled: true }] })] });
    renderLive("/plugins/example_list");
    expect(await screen.findByRole("link", { name: /^Example threats ?Disabled$/ })).toHaveAttribute("href", "/feed-providers/threats");
    expect(screen.getByRole("link", { name: "Example ads" })).toBeInTheDocument();
    expect(screen.getByRole("row", { name: /example_list/ })).not.toHaveTextContent("Disabled");
  });

  it("charts what a plugin used, with its limit", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-12-31T12:00:00Z") });
    const t = Date.parse("2026-12-31T10:00:00Z") / 1000;
    const points = (values: (number | null)[]) => values.map((v, i) => [t + i * 900, v]);
    setUp({
      routes: [{
        path: "/metrics",
        body: {
          step_s: 900,
          range: { from: new Date(t * 1000).toISOString(), to: new Date((t + 2700) * 1000).toISOString(), clipped: false },
          series: [
            { name: "core_host_cpu_count", labels: {}, edge: null, points: points([2, 2, 2]) },
            { name: "plugin_cpu_ms", labels: { module: "example_list" }, edge: null, points: points([0, 18_000, 36_000]) },
            { name: "plugin_mem", labels: { module: "example_list" }, edge: null, points: points([0, 0, 64 * 2 ** 20]) },
            { name: "plugin_mem", labels: { module: "other" }, edge: null, points: points([0, 0, 999 * 2 ** 20]) },
          ],
          boundaries: [{ series: "plugin_mem", kind: "limit", label: "Memory limit", direction: "above", value: 512 * 2 ** 20, unit: "bytes", edge: null, alert_kind: null, delay_s: null, recovers: null, source: "plugin", as_of: "current" }],
        },
      }],
    });
    renderLive("/plugins/example_list/performance");
    // 36 s of 900 s on two cores.
    expect(await screen.findByText("2%")).toBeInTheDocument();
    expect(screen.getByText("64 MiB")).toBeInTheDocument();
    expect(screen.getByText("Limit 512 MiB for each process")).toBeInTheDocument();
  });

  it("offers no removal of a plugin that was removed", async () => {
    setUp({ items: [plugin({ waiting: 'the plugin "example_list" was removed', removed: true })] });
    renderLive("/plugins/example_list/settings");
    expect(await screen.findByText("Installed file")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Remove plugin" })).toBeNull();
  });

  it("says why a plugin waits, and when there is none of that name", async () => {
    setUp({ items: [plugin({ waiting: "the plugin \"example_list\" can't run: its file is damaged" })] });
    const { unmount } = renderLive("/plugins/example_list");
    expect(await screen.findByText("This plugin can't run")).toBeInTheDocument();
    expect(screen.getAllByText("Its file is damaged.")).toHaveLength(2);
    expect(screen.getByText("Its providers wait, and their feeds keep their last version.")).toBeInTheDocument();
    unmount();
    renderLive("/plugins/other");
    expect(await screen.findByText("Picket has no plugin named other.")).toBeInTheDocument();
  });

  it("shows the process of a lookup plugin, and leads to its lookup providers", async () => {
    const lookup = (more: Partial<PluginView>) => plugin({ module: "name_reputation", kind: "lookup", ...more });
    const waiting = "the plugin \"name_reputation\" can't run: its file is damaged";
    setUp({
      items: [
        lookup({ process: { running: true, crashes: 2, memory: 23_068_672 } }),
        lookup({ module: "idle_lookup", process: { running: false, crashes: 0, memory: null } }),
        lookup({ module: "broken_lookup", waiting, process: null }),
        plugin(),
      ],
    });
    const running = renderLive("/plugins/name_reputation");
    const section = (await screen.findByRole("heading", { name: "Process" })).closest("section");
    expect(section).toHaveTextContent("StateRunningMemory22.0 MiBUnexpected ends2 since Picket started");
    expect(screen.getByRole("link", { name: "Example threats" })).toHaveAttribute("href", "/lookup-providers/threats");
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    fireEvent.click(await screen.findByRole("button", { name: "Remove plugin" }));
    expect(await screen.findByText(/The settings stay, and new names aren’t looked up until then\./)).toBeInTheDocument();
    running.unmount();

    const idle = renderLive("/plugins/idle_lookup");
    expect(await screen.findByText("Idle. It starts with the next lookup.")).toBeInTheDocument();
    expect(screen.getByText("None since Picket started")).toBeInTheDocument();
    expect(screen.queryByText("Memory")).toBeNull();
    idle.unmount();

    const broken = renderLive("/plugins/broken_lookup");
    expect(await screen.findByText("Its providers wait, and new names aren’t looked up.")).toBeInTheDocument();
    broken.unmount();

    renderLive("/plugins/example_list");
    expect(await screen.findByRole("link", { name: "Example threats" })).toHaveAttribute("href", "/feed-providers/threats");
    expect(screen.queryByRole("heading", { name: "Process" })).toBeNull();
  });
});

describe("a plugin's name", () => {
  it("stands wherever the plugin is shown, with the id once on its page", async () => {
    setUp({ items: [plugin({ name: "Example list" }), plugin({ module: "office_lists", providers: [] })] });
    renderLive("/plugins/example_list/settings");
    expect(await screen.findByRole("row", { name: /Example list/ })).toBeInTheDocument();
    expect(screen.getByRole("row", { name: /office_lists/ })).toBeInTheDocument();
    expect((await screen.findByText("Installed file")).closest("section")).toHaveTextContent("Moduleexample_list");
    fireEvent.click(screen.getByRole("button", { name: "Remove plugin" }));
    expect(await screen.findByRole("dialog", { name: "Remove Example list?" })).toBeInTheDocument();
  });

  it("can change with an upload, whose summary says for which module it is", async () => {
    const { uploads } = setUp({ routes: [{ method: "PUT", path: "/plugin-uploads/up1", body: summary({ name: "GitHub" }) }] });
    renderLive("/plugins/new");
    const panel = await uploadPanel();
    await sendFile(panel);
    await (await begun(uploads)).answer();
    expect(await within(panel).findByRole("region", { name: "Check before you install" })).toHaveTextContent("PluginGitHubModuleexample_list");
  });
});

describe("switching a plugin off and on", () => {
  const goBack = (more: object = {}) => ({ version: "1.0.5", providers: plugin().providers, changed: [], moved: [], refused: [], ...more });
  const body = (calls: Call[]) => calls[0]?.body;
  async function open(label: string, title: string) {
    fireEvent.click(await screen.findByRole("button", { name: label }));
    return screen.findByRole("dialog", { name: title });
  }
  const confirm = (dialog: HTMLElement, label: string) => fireEvent.click(within(dialog).getByRole("button", { name: label }));

  it("names the providers that wait, and switches off", async () => {
    let items = [plugin()];
    const off = () => {
      items = [plugin({ off: true, waiting: 'the plugin "example_list" is switched off' })];
      return reply(204, undefined);
    };
    const { made } = setUp({ routes: [{ path: "/plugins", body: () => ({ max_size: 1, items }) }, { method: "POST", path: "/plugins/example_list/off", body: off }] });
    renderLive("/plugins/example_list");
    const dialog = await open("Switch off", "Switch example_list off?");
    expect(dialog).toHaveTextContent("Example threatsIt waits until the plugin is switched on. The settings stay, and the feeds keep their last version.");
    confirm(dialog, "Switch off");
    expect(await screen.findByText("This plugin is switched off")).toBeInTheDocument();
    expect(body(made("POST", "/plugins/example_list/off"))).toEqual({ providers: ["threats"], secrets_to: {} });
    expect(screen.queryByText("This plugin can't run")).toBeNull();
    expect(screen.getByRole("row", { name: /example_list/ })).toHaveTextContent("Switched off");
    expect(screen.queryByText(/is switched off\.$/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Switch off" })).toBeNull();
    expect(screen.getByRole("button", { name: "Switch on" })).toBeEnabled();
  });

  it.each(["off", "on"])("keeps the question to switch it %s while somebody else does that", async (to) => {
    const items = [plugin({ off: to === "on" })];
    const look = { build: "b1", version: "1.4.0", providers: [], changed: [], moved: [], refused: [] };
    const { made } = setUp({
      items,
      routes: [
        { path: "/plugins/example_list/on/look", method: "POST", body: look },
        { path: "/plugins/example_list/on", method: "POST", body: refusal(409, "conflict", "The plugin is on already.") },
        { path: "/plugins/example_list/off", method: "POST", body: refusal(409, "conflict", "The plugin is off already.") },
      ],
    });
    const { qc } = renderLive("/plugins/example_list");
    const dialog = await open(`Switch ${to}`, `Switch example_list ${to}?`);
    await waitFor(() => expect(within(dialog).getByRole("button", { name: `Switch ${to}` })).toBeEnabled());
    items[0] = plugin({ off: to === "off" });
    const row = screen.getByRole("row", { name: /example_list/, hidden: true });
    await act(() => qc.invalidateQueries());
    await waitFor(() => expect(row).toHaveTextContent(to === "off" ? "Switched off" : "Running"));
    expect(dialog).toHaveAccessibleName(`Switch example_list ${to}?`);
    confirm(dialog, `Switch ${to}`);
    expect(await within(dialog).findByText(`The plugin is ${to} already.`)).toBeInTheDocument();
    expect(made("POST", `/plugins/example_list/${to}`)).toHaveLength(1);
    fireEvent.click(within(dialog).getByRole("button", { name: "Close dialog" }));
    expect(await screen.findByRole("button", { name: to === "off" ? "Switch on" : "Switch off" })).toBeEnabled();
  });

  it("says that the built-in version runs instead, and to which host secrets go then", async () => {
    const moved = [{ id: "threats", name: "Example threats", from: "cdn.example", to: "lists.example", secrets: ["key"] }];
    const { made } = setUp({
      items: [plugin({ built_in: "1.0.5" })],
      routes: [
        { path: "/plugins/example_list/built-in", body: goBack({ moved }) },
        { method: "POST", path: "/plugins/example_list/off", status: 204 },
      ],
    });
    renderLive("/plugins/example_list");
    const dialog = await open("Switch off", "Switch example_list off?");
    expect(await within(dialog).findByText("Secrets would go to another host")).toBeInTheDocument();
    expect(dialog).toHaveTextContent("Picket’s own example_list, version 1.0.5, runs instead.");
    confirm(dialog, "Switch off");
    await waitFor(() => expect(body(made("POST", "/plugins/example_list/off"))).toEqual({ providers: [], secrets_to: { threats: "lists.example" } }));
  });

  it("says before the click that the providers wait if the built-in version refuses one", async () => {
    const refused = [{ id: "threats", name: "Example threats", reason: "strict: not known" }];
    const { made } = setUp({
      items: [plugin({ built_in: "1.0.5" })],
      routes: [
        { path: "/plugins/example_list/built-in", body: goBack({ refused }) },
        { method: "POST", path: "/plugins/example_list/off", status: 204 },
      ],
    });
    renderLive("/plugins/example_list");
    const dialog = await open("Switch off", "Switch example_list off?");
    expect(await within(dialog).findByText("The built-in version can't run instead")).toBeInTheDocument();
    expect(dialog).toHaveTextContent("It refuses the settings of Example threats: strict: not known.");
    expect(dialog).toHaveTextContent("It waits until the plugin is switched on.");
    confirm(dialog, "Switch off");
    await waitFor(() => expect(body(made("POST", "/plugins/example_list/off"))).toEqual({ providers: ["threats"], secrets_to: {} }));
  });

  it("asks again after a refusal, and the next try says what is true then", async () => {
    let host = "lists.example";
    const moved = () => [{ id: "threats", name: "Example threats", from: "cdn.example", to: host, secrets: ["key"] }];
    const { made } = setUp({
      items: [plugin({ built_in: "1.0.5" })],
      routes: [
        { path: "/plugins/example_list/built-in", body: () => goBack({ moved: moved() }) },
        {
          method: "POST",
          path: "/plugins/example_list/off",
          body: () => {
            if (host === "other.example") return reply(204, undefined);
            host = "other.example";
            return refusal(409, "configuration_changed", '"Example threats" would send its secrets to other.example now: look at it again');
          },
        },
      ],
    });
    renderLive("/plugins/example_list");
    const dialog = await open("Switch off", "Switch example_list off?");
    await within(dialog).findByText("Secrets would go to another host");
    confirm(dialog, "Switch off");
    await waitFor(() => expect(within(dialog).getByText("other.example", { selector: "strong" })).toBeInTheDocument());
    confirm(dialog, "Switch off");
    await waitFor(() => expect(made("POST", "/plugins/example_list/off")).toHaveLength(2));
    expect(made("POST", "/plugins/example_list/off")[1]?.body).toEqual({ providers: [], secrets_to: { threats: "other.example" } });
  });

  it("runs the built-in version once it takes the settings, and removes a plugin that is off", async () => {
    const waiting = 'the plugin "example_list" is switched off. Picket\'s own version can\'t take its place: it refuses the settings of "Example threats": strict: not known';
    let items = [plugin({ built_in: "1.0.5", off: true, waiting })];
    const { made } = setUp({
      routes: [
        { path: "/plugins", body: () => ({ max_size: 1, items }) },
        { path: "/plugins/example_list/built-in", body: goBack() },
        {
          method: "POST",
          path: "/plugins/example_list/off",
          body: () => {
            items = [plugin({ built_in: "1.0.5", off: true })];
            return reply(204, undefined);
          },
        },
      ],
    });
    renderLive("/plugins/example_list");
    expect((await screen.findAllByText(/can't take its place: it refuses the settings/)).length).toBeGreaterThan(0);
    const dialog = await open("Run the built-in version", "Run the built-in version?");
    await within(dialog).findByText(/runs instead\./);
    confirm(dialog, "Run");
    expect(await screen.findByText("Picket’s own version, 1.0.5, runs instead.")).toBeInTheDocument();
    expect(made("POST", "/plugins/example_list/off")[0]?.body).toEqual({ providers: [], secrets_to: {} });
    expect(screen.queryByRole("button", { name: "Run the built-in version" })).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const back = await open("Go back to the built-in version", "Go back to the built-in version?");
    expect(back).toHaveTextContent("The plugin is removed, with its file. Picket’s own example_list goes on running.");
  });

  it("shows what changes, and switches on", async () => {
    const changed = [{ id: "threats", name: "Example threats", settings: [{ key: "part", old: "a", new: "b" }] }];
    const { made } = setUp({
      items: [plugin({ built_in: "1.0.5", off: true })],
      routes: [
        { method: "POST", path: "/plugins/example_list/on/look", body: { ...goBack({ changed }), build: "b1", version: "1.4.0", kept: [] } },
        { method: "POST", path: "/plugins/example_list/on", status: 204 },
      ],
    });
    renderLive("/plugins/example_list");
    expect(await screen.findByText("Picket’s own version, 1.0.5, runs instead.")).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "Performance" })).toBeNull();
    const dialog = await open("Switch on", "Switch example_list on?");
    expect(await within(dialog).findByText("Part: a → b")).toBeInTheDocument();
    confirm(dialog, "Switch on");
    await waitFor(() => expect(body(made("POST", "/plugins/example_list/on"))).toEqual({ build: "b1", secrets_to: {} }));
  });

  it("can't be switched on while it refuses a provider", async () => {
    const refused = [{ id: "threats", name: "Example threats", reason: "url: not allowed" }];
    setUp({
      items: [plugin({ off: true, waiting: 'the plugin "example_list" is switched off' })],
      routes: [{ method: "POST", path: "/plugins/example_list/on/look", body: { ...goBack({ refused }), build: "b1", kept: [] } }],
    });
    renderLive("/plugins/example_list");
    const dialog = await open("Switch on", "Switch example_list on?");
    expect(await within(dialog).findByText("The plugin refuses a provider")).toBeInTheDocument();
    expect(dialog).toHaveTextContent("Example threats: url: not allowed. It stays off.");
    expect(within(dialog).getByRole("button", { name: "Switch on" })).toBeDisabled();
  });

  it("says why Core refused, and that an upload stays off", async () => {
    const { uploads } = setUp({
      routes: [
        { method: "POST", path: "/plugins/example_list/off", body: () => refusal(409, "in_use", 'the provider "Late list" uses the plugin too: look at it again') },
        {
          method: "PUT",
          path: "/plugin-uploads/up1",
          body: summary({ stays_off: true, providers: plugin().providers, changed: [{ id: "threats", name: "Example threats", settings: [{ key: "part", old: "a", new: "b" }] }] }),
        },
      ],
    });
    const page = renderLive("/plugins/example_list");
    const dialog = await open("Switch off", "Switch example_list off?");
    confirm(dialog, "Switch off");
    expect(await within(dialog).findByText(/Late list/)).toBeInTheDocument();
    page.unmount();
    renderLive("/plugins/new");
    const panel = await uploadPanel();
    await sendFile(panel);
    await (await begun(uploads)).answer();
    expect(await within(panel).findByText("The plugin stays switched off")).toBeInTheDocument();
    // Nothing checks it now.
    expect(panel).toHaveTextContent("With this version it has:Part: a → b");
  });
});

describe("uploading a plugin", () => {
  it("shows the progress, says what changes, and installs", async () => {
    const providers = [
      { id: "a", name: "Stays" },
      { id: "b", name: "Changes" },
      { id: "c", name: "Keeps" },
      { id: "d", name: "Moves" },
    ];
    const move = { from: "lists.example", to: "cdn.example" };
    const { uploads, made } = setUp({
      routes: [
        {
          method: "PUT",
          path: "/plugin-uploads/up1",
          body: summary({
            providers,
            changed: [{ id: "b", name: "Changes", settings: [{ key: "api_url", old: null, new: "https://cdn.example" }, { key: "key", old: "${secret:old-key}", new: { any: "Bearer ${secret:new-key}" } }] }],
            moved: [{ id: "b", name: "Changes", ...move, secrets: ["new-key", "other"] }, { id: "d", name: "Moves", ...move, secrets: [] }],
            kept: [{ id: "c", name: "Keeps", reason: "region: none for asia" }],
          }),
        },
      ],
    });
    renderLive("/plugins/new");
    const panel = await uploadPanel();
    expect(panel).toHaveTextContent("A plugin can do everything that Picket can. Only upload a file that you trust.");
    fireEvent.click(within(panel).getByRole("button", { name: "Upload" }));
    expect(await within(panel).findByRole("alert")).toHaveTextContent("Choose the plugin’s file.");

    await sendFile(panel);
    const upload = await begun(uploads);
    expect(made("POST", "/plugin-uploads")[0]?.body).toEqual({ size: FILE.size });
    expect(upload.url).toBe("/api/ui/v1/plugin-uploads/up1?file_name=example_list-1.5.0");
    expect(upload.file).toBe(FILE);
    expect(upload.headers.get("X-Picket-UI")).toBe("1");
    expect(upload.headers.get("Content-Type")).toBe("application/octet-stream");
    upload.progress(4);
    expect(within(panel).getByRole("progressbar", { name: "Upload" })).toHaveAttribute("value", "4");
    expect(within(panel).getByRole("status")).toHaveTextContent("Uploading the file…");
    upload.progress(FILE.size);
    expect(within(panel).getByRole("status")).toHaveTextContent("Picket checks the plugin.");

    await upload.answer();
    const step = await within(panel).findByRole("region", { name: "Check before you install" });
    expect(step).toHaveFocus();
    expect(step).toHaveTextContent("Version1.5.0ReplacesVersion 1.4.0");
    const effects = within(panel).getAllByRole("listitem").map((item) => item.textContent);
    expect(effects).toEqual([
      "ChangesReads from cdn.example instead of lists.example.The plugin’s defaults changed. It is checked again at once, with:" +
        'API URL: not set → https://cdn.exampleKey: secret old-key → {"any":"Bearer secret new-key"}',
      "API URL: not set → https://cdn.example",
      'Key: secret old-key → {"any":"Bearer secret new-key"}',
      "MovesReads from cdn.example instead of lists.example.",
      "KeepsKeeps its settings. The plugin refuses its new defaults for it: region: none for asia",
    ]);
    expect(within(panel).getByText("1 stays as it is.")).toBeInTheDocument();
    expect(within(panel).getByText("Secrets would go to another host")).toBeInTheDocument();
    // One paragraph for the one provider that has secrets.
    const warning = within(panel).getByText("cdn.example", { selector: "strong" }).parentElement;
    expect(warning).toHaveTextContent("Changes would read from cdn.example instead of lists.example. That host would get the secrets new-key and other.");
    expect(within(panel).queryByText("Older than the installed one")).toBeNull();
    expect(made("POST", "/plugin-uploads/up1/install")).toHaveLength(0);

    fireEvent.click(within(panel).getByRole("button", { name: "Install" }));
    await waitFor(() => expect(window.location.pathname).toBe("/plugins/example_list"));
    expect(made("POST", "/plugin-uploads/up1/install")).toHaveLength(1);
    // What was installed isn't dropped, and the plugins are read again.
    expect(made("DELETE", "/plugin-uploads/up1")).toHaveLength(0);
    expect(made("GET", "/plugins").length).toBeGreaterThan(1);
    expect(screen.queryByRole("dialog", { name: "Upload plugin" })).toBeNull();
  });

  it("says when the file is older, and that a new plugin replaces none", async () => {
    const { uploads } = setUp({ routes: [{ method: "PUT", path: "/plugin-uploads/up1", body: summary({ version: "1.3.0", older: true }) }] });
    const first = renderLive("/plugins/new");
    const panel = await uploadPanel();
    await sendFile(panel);
    await (await begun(uploads)).answer();
    expect(await within(panel).findByText("Older than the installed one")).toBeInTheDocument();
    expect(panel).toHaveTextContent("Version 1.3.0 would replace version 1.4.0.");
    first.unmount();

    const next = setUp({ routes: [{ method: "PUT", path: "/plugin-uploads/up1", body: summary({ module: "new_list", replaces: null }) }] });
    renderLive("/plugins/new");
    const again = await uploadPanel();
    await sendFile(again);
    await (await begun(next.uploads)).answer();
    expect(await within(again).findByText("None. This plugin is new.")).toBeInTheDocument();
    expect(again).toHaveTextContent("No provider uses it yet.");
  });

  it("has nothing to confirm when this very file is installed", async () => {
    const { uploads, made } = setUp({ routes: [{ method: "PUT", path: "/plugin-uploads/up1", body: summary({ already_installed: true }) }] });
    renderLive("/plugins/new");
    const panel = await uploadPanel();
    await sendFile(panel);
    await (await begun(uploads)).answer();
    expect(await within(panel).findByText(/This very file is installed and runs: example_list 1\.5\.0/)).toBeInTheDocument();
    expect(within(panel).queryByRole("button", { name: "Install" })).toBeNull();
    fireEvent.click(within(panel).getByRole("button", { name: "Done" }));
    await waitFor(() => expect(window.location.pathname).toBe("/plugins"));
    expect(made("DELETE", "/plugin-uploads/up1")).toHaveLength(0);
  });

  it.each([
    [413, "too_large", "a plugin's file has at most 200 MiB"],
    [507, "no_room", "there isn't enough free space on Picket's drive for this file"],
  ])("shows a refusal before anything is sent (%i %s)", async (status, code, message) => {
    const { uploads } = setUp({ routes: [{ method: "POST", path: "/plugin-uploads", body: () => refusal(status, code, message) }] });
    renderLive("/plugins/new");
    const panel = await uploadPanel();
    await sendFile(panel).catch(() => undefined);
    expect(await within(panel).findByRole("alert")).toHaveTextContent(message);
    expect(uploads).toHaveLength(0);
    // The file is still there for another try.
    expect(within(panel).getByText(/example_list-1\.5\.0/)).toBeInTheDocument();
    expect(within(panel).getByRole("region", { name: "Choose the plugin" })).toHaveFocus();
  });

  it.each([
    ["plugin_unusable", "the file is a program for another processor"],
    ["plugin_refuses", 'the plugin refuses the settings of "Example threats": url: not allowed'],
  ])("shows why Core or the plugin refuses the file (%s)", async (code, message) => {
    const { uploads } = setUp({ routes: [{ method: "PUT", path: "/plugin-uploads/up1", body: () => refusal(409, code, message) }] });
    renderLive("/plugins/new");
    const panel = await uploadPanel();
    await sendFile(panel);
    await (await begun(uploads)).answer();
    expect(await within(panel).findByRole("alert")).toHaveTextContent(message);
    expect(within(panel).getByRole("button", { name: "Upload" })).toBeEnabled();
  });

  it.each([
    [404, "not_found", "this upload has ended: start again"],
    [409, "configuration_changed", "the configuration kept changing while the plugin checked it: try again"],
  ])("goes back to the start when the installation is refused (%i %s)", async (status, code, message) => {
    const { uploads } = setUp({ routes: [{ method: "POST", path: "/plugin-uploads/up1/install", body: () => refusal(status, code, message) }] });
    renderLive("/plugins/new");
    const panel = await uploadPanel();
    await sendFile(panel);
    await (await begun(uploads)).answer();
    fireEvent.click(await within(panel).findByRole("button", { name: "Install" }));
    const alert = await within(panel).findByRole("alert");
    expect(alert).toHaveTextContent("Not installed");
    expect(alert).toHaveTextContent(message);
    expect(within(panel).getByRole("button", { name: "Upload" })).toBeEnabled();
  });

  it("says in plain words that a broken connection can be tried again", async () => {
    const { uploads, made } = setUp();
    renderLive("/plugins/new");
    const panel = await uploadPanel();
    await sendFile(panel);
    (await begun(uploads)).breakOff();
    expect(await within(panel).findByRole("alert")).toHaveTextContent("The upload was interrupted. Nothing was installed. Try again.");
    await waitFor(() => expect(made("DELETE", "/plugin-uploads/up1")).toHaveLength(1));
  });

  it("stops and drops the upload when it is cancelled while the file is sent", async () => {
    const { uploads, made } = setUp();
    renderLive("/plugins/new");
    const panel = await uploadPanel();
    await sendFile(panel);
    const upload = await begun(uploads);
    fireEvent.click(within(panel).getByRole("button", { name: "Cancel" }));
    expect(upload.aborted).toBe(true);
    await waitFor(() => expect(made("DELETE", "/plugin-uploads/up1")).toHaveLength(1));
    expect(within(panel).getByRole("button", { name: "Upload" })).toBeInTheDocument();
    expect(within(panel).queryByRole("alert")).toBeNull();
  });

  it("drops what was uploaded when the panel is left before it is installed", async () => {
    const { uploads, made } = setUp();
    renderLive("/plugins/new");
    const panel = await uploadPanel();
    await sendFile(panel);
    await (await begun(uploads)).answer();
    fireEvent.click(await within(panel).findByRole("button", { name: "Close" }));
    const ask = await screen.findByRole("alertdialog");
    expect(made("DELETE", "/plugin-uploads/up1")).toHaveLength(0);
    fireEvent.click(within(ask).getByRole("button", { name: /discard/i }));
    await waitFor(() => expect(made("DELETE", "/plugin-uploads/up1")).toHaveLength(1));
    expect(window.location.pathname).toBe("/plugins");
  });

  it("installs what was confirmed also when the panel is closed meanwhile, and leaves the person where they are", async () => {
    let done = () => {};
    const waits = new Promise<void>((resolve) => {
      done = resolve;
    });
    const { uploads, made } = setUp({
      routes: [{ method: "POST", path: "/plugin-uploads/up1/install", body: () => waits.then(() => reply(204, undefined)) }],
    });
    renderLive("/plugins/new");
    const panel = await uploadPanel();
    await sendFile(panel);
    await (await begun(uploads)).answer();
    fireEvent.click(await within(panel).findByRole("button", { name: "Install" }));
    fireEvent.click(await within(panel).findByRole("button", { name: "Close" }));
    await waitFor(() => expect(window.location.pathname).toBe("/plugins"));
    const reads = made("GET", "/plugins").length;
    done();
    await waitFor(() => expect(made("GET", "/plugins").length).toBeGreaterThan(reads));
    expect(window.location.pathname).toBe("/plugins");
    expect(made("DELETE", "/plugin-uploads/up1")).toHaveLength(0);
  });

  it("signs the page out when the session ends during the upload", async () => {
    const { uploads } = setUp({
      routes: [{ method: "PUT", path: "/plugin-uploads/up1", body: () => refusal(401, "session_expired", "sign in again") }],
    });
    renderLive("/plugins/new");
    await sendFile(await uploadPanel());
    await (await begun(uploads)).answer();
    expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
  });

  it("warns when the file that should replace a plugin is another one", async () => {
    const { uploads } = setUp({ routes: [{ method: "PUT", path: "/plugin-uploads/up1", body: summary({ module: "other_list", replaces: null }) }] });
    renderLive("/plugins/example_list");
    fireEvent.click(await screen.findByRole("button", { name: "Replace" }));
    const panel = await screen.findByRole("dialog", { name: "Replace example_list" });
    await sendFile(panel);
    await (await begun(uploads)).answer();
    expect(await within(panel).findByText("This is another plugin")).toBeInTheDocument();
    expect(panel).toHaveTextContent("It doesn’t replace the plugin that you opened, which stays as it is.");
  });
});

describe("a plugin in the place of a built-in module", () => {
  const github = (more: Partial<PluginView> = {}) => plugin({ module: "github", version: "9.0.0", built_in: "1.0.4", ...more });
  const back = { version: "1.0.4", providers: [{ id: "threats", name: "Example threats" }], changed: [], moved: [], refused: [] };

  async function openWay(look: object) {
    const { made } = setUp({
      items: [github()],
      routes: [
        { path: "/plugins/github/built-in", body: { ...back, ...look } },
        { method: "DELETE", path: "/plugins/github", status: 204 },
      ],
    });
    renderLive("/plugins/github/settings");
    fireEvent.click(await screen.findByRole("button", { name: "Go back to the built-in version" }));
    const dialog = await screen.findByRole("dialog", { name: "Go back to the built-in version?" });
    await waitFor(() => expect(dialog).toHaveTextContent("Picket’s own github, version 1.0.4, takes the place of this plugin."));
    return { made, dialog, submit: within(dialog).getByRole("button", { name: "Go back" }) };
  }

  it("says what the way back changes, and goes it", async () => {
    const moved = [{ id: "threats", name: "Example threats", from: "new.example", to: "lists.example", secrets: ["list-key"] }];
    const changed = [{ id: "threats", name: "Example threats", settings: [{ key: "mode", old: "fast", new: null }] }];
    const { made, dialog, submit } = await openWay({ moved, changed });
    expect(within(dialog).getByText("Secrets would go to another host")).toBeInTheDocument();
    expect(dialog).toHaveTextContent("It is checked again with:Mode: fast → not set");
    fireEvent.click(submit);
    await waitFor(() => expect(window.location.pathname).toBe("/plugins"));
    expect(made("DELETE", "/plugins/github")[0]?.body).toEqual({ providers: [], secrets_to: { threats: "lists.example" } });
  });

  it("doesn't go it while the built-in module refuses a provider", async () => {
    const { dialog, submit } = await openWay({ refused: [{ id: "threats", name: "Example threats", reason: "unknown field `mode`" }] });
    expect(dialog).toHaveTextContent("Example threats: unknown field `mode`. Change its settings first.");
    expect(submit).toBeDisabled();
  });

  it("says which one runs", async () => {
    setUp({ items: [github({ set_aside: true })] });
    const { unmount } = renderLive("/plugins/github");
    expect(await screen.findByText("The built-in version runs")).toBeInTheDocument();
    expect(screen.getByRole("row", { name: /github/ })).toHaveTextContent("Built-in version runs");
    unmount();
    setUp({ items: [github()] });
    renderLive("/plugins/github");
    expect(await screen.findByText(/It runs in the place of Picket’s own version, 1\.0\.4\./)).toBeInTheDocument();
  });

  it("is named in the summary of an upload", async () => {
    const { uploads } = setUp({ routes: [{ method: "PUT", path: "/plugin-uploads/up1", body: summary({ module: "github", replaces: null, built_in: "1.0.4", older: true, version: "1.0.3" }) }] });
    renderLive("/plugins/new");
    const panel = await uploadPanel();
    await sendFile(panel);
    await (await begun(uploads)).answer();
    expect(await within(panel).findByText("Version 1.0.3 would replace version 1.0.4.")).toBeInTheDocument();
    expect(panel).toHaveTextContent("ReplacesPicket's own version, 1.0.4, which is newer");
  });
});

describe("removing a plugin", () => {
  async function openRemoval() {
    fireEvent.click(await screen.findByRole("button", { name: "Remove plugin" }));
    return screen.findByRole("dialog", { name: "Remove example_list?" });
  }

  it("names the providers that will wait, and tells Core which ones the person saw", async () => {
    const providers = [
      { id: "a", name: "First", enabled: true },
      { id: "b", name: "Second", enabled: true },
      { id: "c", name: "Third", enabled: true },
    ];
    const { made } = setUp({ items: [plugin({ providers })], routes: [{ method: "DELETE", path: "/plugins/example_list", status: 204 }] });
    renderLive("/plugins/example_list/settings");
    const dialog = await openRemoval();
    expect(dialog).toHaveTextContent("They wait until the plugin is uploaded again.");
    expect(dialog).toHaveTextContent("3 providers: First, Second, Third");
    fireEvent.click(within(dialog).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Remove example_list?" })).toBeNull());
    expect(made("DELETE", "/plugins/example_list")[0]?.body).toEqual({ providers: ["a", "b", "c"], secrets_to: {} });
    // Its providers wait for it, so its page stays.
    expect(window.location.pathname).toBe("/plugins/example_list/settings");
  });

  it("goes back to the list when nobody uses it", async () => {
    let items = [plugin({ providers: [] })];
    mockApi([
      { path: "/plugins", body: () => ({ max_size: 200 << 20, items }) },
      {
        method: "DELETE",
        path: "/plugins/example_list",
        body: () => {
          items = [];
          return reply(204, undefined);
        },
      },
    ]);
    renderLive("/plugins/example_list/settings");
    const dialog = await openRemoval();
    expect(dialog).toHaveTextContent("No provider uses this plugin.");
    fireEvent.click(within(dialog).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(window.location.pathname).toBe("/plugins"));
    expect(await screen.findByText(/No plugins yet\./)).toBeInTheDocument();
  });

  it("shows why it was refused, and the provider that uses it by now", async () => {
    let items = [plugin()];
    mockApi([
      { path: "/plugins", body: () => ({ max_size: 200 << 20, items }) },
      {
        method: "DELETE",
        path: "/plugins/example_list",
        body: () => {
          items = [plugin({ providers: [...plugin().providers, { id: "late", name: "Late list", enabled: true }] })];
          return refusal(409, "in_use", 'the provider "Late list" uses the plugin too: look at it again');
        },
      },
    ]);
    renderLive("/plugins/example_list/settings");
    const dialog = await openRemoval();
    expect(dialog).toHaveTextContent("Example threatsIt waits until the plugin is uploaded again.");
    await act(async () => {
      fireEvent.click(within(dialog).getByRole("button", { name: "Remove" }));
      await Promise.resolve();
    });
    expect(await within(dialog).findByRole("alert")).toHaveTextContent('the provider "Late list" uses the plugin too');
    await waitFor(() => expect(dialog).toHaveTextContent("2 providers: Example threats, Late list"));
  });
});

describe("a plugin with many providers", () => {
  const providers = Array.from({ length: 100 }, (_, i) => ({ id: `p${i}`, name: `Partner list ${i + 1}`, enabled: true }));

  it("names two in the list and says how many more there are", async () => {
    setUp({ items: [plugin({ providers })] });
    renderLive("/plugins");
    expect(await screen.findByRole("row", { name: /example_list/ })).toHaveTextContent("Partner list 1, Partner list 2 +98 more");
    // One that isn't shown finds the plugin too.
    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    fireEvent.change(await screen.findByLabelText("Search everywhere"), { target: { value: "list 77" } });
    expect(await screen.findByRole("link", { name: /example_list.*Partner list 77/ })).toHaveAttribute("href", "/plugins/example_list");
  });

  it("has each of them in the removal on demand", async () => {
    setUp({ items: [plugin({ providers })] });
    renderLive("/plugins/example_list/settings");
    fireEvent.click(await screen.findByRole("button", { name: "Remove plugin" }));
    const dialog = await screen.findByRole("dialog", { name: "Remove example_list?" });
    expect(dialog).toHaveTextContent("100 providers: Partner list 1, Partner list 2, Partner list 3 +97 more");
    fireEvent.click(within(dialog).getByRole("button", { name: "+97 more" }));
    expect(dialog).toHaveTextContent("Partner list 100");
  });

  it("lists those that an upload changes, counts the others, and shows every move of secrets", async () => {
    const moved = providers.slice(0, 5).map((p) => ({ ...p, from: "a.example", to: "b.example", secrets: ["key"] }));
    const answer = { method: "PUT", path: "/plugin-uploads/up1", body: summary({ providers, moved }) } as const;
    const { uploads } = setUp({ items: [plugin({ providers })], routes: [answer] });
    renderLive("/plugins/new");
    const panel = await uploadPanel();
    await sendFile(panel);
    await (await begun(uploads)).answer();
    expect(await within(panel).findByText("95 stay as they are.")).toBeInTheDocument();
    expect(panel).toHaveTextContent("5 providers would send their secrets elsewhere.");
    expect(panel).not.toHaveTextContent("Partner list 5 would read from");
    fireEvent.click(within(panel).getAllByRole("button", { name: "+2 more" })[0] ?? panel);
    expect(panel).toHaveTextContent("Partner list 5 would read from b.example");
  });
});
