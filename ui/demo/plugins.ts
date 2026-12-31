// The demo's plugins, and an upload that looks at a file's name only: `example_list-2.0.0` is the plugin
// `example_list` in version 2.0.0, a name with `broken` is refused, and any other is a plugin of its own.
import type { PluginGoBack, PluginSummary, PluginSwitchOn, PluginView } from "../src/api/types";
import { EXAMPLE, OFFICE, REPUTATION } from "./plugin-ids";
import { required } from "./required";
import { iso, RELEASE } from "./seed";

const HOUR = 3_600_000;
const MIB = 1 << 20;
const MAX_SIZE = 200 * MIB;

/** The settings of the demo's plugins, with a control of each kind. */
const SCHEMA = {
  type: "object",
  properties: {
    url: { type: "string", title: "List URL", description: "The https:// address of the list." },
    key: { type: ["string", "null"], format: "password", title: "Access key", description: "The key that the list's server asks for, if any." },
    region: { enum: ["world", "europe", "asia"], default: "world", title: "Region", description: "Takes only the entries seen in this part of the world." },
    max_age_days: { type: "integer", minimum: 1, maximum: 365, default: 30, title: "Longest age", description: "Leaves out entries that weren't seen for this many days." },
    include_expired: { type: "boolean", default: false, title: "Include expired entries", description: "Keeps what the list marks as over." },
    tags: { type: "array", items: { type: "string" }, title: "Tags", description: "Takes only entries with one of these tags. Without any, all are taken." },
    parameters: { type: "object", additionalProperties: { type: "string" }, title: "Parameters", description: "Added to the address of each request." },
    filter: { type: "object", properties: { minimum: { type: "integer" } }, title: "Filter", description: 'Which scores to take, such as {"minimum": 50}.' },
  },
  required: ["url"],
};

const LOOKUP_SCHEMA = {
  type: "object",
  properties: {
    server: { type: "string", title: "Server", description: "The https:// address of the service." },
    key: { type: "string", format: "password", title: "Access key", description: "The key that the service gave you." },
    minimum_score: { type: "integer", minimum: 1, maximum: 100, default: 80, title: "Lowest score to block", description: "A name with this score or a higher one is blocked." },
  },
  required: ["server", "key"],
};

/** What the plugins call themselves. The others say no name, so their id is shown. */
export const PLUGIN_NAMES: ReadonlyMap<string, string> = new Map([[EXAMPLE, "Example list"], [REPUTATION, "Example reputation"]]);
const nameOf = (module: string) => PLUGIN_NAMES.get(module) ?? null;

/** Why its providers wait, if no module of Picket's own runs instead. */
const switchedOff = (module: string) => `the plugin "${module}" is switched off`;

type Stored = Omit<PluginView, "providers">;
type Named = PluginView["providers"][number];

const missing = (module: string) => `the plugin "${module}" can't run: the plugin's file isn't there (version 0.9.2, office_lists-0.9.2)`;

function seeded(now: number): Stored[] {
  return [
    {
      module: EXAMPLE, name: nameOf(EXAMPLE), kind: "download", version: "1.4.0", file_name: "example_list-1.4.0", size: 9_437_184, uploaded_at: iso(now - 90 * HOUR), waiting: null, off: false, removed: false, built_in: null, set_aside: false,
    },
    {
      module: REPUTATION, name: nameOf(REPUTATION), kind: "lookup", version: "2.1.0", file_name: "name_reputation-2.1.0", size: 8_388_608, uploaded_at: iso(now - 200 * HOUR), waiting: null, off: false, removed: false, built_in: null, set_aside: false,
      process: { running: true, crashes: 1, memory: 23_068_672 },
    },
    { module: OFFICE, name: nameOf(OFFICE), kind: "download", version: "0.9.2", file_name: "office_lists-0.9.2", size: 7_340_032, uploaded_at: iso(now - 700 * HOUR), waiting: missing(OFFICE), off: false, removed: false, built_in: null, set_aside: false },
  ];
}

/** The download modules that Picket has itself: a plugin can take the place of one. */
const BUILT_IN = new Set(["http", "github", "gitlab", "emerging_threats", "alphamountain_threat_1000", "misp"]);
const builtIn = (module: string) => (BUILT_IN.has(module) ? RELEASE : null);

const numbers = (version: string) => version.split(".").map(Number);

function isLower(version: string, than: string) {
  const [a, b] = [numbers(version), numbers(than)];
  const at = a.findIndex((n, i) => n !== b[i]);
  return at >= 0 && (a[at] ?? 0) < (b[at] ?? 0);
}

/** What the file's name says that it is. */
function named(file: File) {
  const base = file.name.replace(/\.(bin|exe|txt)$/i, "");
  const found = /[-_ ]v?(\d+\.\d+\.\d+)/.exec(base);
  const [name, version = "1.0.0"] = found ? [base.slice(0, found.index), found[1]] : [base];
  return { module: name.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "").slice(0, 40) || "my_plugin", version };
}

function pause(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(resolve, ms);
    signal.addEventListener("abort", () => {
      clearTimeout(timer);
      reject(new Error("The upload was cancelled."));
    });
  });
}

/** `providersOf` names the providers of a module as they are then. */
export function demoPlugins(now: number, providersOf: (module: string) => Named[]) {
  let stored = seeded(now);
  const uploads = new Map<string, PluginSummary>();
  let next = 0;
  const find = (module: string) => stored.find((p) => p.module === module);

  function look(file: File): PluginSummary {
    if (/broken/i.test(file.name)) throw new Error("the plugin can't be used: the file is a program for another processor (arm64, not x86-64)");
    const { module, version } = named(file);
    const old = find(module);
    const providers = providersOf(module);
    // Another first number stands for other defaults.
    const changes = old !== undefined && numbers(version)[0] !== numbers(old.version)[0];
    return {
      module, name: nameOf(module), kind: old?.kind ?? "download", version, file_name: file.name, size: file.size, replaces: old?.version ?? null, built_in: builtIn(module),
      already_installed: old !== undefined && !old.waiting && old.file_name === file.name,
      stays_off: old?.off ?? false,
      older: isLower(version, old?.version ?? builtIn(module) ?? version),
      providers,
      changed: changes && old.kind === "download" ? providers.slice(0, 1).map((p) => ({ ...p, settings: [{ key: "max_age_days", old: 30, new: 14 }, { key: "url", old: "https://lists.example/threats", new: "https://cdn.example/threats" }] })) : [],
      moved: changes && old.kind === "download" ? providers.slice(0, 1).map((p) => ({ ...p, from: "lists.example", to: "cdn.example", secrets: module === EXAMPLE ? ["partner-key"] : [] })) : [],
      kept: changes && old.kind === "download" ? providers.slice(1, 2).map((p) => ({ ...p, reason: "region: this list has no entries for asia" })) : [],
    };
  }

  return {
    maxSize: MAX_SIZE,
    schema: (module: string) => (find(module)?.kind === "lookup" ? LOOKUP_SCHEMA : SCHEMA),
    list: (): PluginView[] => stored.map((p) => ({ ...p, providers: providersOf(p.module) })),
    waiting: (module: string) => find(module)?.waiting ?? null,
    begin() {
      const id = `upload-${++next}`;
      return Promise.resolve({ id });
    },
    async send(id: string, file: File, signal: AbortSignal, onProgress: (sent: number, total: number) => void) {
      for (let part = 1; part <= 10; part++) {
        await pause(90, signal);
        onProgress(Math.round((file.size * part) / 10), file.size);
      }
      await pause(500, signal);
      const summary = look(file);
      if (!summary.already_installed) uploads.set(id, summary);
      return summary;
    },
    install(id: string, at: number) {
      const summary = required(uploads.get(id), "demo upload");
      uploads.delete(id);
      const { module, kind, version, file_name, size } = summary;
      const process = kind === "lookup" ? { running: false, crashes: 0 } : null;
      const plugin: Stored = { module, name: nameOf(module), kind, version, file_name, size, uploaded_at: iso(at), waiting: summary.stays_off && !builtIn(module) ? switchedOff(module) : null, off: summary.stays_off, removed: false, built_in: builtIn(module), set_aside: false, process };
      stored = [...stored.filter((p) => p.module !== module), plugin].toSorted((a, b) => a.module.localeCompare(b.module));
      return summary;
    },
    lookBack: (module: string): PluginGoBack => ({ version: RELEASE, providers: providersOf(module), changed: [], moved: [], refused: [] }),
    lookOn: (module: string): PluginSwitchOn => ({ build: find(module)?.file_name ?? "", version: find(module)?.version ?? "", providers: providersOf(module), changed: [], moved: [], kept: [], refused: [] }),
    switchOff(module: string) {
      const change = (p: Stored): Stored => ({ ...p, off: true, set_aside: false, waiting: p.built_in ? null : switchedOff(module), process: null });
      stored = stored.map((p) => (p.module === module ? change(p) : p));
    },
    switchOn(module: string) {
      const change = (p: Stored): Stored => ({ ...p, off: false, waiting: null, process: p.kind === "lookup" ? { running: false, crashes: 0 } : null });
      stored = stored.map((p) => (p.module === module ? change(p) : p));
    },
    drop: (id: string) => {
      uploads.delete(id);
    },
    remove(module: string) {
      if (builtIn(module) || providersOf(module).length === 0) stored = stored.filter((p) => p.module !== module);
      else stored = stored.map((p) => (p.module === module ? { ...p, waiting: `the plugin "${module}" was removed`, removed: true, off: false, process: null } : p));
    },
  };
}
