// The uploaded plugins. An upload looks at the file's name only: `example_list-2.0.0` is the plugin `example_list` in
// version 2.0.0, a name with `broken` can't be used, and any other name is a plugin of its own.
import type { Core } from "../../core";
import { RELEASE } from "../../core";
import { random } from "../../ids";
import { secretsIn } from "../../references";
import { found, Refusal, type Routes, type Schemas } from "../../routes";
import { HOUR, iso, MINUTE, SECOND } from "../../time";
import { PLUGIN } from "../../world";

type View = Schemas["PluginView"];
type Stored = Omit<View, "providers">;
type Named = Schemas["Named"];
type Summary = Schemas["Summary"];

const MIB = 1 << 20;
const MAX_SIZE = 200 * MIB;

/** A provider as an answer names it. */
const called = ({ id, name }: { id?: string; name?: string }): Named => ({ id: id ?? "", name: name ?? id ?? "" });

/** The settings of a download plugin, with a control of each kind. */
const downloadSchema = (maxAge: number) => ({
  type: "object",
  properties: {
    url: { type: "string", title: "List URL", description: "The https:// address of the list." },
    key: { type: ["string", "null"], format: "password", title: "Access key", description: "The key that the list's server asks for, if any." },
    region: { enum: ["world", "europe", "asia"], default: "world", title: "Region", description: "Takes only the entries seen in this part of the world." },
    max_age_days: { type: "integer", minimum: 1, maximum: 365, default: maxAge, title: "Longest age", description: "Leaves out entries that weren't seen for this many days." },
    include_expired: { type: "boolean", default: false, title: "Include expired entries", description: "Keeps what the list marks as over." },
    tags: { type: "array", items: { type: "string" }, title: "Tags", description: "Takes only entries with one of these tags. Without any, all are taken." },
    parameters: { type: "object", additionalProperties: { type: "string" }, title: "Parameters", description: "Added to the address of each request." },
    filter: { type: "object", properties: { minimum: { type: "integer" } }, title: "Filter", description: 'Which scores to take, such as {"minimum": 50}.' },
  },
  required: ["url"],
});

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
const NAMES = new Map<string, string>([[PLUGIN.example, "Example list"], [PLUGIN.reputation, "Example reputation"]]);
/** The download modules that Picket has itself: a plugin can take the place of one. */
const BUILT_IN = new Set(["http", "github", "gitlab", "emerging_threats", "alphamountain_threat_1000", "misp"]);
const builtIn = (module: string) => (BUILT_IN.has(module) ? RELEASE : null);
const switchedOff = (module: string) => `the plugin "${module}" is switched off`;

/** From this version on, a download plugin leaves out entries after a shorter time and reads from another host. */
const NEW_DEFAULTS = 2;
const maxAgeOf = (version: string) => (major(version) >= NEW_DEFAULTS ? 14 : 30);
const hostOf = (version: string) => (major(version) >= NEW_DEFAULTS ? "cdn.example" : "lists.example");

const numbers = (version: string) => version.split(".").map(Number);
const major = (version: string) => numbers(version)[0] ?? 0;
function isLower(version: string, than: string): boolean {
  const [a, b] = [numbers(version), numbers(than)];
  const at = a.findIndex((n, i) => n !== b[i]);
  return at >= 0 && (a[at] ?? 0) < (b[at] ?? 0);
}

/** What a file's name says that it is. */
function named(file: string) {
  const base = file.replace(/\.(bin|exe|txt)$/i, "");
  const version = /[-_ ]v?(\d+\.\d+\.\d+)/.exec(base);
  const name = version ? base.slice(0, version.index) : base;
  return { module: name.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "").slice(0, 40) || "my_plugin", version: version?.[1] ?? "1.0.0" };
}

function seeded(core: Core): Stored[] {
  if (core.sample === "new") return [];
  const made = (module: string, version: string, size: number, hours: number, more: Partial<Stored> = {}): Stored => ({
    module, name: NAMES.get(module) ?? null, kind: "download", version, file_name: `${module}-${version}`, size, uploaded_at: iso(core.startedAt - hours * HOUR),
    waiting: null, off: false, removed: false, built_in: builtIn(module), set_aside: false, process: null, ...more,
  });
  return [
    made(PLUGIN.example, "1.4.0", 9_437_184, 90),
    made(PLUGIN.reputation, "2.1.0", 8_388_608, 200, { kind: "lookup", process: { running: true, crashes: 1, memory: 22 * MIB } }),
    made(PLUGIN.office, "0.9.2", 7_340_032, 700, { waiting: `the plugin "${PLUGIN.office}" can't run: the plugin's file isn't there (version 0.9.2, ${PLUGIN.office}-0.9.2)` }),
    made(PLUGIN.team, "1.0.3", 6_291_456, 420, { off: true, waiting: switchedOff(PLUGIN.team) }),
    // One in the place of Picket's own module, one that had to give it back, and a program that fails again and again.
    ...(core.sample === "full"
      ? [
          made("gitlab", "3.2.0", 11_534_336, 48),
          made("misp", "1.1.0", 10_485_760, 1_100, { set_aside: true }),
          made("community_scores_of_the_upstairs_annex", "0.1.12", 5_242_880, 12, { kind: "lookup", process: { running: false, crashes: 27, memory: null } }),
        ]
      : []),
  ];
}

export class Plugins {
  readonly #core: Core;
  #stored: Stored[];
  /** The permits, with the file's size and, once it was sent, what it is. */
  readonly #uploads = new Map<string, { size: number; summary?: Summary }>();
  #count = 0;

  constructor(core: Core) {
    this.#core = core;
    this.#stored = seeded(core);
  }

  list(): View[] {
    return this.#stored
      .map((p) => ({
        ...p,
        // Only a feed provider can be disabled.
        providers: this.#using(p.module).map((used) => ({ ...called(used), enabled: !("enabled" in used) || used.enabled !== false })),
      }))
      .filter((p) => !p.removed || p.providers.length > 0)
      .sort((a, b) => a.module.localeCompare(b.module));
  }

  get(module: string): View | undefined {
    return this.list().find((p) => p.module === module);
  }

  /** The form of a plugin's settings. */
  schema(module: string): object {
    const plugin = this.#stored.find((p) => p.module === module);
    return plugin?.kind === "lookup" ? LOOKUP_SCHEMA : downloadSchema(maxAgeOf(plugin?.version ?? "1"));
  }

  #using(module: string) {
    const { config } = this.#core;
    return [...config["feed-providers"].list(), ...config["lookup-providers"].list()].filter((p) => p.module === module);
  }

  providersOf(module: string): Named[] {
    return this.#using(module).map(called);
  }

  begin(size: number): Schemas["UploadPermit"] {
    if (size > MAX_SIZE) throw new Refusal(413, "too_large", "a plugin's file has at most 200 MiB");
    const id = random(`upload:${++this.#count}`, 32);
    this.#uploads.clear();
    this.#uploads.set(id, { size });
    return { id, until: iso(this.#core.now() + 15 * MINUTE) };
  }

  #permit(id: string) {
    return found(this.#uploads.get(id), "upload: it has ended");
  }

  /** The file arrived: what it is, and what installing it does. */
  sent(id: string, file: string): Summary {
    const permit = this.#permit(id);
    if (permit.summary) throw new Refusal(409, "conflict", "the file was sent already");
    if (/broken/i.test(file)) {
      this.#uploads.delete(id);
      throw new Refusal(409, "plugin_unusable", "the plugin can't be used: the file is a program for another processor (arm64, not x86-64)");
    }
    const summary = this.#look(file, permit.size);
    if (summary.already_installed) this.#uploads.delete(id);
    else permit.summary = summary;
    return summary;
  }

  #look(file: string, size: number): Summary {
    const { module, version } = named(file);
    const old = this.#stored.find((p) => p.module === module);
    const using = this.#using(module);
    const providers = this.providersOf(module);
    const other = old?.kind === "download" && maxAgeOf(version) !== maxAgeOf(old.version);
    return {
      module, version, size, providers,
      name: NAMES.get(module) ?? null,
      kind: old?.kind ?? "download",
      file_name: file,
      replaces: old?.version ?? null,
      built_in: builtIn(module),
      already_installed: old !== undefined && !old.waiting && old.file_name === file,
      stays_off: old?.off ?? false,
      older: isLower(version, old?.version ?? builtIn(module) ?? version),
      changed: other ? providers.map((p) => ({ ...p, settings: [{ key: "max_age_days", old: maxAgeOf(old.version), new: maxAgeOf(version) }] })) : [],
      moved: other ? providers.map((p, i) => ({ ...p, from: hostOf(old.version), to: hostOf(version), secrets: secretsIn(using[i]?.config) })) : [],
      kept: [],
    };
  }

  drop(id: string) {
    this.#uploads.delete(id);
  }

  install(id: string) {
    const summary = found(this.#permit(id).summary, "uploaded file");
    this.#uploads.delete(id);
    const { module, kind, version, file_name, size, stays_off, name, built_in } = summary;
    const plugin: Stored = {
      module, name, kind, version, file_name, size, built_in,
      uploaded_at: iso(this.#core.now()), waiting: stays_off && !built_in ? switchedOff(module) : null, off: stays_off, removed: false, set_aside: false, process: null,
    };
    this.#stored = [...this.#stored.filter((p) => p.module !== module), plugin];
    this.#start(module);
  }

  /** A lookup plugin's process runs a moment after the plugin may. */
  #start(module: string) {
    this.#core.areas.alerts.clear(`plugin_missing:${module}`);
    const plugin = this.#stored.find((p) => p.module === module);
    if (plugin?.kind !== "lookup" || plugin.waiting) return;
    const starting = { running: false, crashes: 0, memory: null };
    this.#change(module, { process: starting });
    this.#core.after(2 * SECOND, () => {
      // It may have been switched off, or started anew, meanwhile.
      if (this.get(module)?.process === starting) this.#change(module, { process: { running: true, crashes: 0, memory: 21 * MIB } });
    });
  }

  #change(module: string, change: Partial<Stored>) {
    this.#stored = this.#stored.map((p) => (p.module === module ? { ...p, ...change } : p));
  }

  /** Nobody may lose a provider that they weren't told of. */
  #told(module: string, providers: readonly string[] | undefined) {
    const other = builtIn(module) ? undefined : this.providersOf(module).find((p) => !providers?.includes(p.id));
    if (other) throw new Refusal(409, "in_use", `"${other.name}" uses the plugin too: look at it again`);
  }

  remove(module: string, { providers }: Schemas["Removal"]) {
    found(this.get(module), "plugin");
    this.#told(module, providers);
    if (builtIn(module) || this.providersOf(module).length === 0) {
      this.#stored = this.#stored.filter((p) => p.module !== module);
      this.#core.areas.alerts.clear(`plugin_missing:${module}`);
    } else {
      this.#change(module, { waiting: `the plugin "${module}" was removed`, removed: true, off: false, process: null });
    }
  }

  switchOff(module: string, { providers }: Schemas["Removal"]) {
    if (found(this.get(module), "plugin").off) throw new Refusal(409, "conflict", `the plugin "${module}" is switched off already`);
    this.#told(module, providers);
    this.#change(module, { off: true, set_aside: false, waiting: builtIn(module) ? null : switchedOff(module), process: null });
  }

  lookOn(module: string): Schemas["SwitchOn"] {
    const { file_name, version } = found(this.get(module), "plugin");
    return { build: file_name, version, providers: this.providersOf(module), changed: [], moved: [], kept: [], refused: [] };
  }

  switchOn(module: string, build: string) {
    const plugin = found(this.get(module), "plugin");
    if (!plugin.off && !plugin.set_aside) throw new Refusal(409, "conflict", `the plugin "${module}" is on already`);
    if (plugin.file_name !== build) throw new Refusal(409, "plugin_changed", `another version of "${module}" was uploaded since: look at it again`);
    this.#change(module, { off: false, set_aside: false, waiting: null });
    this.#start(module);
  }

  /** What going back to Picket's own module does. */
  lookBack(module: string): Schemas["GoBack"] {
    const version = found(builtIn(module), "built-in module");
    return { version, providers: this.providersOf(module), changed: [], moved: [], refused: [] };
  }
}

export const pluginRoutes = {
  "GET /plugins": (core) => ({ items: core.areas.system.pluginStore.list(), max_size: MAX_SIZE }),
  "DELETE /plugins/{module}": (core, { path, body }) => core.areas.system.pluginStore.remove(path.module, body),
  "GET /plugins/{module}/built-in": (core, { path }) => core.areas.system.pluginStore.lookBack(path.module),
  "POST /plugins/{module}/off": (core, { path, body }) => core.areas.system.pluginStore.switchOff(path.module, body),
  "POST /plugins/{module}/on": (core, { path, body }) => core.areas.system.pluginStore.switchOn(path.module, body.build),
  "POST /plugins/{module}/on/look": (core, { path }) => core.areas.system.pluginStore.lookOn(path.module),
  "POST /plugin-uploads": (core, { body }) => core.areas.system.pluginStore.begin(body.size),
  "PUT /plugin-uploads/{id}": (core, { path, query }) => core.areas.system.pluginStore.sent(path.id, query.file_name ?? ""),
  "DELETE /plugin-uploads/{id}": (core, { path }) => core.areas.system.pluginStore.drop(path.id),
  "POST /plugin-uploads/{id}/install": (core, { path }) => core.areas.system.pluginStore.install(path.id),
} satisfies Partial<Routes>;
