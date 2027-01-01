// What the sources of feed providers hold, and the modules and presets that Core brings for them.
import presetData from "../../../../apps/picket-core/data/feed-presets.json" with { type: "json" };
import fixtures from "../../../src/test/fixtures/core.json" with { type: "json" };
import { FEED_FORMATS } from "../../../src/lib/feed-formats";
import type { FeedDef, FeedProviderDef } from "../../../src/api/types";
import { random, seedOf } from "../../ids";
import type { Schemas } from "../../routes";
import { PLUGIN } from "../../world";
import type { LongList } from "./content";
import type { Format } from "./rules";
import type { ListedFile, ListsState } from "./state";

export interface Preset {
  id: string;
  title: string;
  description: string;
  bundle?: string;
  provider?: { id: string; name: string; module: string; config: Record<string, unknown>; files: { match: string; feed: Partial<FeedDef> }[] };
  feed?: Partial<FeedDef> & { id: string };
  file?: string;
}
// The file is Core's own, and Core reads it into the same form.
export const PRESETS = presetData as readonly Preset[];

const BUILT_IN: Schemas["ModuleInfo"][] = fixtures["/download-modules"].map((m) => ({
  ...m, formats: FEED_FORMATS.filter((f) => m.formats.includes(f)), name: null, built_in: true, plugin: false, off: false, waiting: null, extra_settings: [],
}));

/** Core's own modules, and those of the plugins. */
export function modules(s: ListsState): Schemas["ModuleInfo"][] {
  const { system } = s.core.areas;
  const plugins = system.plugins().filter((p) => p.kind === "download" && !p.set_aside);
  const own = BUILT_IN.map((m) => {
    const plugin = plugins.find((p) => p.module === m.id);
    return plugin ? { ...m, name: plugin.name ?? null, plugin: !plugin.off, off: plugin.off, waiting: plugin.waiting ?? null } : m;
  });
  const others = plugins.filter((p) => !BUILT_IN.some((m) => m.id === p.module)).map((p): Schemas["ModuleInfo"] => ({
    id: p.module, name: p.name ?? null, plugin: true, built_in: false, off: p.off, waiting: p.waiting ?? null, extra_settings: [],
    lists_files: true, fixed_file: null, formats: ["plain"], default_feed: { format: "plain", category: "security" }, config_schema: system.pluginStore.schema(p.module),
  }));
  return [...own, ...others].sort((a, b) => a.id.localeCompare(b.id));
}
export const fixedFile = (module: string | undefined) => BUILT_IN.find((m) => m.id === module)?.fixed_file ?? null;

const files = (holds: ListedFile["holds"], ...names: string[]): ListedFile[] => names.map((file) => ({ file, holds }));
const rules = (...names: string[]) => files("suricata", ...names.map((n) => `rules/${n}.rules`));

const HAGEZI = [
  ...files("adblock", ...["doh", "fake", "gambling", "legacy-2023", "light", "native.apple", "native.winoffice", "popupads", "pro", "tif", "ultimate"].map((n) => `adblock/${n}.txt`)),
  ...files("hosts", ...["doh", "gambling", "light", "pro", "tif", "ultimate"].map((n) => `hosts/${n}.txt`)),
  ...files("plain", ...["light", "pro", "tif"].map((n) => `wildcard/${n}-onlydomains.txt`)),
  ...files(null, "LICENSE", "README.md", "docs/sources/overview.md"),
];
const EMERGING_THREATS = [
  ...rules(
    "botcc", "ciarmy", "compromised", "drop", "dshield", "threatview_CS_c2", "tor", "emerging-adware_pup", "emerging-attack_response", "emerging-chat", "emerging-coinminer",
    "emerging-current_events", "emerging-dns", "emerging-dyn_dns", "emerging-exploit", "emerging-exploit_kit", "emerging-file_sharing", "emerging-hunting", "emerging-info", "emerging-malware",
    "emerging-mobile_malware", "emerging-p2p", "emerging-phishing", "emerging-remote_access", "emerging-scan", "emerging-ta_abused_services", "emerging-user_agents", "emerging-web_client",
    "emerging-web_specific_apps", "emerging-worm",
  ),
  ...files("plain", "rules/compromised-ips.txt"),
];
const MISP = files("plain", "Credential harvesting domains", "Phishing campaign 2026-12", "Ransomware C2 infrastructure");
/** A repository of lists that nobody described. */
const ORDINARY: ListedFile[] = [
  ...files("adblock", "lists/ads.txt", "lists/tracking.txt"),
  ...files("plain", "lists/domains.txt"),
  ...files("ambiguous", "lists/mixed.txt"),
  ...files(null, "README.md"),
];
const BY_PROVIDER: Record<string, readonly ListedFile[]> = {
  hagezi: HAGEZI,
  "oisd-big": [...files("adblock", "abp_big.txt", "abp_nsfw.txt", "abp_small.txt"), ...files(null, "README.md")],
  "emerging-threats": EMERGING_THREATS,
  adguard: [...files("adblock", "Filters/filter.txt"), ...files(null, "README.md")],
};

/** What a provider's source lists. */
export function listingOf(p: FeedProviderDef): ListedFile[] {
  const fixed = fixedFile(p.module);
  if (fixed) return files("adblock", fixed);
  const usual: Record<string, ListedFile[]> = { misp: MISP, emerging_threats: EMERGING_THREATS, [PLUGIN.example]: files("plain", "domains.txt"), [PLUGIN.office]: files("plain", "domains.txt"), [PLUGIN.team]: files("plain", "domains.txt") };
  const known = BY_PROVIDER[p.id ?? ""] ?? usual[p.module ?? ""] ?? ORDINARY;
  const named = (p.files ?? []).map((f) => f.match).filter((m) => !m.includes("*") && !known.some((f) => f.file === m));
  return [...known, ...files("adblock", ...named)];
}

/** How many rules the well-known lists have: DNS, IP, and signatures. */
const SIZES: Record<string, [dns: number, ip: number, signatures: number]> = {
  "hagezi-adblock-tif": [642_310, 0, 0],
  "hagezi-adblock-ultimate": [271_905, 0, 0],
  "hagezi-adblock-pro": [184_000, 0, 0],
  "hagezi-adblock-light": [92_418, 0, 0],
  "hagezi-adblock-fake": [14_820, 0, 0],
  "hagezi-adblock-popupads": [52_344, 0, 0],
  "oisd-big-abp-big": [213_677, 0, 0],
  alphamountain: [1_000, 0, 0],
  adguard: [51_200, 0, 0],
  firehol: [0, 4_512, 0],
  "emerging-threats-rules-emerging-malware": [9_412, 0, 14_206],
  "emerging-threats-rules-emerging-exploit-kit": [214, 0, 1_093],
  "emerging-threats-rules-emerging-phishing": [1_860, 0, 2_417],
  "emerging-threats-rules-emerging-mobile-malware": [1_121, 0, 1_508],
  "emerging-threats-rules-emerging-coinminer": [96, 0, 143],
  "emerging-threats-rules-emerging-current-events": [37, 0, 88],
  "emerging-threats-rules-botcc": [0, 312, 21],
  "emerging-threats-rules-compromised": [0, 540, 27],
  "emerging-threats-rules-compromised-ips": [0, 540, 0],
  "emerging-threats-rules-drop": [0, 1_431, 48],
  "emerging-threats-rules-dshield": [0, 20, 1],
  "emerging-threats-rules-threatview-cs-c2": [0, 187, 12],
  "emerging-threats-rules-ciarmy": [0, 9_800, 98],
  "emerging-threats-rules-emerging-info": [1_204, 0, 2_310],
};

/** What a list that a provider's feed reads holds. */
export function longList(feed: string, format: Format, written: LongList["written"] = {}): LongList {
  const usual = 300 + (seedOf(`size:${feed}`) % 4_000);
  const [dns, ip, signatures] = SIZES[feed] ?? [usual, 0, format === "suricata" ? usual + 40 : 0];
  return { count: dns + ip, fill: ip > 0 ? "ip" : "dns", written, signatures };
}

/** The id that Core gives a feed of a provider's file (feeds/select.rs `feed_id`), if no other has it. */
export function feedIdOf(provider: string, file: string): string {
  const stem = file.replace(/(?<=[^/])\.[^./]*$/, "").split("?")[0] ?? "";
  const plain = `${provider}-${stem}`.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
  return plain.slice(0, 58).replace(/-$/, "");
}

/** The version of a source that the page names with its changes. */
export const sourceVersion = (provider: string, source: number) => random(`source:${provider}:${source}`, 16);
