// Adapt the shared simulator's resolved fields to the console's form controls.
// Only keys in the draft are explicit. An explicit value may equal its baseline.
import { ownedOf, viewOf } from "../src/test/net-model";
import type { ResolvedView } from "../src/api/types";
import { lookupModules, protocols, isPluginLookup, isPluginSource, providerModuleFor, yes, type Area, type Values, type Entry, type DnsRule } from "./catalog";
import fixtures from "virtual:review-data";

type Preset = { id: string; title: string; provider?: { module: string } };
const feeds = fixtures["/feed-presets"] as Preset[];
export function presetLabel(page: Area, v: Values) {
  return presetsFor(page, v).find((p) => p.id === v.preset)?.title ?? "Picket defaults";
}
// The table knows the resource type before an editor has a source or module.
const presetSources = {
  lookups: (v: Values) => lookupModules.find((m) => m.id === v.module)?.presets ?? [],
  providers: (v: Values) => feeds.filter((f) => f.provider?.module === providerModuleFor(v.source)),
  upstreams: () => fixtures["/upstream-presets"] as Preset[],
  groups: () => fixtures["/upstream-group-presets"] as Preset[],
};
export const supportsPresets = (page: string): page is keyof typeof presetSources => Object.hasOwn(presetSources, page);
export function presetsFor(page: Area, values: Values): Preset[] {
  return supportsPresets(page) ? presetSources[page](values) : [];
}

export type Duplicable = keyof typeof presetSources | "profiles" | "bundles";
export const canDuplicate = (page: string): page is Duplicable =>
  page === "profiles" || page === "bundles" || supportsPresets(page);

export function hasTransport(page: Area, preset: Values["preset"] | undefined) {
  return page === "upstreams" || (page === "groups" && preset !== "cloudflare" && preset !== "cloudflare-security");
}

export function presetOf(page: Area, v: Values) {
  if (!v.preset) return;
  const params: Values = {};
  if (page === "upstreams" || page === "groups") {
    if (v.preset === "nextdns") params.profile = v.configuration ?? "";
    if (hasTransport(page, v.preset)) params.transport = v.serviceProtocol ?? "dot";
    if (page === "upstreams") params.address = v.addressSlot ?? "v4a";
  }
  return { id: String(v.preset), params };
}

type Resolve = (path: string, method: string, body: object) => ResolvedView;
type PresetMember = { slot: string; left_out: boolean; upstream: { name: string } };
type FieldWriter = (view: Pick<ResolvedView, "inherited" | "provenance">, paths: Record<string, string>) => void;

function displayFieldValue(value: unknown): string | string[] {
  if (Array.isArray(value)) return value as string[];
  if (typeof value === "boolean") return yes(value);
  if (typeof value === "string" || typeof value === "number") return String(value);
  return "";
}

function formatCacheTtl(raw: unknown) {
  const seconds = Number(raw);
  if (seconds && seconds % 86400 === 0) return `${seconds / 86400}d`;
  if (seconds && seconds % 3600 === 0) return `${seconds / 3600}h`;
  return `${seconds}s`;
}

function applyLookupLayer(
  v: Values,
  preset: ReturnType<typeof presetOf>,
  label: string,
  resolve: Resolve,
  baseline: Values,
  sources: Record<string, string>,
  fields: FieldWriter,
): DnsRule[] {
  const mod = String(v.module || "dns");
  // The demo data has no defaults of a plugin's module. Those that every module has are the same.
  const view = resolve(`/lookup-modules/${isPluginLookup(v) ? "http_json" : mod}/resolve`, "POST", mod === "dns" ? { preset } : {});
  fields(view, {
    category: "category",
    failure: "fail_mode",
    timeout: "before_answer_timeout_ms",
    background: "after_answer_timeout_ms",
    blockTTL: "cache.block_ttl_s",
    cleanTTL: "cache.clean_ttl_s",
    qtypes: "scope.qtypes",
    include_bundles: "scope.include_bundles",
    exclude_bundles: "scope.exclude_bundles",
  });
  baseline.blockTTL = formatCacheTtl(baseline.blockTTL);
  baseline.cleanTTL = formatCacheTtl(baseline.cleanTTL);
  if (isPluginLookup(v)) {
    baseline.dnsGroup = "";
    sources.dnsGroup = "Picket default";
    return [];
  }
  if (mod !== "dns") {
    const schema = lookupModules.find((m) => m.id === mod)?.config_schema as {
      properties: { method: { default: string } };
    };
    baseline.method = schema.properties.method.default;
    sources.method = "Picket default";
    baseline.auth = "Bearer token";
    baseline.dnsGroup = "";
    sources.dnsGroup = "Picket default";
    baseline.expected = "block";
    baseline.schedule = "0 * * * *";
    return [];
  }
  fields(view, {
    test: "config.self_test.name",
    qtype: "config.qtype",
    expected: "config.self_test.expect",
    schedule: "config.self_test.cron",
  });
  baseline.expected ||= "block";
  baseline.schedule ||= "0 * * * *";
  const config = (view.inherited as { config: { rules: (Omit<DnsRule, "when"> & { when: Record<string, string | number | boolean | (string | number)[]> })[] } }).config;
  sources.rules = preset ? "Preset · " + label : "Picket default";
  return config.rules.map((rule) => ({
    id: rule.id,
    verdict: rule.verdict,
    when: Object.fromEntries(
      Object.entries(rule.when).map(([key, value]) => [key, Array.isArray(value) ? value.join(", ") : String(value)]),
    ),
  }));
}

function applyProviderLayer(
  v: Values,
  preset: ReturnType<typeof presetOf>,
  label: string,
  resolve: Resolve,
  baseline: Values,
  sources: Record<string, string>,
  fields: FieldWriter,
) {
  baseline.auth = "Bearer token";
  const mod = providerModuleFor(v.source);
  const view = resolve("/download-modules/" + mod + "/resolve", "POST", { preset });
  if (mod === "github") {
    fields(view, { repo: "config.repo", branch: "config.branch" });
    if (!baseline.branch) sources.branch = "Repository default";
    const config = (view.inherited as { config: { owner?: string } }).config;
    if (config.owner) baseline.repo = config.owner + "/" + String(baseline.repo);
  } else if (mod === "gitlab") {
    fields(view, { server: "config.base_url", project: "config.project", branch: "config.branch", folder: "config.folder" });
    if (!baseline.branch) sources.branch = "Repository default";
  } else if (mod === "emerging_threats") {
    fields(view, { suricataVersion: "config.suricata_version", baseUrl: "config.base_url" });
  } else if (mod === "alphamountain_threat_1000") {
    fields(view, { minRiskScore: "config.min_risk_score", feedUrl: "config.url" });
  } else if (mod === "misp") {
    fields(view, { mispUrl: "config.url", toIdsOnly: "config.to_ids_only", publishedOnly: "config.published_only" });
  } else if (!isPluginSource(v.source)) {
    fields(view, { url: "config.url" });
  }
  fields(view, { trigger: "trigger.kind" });
  const trigger = (view.inherited as { trigger?: { cron?: string } }).trigger;
  if (trigger?.cron) baseline.cron = trigger.cron;
  sources.trigger = view.provenance.trigger?.source === "preset" ? "Preset · " + label : "Picket default";
}

function applyUpstreamLayer(
  page: "upstreams" | "groups",
  v: Values,
  preset: ReturnType<typeof presetOf>,
  baseline: Values,
  fields: FieldWriter,
): { problem?: string; members: PresetMember[] } {
  const view = viewOf(page === "groups" ? "group" : "upstream", { preset, exclude: v.exclude });
  const problem = view.preset_problem;
  if (page === "groups") {
    fields(view, { strategy: "strategy", optimistic: "optimistic" });
    return { problem, members: problem ? [] : (view.effective.preset_members as PresetMember[]) };
  }
  if (preset) fields(view, { operator: "operator" });
  fields(view, { ip: "ip", port: "port", transport: "protocol", host: "tls_host", path: "path", trust: "trust_store" });
  baseline.transport = protocols[String(baseline.transport) as keyof typeof protocols];
  if (!preset) baseline.ip = "";
  return { problem, members: [] };
}

export function layerFor(page: Area, v: Values, resolve: Resolve) {
  const preset = presetOf(page, v);
  const label = presetLabel(page, v);
  const baseline: Values = {};
  const sources: Record<string, string> = {};
  let problem: string | undefined;
  let rules: DnsRule[] = [];
  let members: PresetMember[] = [];
  const fields: FieldWriter = (view, paths) => {
    for (const [key, path] of Object.entries(paths)) {
      const value = path
        .split(".")
        .reduce<unknown>((node, k) => (node as Record<string, unknown> | undefined)?.[k], view.inherited);
      baseline[key] = displayFieldValue(value);
      sources[key] = view.provenance[path]?.source === "preset" ? "Preset · " + label : "Picket default";
    }
  };
  if (page === "lookups") {
    rules = applyLookupLayer(v, preset, label, resolve, baseline, sources, fields);
  } else if (page === "providers") {
    applyProviderLayer(v, preset, label, resolve, baseline, sources, fields);
  } else if (page === "upstreams" || page === "groups") {
    ({ problem, members } = applyUpstreamLayer(page, v, preset, baseline, fields));
  }
  for (const key of ["category", "failure", "strategy", "trigger"]) {
    if (baseline[key]) baseline[key] = String(baseline[key]).replace(/^./, (s) => s.toUpperCase());
  }
  return { baseline, sources, problem, members, rules };
}

export function groupServers(id: string, v: Values): Entry[] {
  return ownedOf({ id, preset: presetOf("groups", v), exclude: v.exclude }).map((u) => ({
    id: String(u.id),
    name: String(u.name),
    owner: id,
    values: {
      preset: v.preset ?? "",
      transport: protocols[String(u.protocol) as keyof typeof protocols],
      operator: typeof u.operator === "string" ? u.operator : "",
      ip: String(u.ip),
      port: String(u.port),
      host: String(u.tls_host),
      path: typeof u.path === "string" ? u.path : "",
    },
  }));
}
