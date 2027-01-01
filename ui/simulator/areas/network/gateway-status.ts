// A gateway as Core sees it: what it was told to run against what it says it runs, and its last heartbeat.
import { durationSecs } from "../../../src/test/local-core";
import { RELEASE, type Core } from "../../core";
import { hash, mac, random } from "../../ids";
import { secretsIn } from "../../references";
import { found, type Schemas } from "../../routes";
import { DAY, iso, MINUTE, SECOND } from "../../time";
import type { Gateway } from "../../world";
import { versionsOf, type Version } from "./lists";
import { conditionsOf, troubleOf, type Trouble } from "./trouble";
import { APPLY_MS } from "./unifi";

type Item = Schemas["RolloutItem"];
type Status = Schemas["EdgeStatusView"];

const MIB = 1024 * 1024;
/** How versions are named in a gateway's own reports. */
const short = (id: string) => id.slice(0, 16);

const gatewayOf = (core: Core, edge: string): Gateway | undefined => core.world.gateways.find((g) => g.id === edge);

/** When the gateway last started. */
const startedAt = (core: Core, g: Gateway) => g.connectedAt ?? core.startedAt - 2 * DAY;

function endpoints(core: Core, edge: string): Schemas["DnsEndpoint"][] {
  const dns = core.settings.edge_dns;
  const online = core.gatewayOnline(edge);
  const own = core.world.networks.filter((n) => n.edge === edge && n.subnet && !n.disabled).slice(0, 4).map((n) => n.subnet.split("/")[0] ?? "");
  const addresses = own.length > 0 ? own : ["198.51.100.1"];
  const endpoint = (id: "dns" | "dot" | "doh", port: number | undefined): Schemas["DnsEndpoint"][] =>
    port ? [{ id, proto: id, bind: `[::]:${port}`, addresses: online ? addresses.map((a) => `${a}:${port}`) : [], bound: online }] : [];
  return [...endpoint("dns", dns?.port), ...(dns?.name ? [...endpoint("dot", dns.dot_port), ...endpoint("doh", dns.doh_port)] : [])];
}

/** What a list of gateways shows of each. */
export function summary(core: Core, edge: string): Schemas["StatusSummary"] {
  const gateway = gatewayOf(core, edge);
  const online = core.gatewayOnline(edge);
  const seen = core.lastSeen(edge);
  return {
    edge,
    online,
    last_seen: seen === null ? null : iso(seen),
    offline_since: online ? null : iso(seen ?? Date.parse(core.config.edges.get(edge)?.created_at ?? iso(core.startedAt))),
    alert_after_s: durationSecs(core.settings.alerts?.delays?.edge_offline ?? "") ?? 300,
    conditions: conditions(core, edge),
    dns_endpoints: gateway ? endpoints(core, edge) : [],
    edge_version: gateway?.version ?? null,
    guard: gateway ? troubleOf(core, edge).guard : null,
  };
}

/** A gateway's own conditions, and those that the open alerts tell of. */
function conditions(core: Core, edge: string): ReturnType<typeof conditionsOf> {
  const own = conditionsOf(core, edge);
  const known = new Set(own.map((c) => `${c.kind}:${c.key ?? ""}`));
  const told = core.areas.alerts.all().flatMap((a) => {
    const details = a.details;
    if (a.edge !== edge || a.state !== "open" || !details || typeof details !== "object" || !("condition" in details) || typeof details.condition !== "string") return [];
    const key = "key" in details && typeof details.key === "string" ? details.key : null;
    const severity = a.severity === "critical" ? "critical" as const : "warning" as const;
    return [{ kind: details.condition, key, since: a.first_seen, detail: "detail" in details ? details.detail : null, severity }];
  });
  return [...own, ...told.filter((c) => !known.has(`${c.kind}:${c.key ?? ""}`))];
}

// ---- The rollout ----

interface Named {
  kind: Item["kind"];
  target: string;
  /** The versions Core named, newest first. */
  versions: Version[];
}

/** The newest version of something that the gateway has applied. */
function running(core: Core, edge: string, versions: readonly Version[]): Version | undefined {
  return versions.find((v) => core.areas.network.unifi.reached(edge, v.at)) ?? (core.gatewayOnline(edge) ? undefined : versions.at(-1));
}

function reasonFor(core: Core, edge: string, { kind, target }: Named, trouble: Trouble): Pick<Item, "state" | "reason" | "detail"> {
  if (!core.gatewayOnline(edge)) return { state: "unconfirmed", reason: "offline", detail: null };
  if (trouble.failing?.bundle === target) return { state: "failed", reason: "retrying", detail: trouble.failing.reason };
  if (trouble.failing && kind === "config") return { state: "pending", reason: "behind_failure", detail: null };
  return { state: "pending", reason: "activating", detail: null };
}

function itemOf(core: Core, edge: string, named: Named, trouble: Trouble): Item | undefined {
  const [newest, older] = named.versions;
  if (!newest) return undefined;
  const fails = trouble.failing !== undefined && (named.kind === "config" || trouble.failing.bundle === named.target);
  const runs = fails ? (older ?? { head: hash(`earlier:${newest.head}`), at: 0 }) : running(core, edge, named.versions);
  const since = iso(newest.at);
  const at = { kind: named.kind, target: named.target, mixed: false, published: newest.head, published_at: since, applied: runs ? short(runs.head) : null };
  if (runs === newest && core.gatewayOnline(edge)) return { ...at, state: "applied", applied_at: iso(newest.at + APPLY_MS), reason: null, detail: null, pending_since: null };
  return { ...at, ...reasonFor(core, edge, named, trouble), applied_at: null, pending_since: since };
}

function configVersions(core: Core, edge: string): Version[] {
  const offered = core.rollout.offered.get(edge);
  const at = core.rollout.offeredAt.get(edge) ?? core.startedAt;
  const applied = core.rollout.applied.get(edge);
  const newest = offered ? [{ head: offered, at }] : [];
  return applied && applied.config !== offered ? [...newest, { head: applied.config, at: applied.at }] : newest;
}

/** The providers that gateways ask before they answer: each gateway holds their verdicts. */
function askedBefore(core: Core): string[] {
  const attached = core.config.profiles.list().flatMap((p) => (p.lookup_providers ?? []).filter((a) => a.timing !== "after_answer").map((a) => a.provider ?? ""));
  return [...new Set(attached)].filter((id) => core.config["lookup-providers"].has(id));
}

function bundlesOf(core: Core): string[] {
  const profiles = core.config.profiles.list();
  return [...new Set(profiles.flatMap((p) => [...(p.allow ?? []), ...(p.block ?? [])]))].filter((id) => core.config.bundles.has(id)).sort((a, b) => a.localeCompare(b));
}

const ORDER = ["applied", "unconfirmed", "pending", "failed"] as const;

interface Delivery {
  rollout: Schemas["Rollout"];
  items: Item[];
}

function delivery(core: Core, edge: string, trouble: Trouble): Delivery {
  const providers = askedBefore(core);
  const since = core.startedAt - 30 * DAY;
  const of = (named: Named) => itemOf(core, edge, named, trouble);
  const all = (kind: string, targets: string[], versions: (target: string) => Version[]) => targets.flatMap((target) => of({ kind, target, versions: versions(target) }) ?? []);
  const config = of({ kind: "config", target: "", versions: configVersions(core, edge) });
  const bundles = all("bundle", bundlesOf(core), (id) => versionsOf(core, id));
  const verdictSets = all("verdict_set", providers, (id) => [{ head: hash(`verdicts:${id}`), at: since }]);
  const usesSecrets = providers.some((id) => secretsIn(core.config["lookup-providers"].get(id)?.config).length > 0);
  const secrets = usesSecrets ? of({ kind: "secrets", target: "", versions: [{ head: hash(`secrets:${edge}`), at: since }] }) : undefined;
  const items = [...(config ? [config] : []), ...bundles, ...verdictSets, ...(secrets ? [secrets] : [])];
  const state = ORDER[Math.max(0, ...items.map((i) => ORDER.indexOf(i.state)))] ?? "applied";
  return { items, rollout: { state, config: config ?? null, secrets: secrets ?? null, bundles, verdict_sets: verdictSets } };
}

const heads = (items: readonly Item[], kind: string) =>
  Object.fromEntries(items.filter((i) => i.kind === kind && i.applied).map((i) => [i.target, i.applied ?? ""]));

function activation(core: Core, { rollout, items }: Delivery, trouble: Trouble): Schemas["ActivationStatus"] {
  const target = rollout.config?.published ?? null;
  const { failing } = trouble;
  const since = rollout.config?.published_at ?? iso(core.startedAt);
  if (failing) {
    const tries = Math.floor((core.now() - core.startedAt) / (10 * MINUTE)) + 12;
    return {
      target, since, state: "retrying", steps: null, not_loaded: trouble.notLoaded ?? [],
      failure: {
        component: "bundle", id: failing.bundle, head: rollout.bundles.find((b) => b.target === failing.bundle)?.published ?? null, part: "cold_shards/0", stage: failing.stage, reason: failing.reason,
        since: iso(core.startedAt - 2 * 60 * MINUTE), at: iso(core.now() - 2 * MINUTE), attempts: tries, retry_at: iso(core.now() + 8 * MINUTE),
      },
    };
  }
  const waiting = items.filter((i) => i.state === "pending");
  if (waiting.length === 0) return { target, state: "applied", since: rollout.config?.applied_at ?? since, failure: null, steps: null, not_loaded: [] };
  const past = (core.now() - Math.max(...waiting.map((i) => Date.parse(i.published_at)))) / APPLY_MS;
  const total = 4;
  return { target, state: "activating", since, failure: null, steps: { done: Math.min(total - 1, Math.max(0, Math.floor(past * total))), total }, not_loaded: [] };
}

// ---- What it reports of itself ----

const RELATION: Record<number, Schemas["ReleaseRelation"]> = { [-1]: "edge_older", 0: "same", 1: "edge_newer" };
function compare(a: string, b: string): number {
  const [x, y] = [a, b].map((v) => v.split(".").map(Number));
  const at = x?.findIndex((n, i) => n !== y?.[i]) ?? -1;
  return at < 0 ? 0 : Math.sign((x?.[at] ?? 0) - (y?.[at] ?? 0));
}

function release(core: Core, edge: string, gateway: Gateway | undefined, trouble: Trouble): Schemas["ReleaseState"] {
  const at = { core_version: RELEASE, offered: gateway ? RELEASE : null, running: gateway?.version ?? null };
  if (!gateway) return { ...at, relation: "unknown", next: "none" };
  const relation = RELATION[compare(gateway.version, RELEASE)] ?? "unknown";
  if (relation !== "edge_older") return { ...at, relation, next: relation === "edge_newer" ? "downgrade" : "none" };
  if (trouble.update?.outcome === "failed") return { ...at, relation, next: "blocked" };
  return { ...at, relation, next: core.config.edges.get(edge)?.auto_update === false ? "update" : "automatic" };
}

function hello(core: Core, g: Gateway, trouble: Trouble): Schemas["HelloInfo"] {
  return {
    addr: `${core.world.devices.find((d) => d.edge === g.id && d.equipment === "Gateway")?.address ?? "198.51.100.1"}:50412`, arch: "aarch64", at: iso(startedAt(core, g)),
    boot: random(`boot:${g.id}`, 32), edge_version: g.version, firmware: "UCGF.ipq9574.v6.1.14", firmware_changed_at: iso(core.startedAt - 20 * DAY), kernel: "5.4.213",
    lookup_modules: ["dns", "http_json"], mem_total: 3_000_000_000, os: "UniFi OS", starts: 3, updates_enabled: true,
    blocked_release: trouble.update?.outcome === "failed" ? trouble.update.version : null,
  };
}

/** Counters since the gateway started, and how full its firewall sets are. They move with the clock. */
function heartbeat(core: Core, g: Gateway, seen: number, trouble: Trouble): Record<string, unknown> {
  const asked = core.world.devices.filter((d) => d.edge === g.id).reduce((n, d) => n + d.busy, 0) || 30;
  const queries = Math.round(((seen - startedAt(core, g)) / (60 * MINUTE)) * asked * 0.6);
  const hits = Math.round(queries * 0.62);
  const entries = 9_000 + Math.round(1_400 * Math.sin(seen / (20 * MINUTE)) ** 2);
  const waiting = trouble.logs?.waiting ?? 0;
  const enforced = core.world.networks.some((n) => n.edge === g.id && n.destination === "enforce");
  return {
    at: iso(seen),
    metrics: { cache_hits: hits, cache_misses: queries - hits, stale_served: Math.round(hits / 90), fw_ack_late: 0, fw_servfail: {}, rss: 224 * MIB, cpu_ms: queries * 2 },
    fw: { sets: { picket4: { entries, max: 262_144 }, picket6: { entries: Math.round(entries / 4), max: 262_144 } }, rejects: enforced ? Math.round(queries / 400) : 0, mon_rejects: Math.round(queries / 900) },
    spool: { bytes: waiting, oldest_ts: waiting > 0 ? iso(seen - 50 * MINUTE) : null },
    logs: { dropped: trouble.logs?.dropped ?? {} },
  };
}

function interfaces(core: Core, g: Gateway, seen: number): Schemas["InterfacesView"] {
  const own = core.world.networks.filter((n) => n.edge === g.id && !n.disabled);
  const link = (index: number, name: string, kind: string, addresses: string[]): Schemas["InterfaceView"] =>
    ({ index, name, kind, mac: mac(9, index), addresses, up: true, carrier: true });
  const items = [
    link(1, "lo", "loopback", ["127.0.0.1/8", "::1/128"]),
    link(2, "eth8", "ethernet", ["203.0.113.250/30"]),
    ...(own.length > 0 ? own : [{ vlan: null, subnet: "198.51.100.1/25", tunnel: undefined }]).map((n, i) => link(i + 3, n.tunnel?.interface ?? `br${n.vlan ?? 0}`, n.tunnel ? "vti" : "bridge", n.subnet ? [n.subnet] : [])),
  ];
  return { items, truncated: false, state: core.gatewayOnline(g.id) ? "ok" : "stale", reported_at: iso(seen), since: iso(startedAt(core, g)) };
}

function nameReader(core: Core, edge: string, seen: number): Schemas["NameReaderView"] | null {
  if (!core.config.edges.get(edge)?.name_reader) return null;
  const minutes = Math.round((seen - core.startedAt) / MINUTE) + 2 * 24 * 60;
  return {
    alerts: core.areas.alerts.all().filter((a) => a.kind === "blocked_name_reached" && a.edge === edge).length,
    max_alerts: 1_000,
    status: { packets: minutes * 310, names: minutes * 42, dropped: 0, lost: 0, reason: null },
    names: { received: minutes * 42, blocked: 3, refused: 0, invalid: 0, late: 0, left_out: 0, settling_s: 0, uncertain: { no_answer: minutes }, last_at: iso(seen - 4 * SECOND) },
  };
}

const named = (items: readonly Item[], now: number): Schemas["NamedVersion"][] => items.map((i) => {
  const since = Date.parse(i.published_at);
  const pending = i.applied_at ? null : Math.round((now - since) / SECOND);
  return {
    kind: i.kind, target: i.target, id: i.published, named_at: i.published_at, active_at: i.applied_at ?? null, state: pending === null ? "active" : "pending",
    lag_s: pending ?? APPLY_MS / SECOND, completed_lag_s: pending === null ? APPLY_MS / SECOND : null, pending_age_s: pending,
  };
});

/** What a gateway that never connected leaves open. */
const NEVER = {
  hello: null, session: null, heartbeat: null, versions: null, activation: null, diag_log: null, name_reader: null, update: null, events: [], ap_guard: {}, external_health: [],
  have: { bundles: {}, config: [], verdict_sets: {}, fetched: null, release: null, in_progress: { config: null, bundles: {}, verdict_sets: {} } },
  interfaces: { items: [], reported_at: null, since: null, state: "never", truncated: false },
} satisfies Partial<Status>;

function reported(core: Core, g: Gateway, sent: Delivery, trouble: Trouble): Partial<Status> {
  const seen = core.lastSeen(g.id) ?? core.now();
  const online = core.gatewayOnline(g.id);
  const config = sent.rollout.config?.applied ?? null;
  const versions = { config, bundles: heads(sent.items, "bundle"), verdict_sets: heads(sent.items, "verdict_set") };
  const info = hello(core, g, trouble);
  const applied = core.rollout.applied.get(g.id);
  const activated = applied && !trouble.failing ? [{ at: iso(applied.at), kind: "activation_completed", detail: { target_object: applied.config } }] : [];
  return {
    hello: info,
    session: online ? { addr: info.addr ?? "", boot: info.boot ?? "", since: info.at ?? "" } : null,
    heartbeat: heartbeat(core, g, seen, trouble),
    versions,
    activation: activation(core, sent, trouble),
    have: { ...NEVER.have, config: config ? [config] : [], bundles: Object.fromEntries(Object.entries(versions.bundles).map(([id, head]) => [id, [head]])), fetched: config, release: g.version },
    interfaces: interfaces(core, g, seen),
    diag_log: trouble.diagnostics ?? { destination: "ssd", lost: 0, reason: null },
    name_reader: nameReader(core, g.id, seen),
    update: trouble.update ?? null,
    events: [...activated, ...(trouble.events ?? [])].sort((a, b) => b.at.localeCompare(a.at)),
    ap_guard: trouble.accessPoints ?? {},
    external_health: trouble.external ?? [],
  };
}

/** `GET edges/{id}/status`. */
export function gatewayStatus(core: Core, edge: string): Status {
  const def = found(core.config.edges.get(edge), "edge");
  const gateway = gatewayOf(core, edge);
  const trouble = gateway ? troubleOf(core, edge) : {};
  const sent = delivery(core, edge, trouble);
  const config = sent.rollout.config;
  return {
    ...summary(core, edge),
    ...NEVER,
    conditions: conditions(core, edge),
    name: def.name ?? edge,
    config: config?.published ?? null,
    config_published_at: config?.published_at ?? null,
    config_revision: core.rollout.revision,
    config_held: trouble.held ?? null,
    manifest: config ? hash(`manifest:${config.published}`) : null,
    manifest_published_at: config?.published_at ?? null,
    missing_heads: bundlesOf(core).filter((id) => !sent.rollout.bundles.some((b) => b.target === id)),
    missing_secrets: [],
    missing_verdict_sets: [],
    unavailable_secrets: [],
    secrets: sent.rollout.secrets?.published ?? null,
    secrets_waiting_for_key: false,
    release: { version: RELEASE },
    ready_version: null,
    release_state: release(core, edge, gateway, trouble),
    rollout: sent.rollout,
    named: named(sent.items, core.now()),
    requests: core.areas.network.gateways.requests(edge),
    sensor: null,
    ...(gateway ? reported(core, gateway, sent, trouble) : {}),
  };
}
