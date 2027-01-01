// What names what in the configuration, as Core works it out (apps/picket-core/src/config/refs.rs).
import { ignoreBundleOf } from "../src/features/bundles/picket";
import type { Kind } from "./collection";
import type { Core } from "./core";
import { Refusal, type Schemas } from "./routes";

type RefKind = Schemas["EntityKind"];
interface Reference {
  from: [RefKind, string];
  field: string;
  role: string;
  to: [RefKind, string];
}

const COLLECTION: Partial<Record<RefKind, Kind>> = {
  edge: "edges",
  profile: "profiles",
  upstream: "upstreams",
  upstream_group: "upstream-groups",
  proxy: "proxies",
  sqs_queue: "sqs-queues",
  trust_store: "trust-stores",
  forward_zone: "forward-zones",
  feed_provider: "feed-providers",
  feed: "feeds",
  bundle: "bundles",
  lookup_provider: "lookup-providers",
};
export const REF_KIND = Object.fromEntries(Object.entries(COLLECTION).map(([ref, kind]) => [kind, ref])) as Record<Kind, RefKind>;

/** The secrets that `${secret:name}` names in a value, at any depth. */
export function secretsIn(value: unknown): string[] {
  if (typeof value === "string") return [...value.matchAll(/\$\{secret:([^}]+)\}/g)].map((m) => m[1] ?? "");
  if (Array.isArray(value)) return value.flatMap(secretsIn);
  return value && typeof value === "object" ? Object.values(value).flatMap(secretsIn) : [];
}

function settingsReferences(core: Core, out: Reference[]) {
  const push = (field: string, role: string, kind: RefKind, id: string | null | undefined) => {
    if (id) out.push({ from: ["settings", "settings"], field, role, to: [kind, id] });
  };
  const s = core.settings;
  const resolver: unknown = s.resolver;
  if (resolver && typeof resolver === "object" && "group" in resolver) push("resolver", "core_resolver", "upstream_group", String(resolver.group));
  push("crosscheck.group", "crosscheck", "upstream_group", s.crosscheck?.group);
  push("dnssec.group", "dnssec", "upstream_group", s.dnssec?.group);
  for (const category of ["security", "privacy", "mixed"] as const) {
    for (const b of s.safety_checks?.[category] ?? []) push(`safety_checks.${category}`, "safety_check", "bundle", b);
  }
}

type Push = (from: [RefKind, string], field: string, role: string, kind: RefKind, ids: readonly (string | null | undefined)[]) => void;

function profileReferences(core: Core, push: Push) {
  for (const p of core.config.profiles.list()) {
    const from: [RefKind, string] = ["profile", p.id ?? ""];
    push(from, "allow", "allow", "bundle", p.allow ?? []);
    push(from, "block", "block", "bundle", p.block ?? []);
    push(from, "trial_bundles", "trial", "bundle", p.trial_bundles ?? []);
    push(from, "forward_zones", "forward_zone", "forward_zone", p.forward_zones ?? []);
    for (const a of p.lookup_providers ?? []) {
      push(from, "lookup_providers", "lookup", "lookup_provider", [a.provider]);
      push(from, "lookup_providers.include_bundles", "lookup_scope", "bundle", a.include_bundles ?? []);
      push(from, "lookup_providers.exclude_bundles", "lookup_scope", "bundle", a.exclude_bundles ?? []);
    }
    push(from, "upstream_group", "upstream_group", "upstream_group", [p.upstream_group]);
    push(from, "traffic_alerts.lookup_providers", "alert_lookup", "lookup_provider", p.traffic_alerts?.lookup_providers ?? []);
  }
}

function connectionReferences(core: Core, push: Push) {
  const { config } = core;
  for (const p of config.proxies.list()) {
    push(["proxy", p.id], "trust_store", "trust", "trust_store", [p.trust_store]);
    push(["proxy", p.id], "authentication", "credential", "secret", secretsIn(p.authentication));
  }
  for (const q of config["sqs-queues"].list()) {
    push(["sqs_queue", q.id], "proxy", "proxy", "proxy", [q.proxy]);
    push(["sqs_queue", q.id], "secret_access_key", "credential", "secret", secretsIn([q.access_key_id, q.secret_access_key]));
  }
  for (const { edge, secret, trustStore } of core.areas.network.controllers()) {
    push(["edge", edge], "unifi.api_key_secret", "credential", "secret", [secret]);
    push(["edge", edge], "unifi.trust_store", "trust", "trust_store", [trustStore]);
  }
}

/** Every reference in the configuration. */
export function allReferences(core: Core): Reference[] {
  const out: Reference[] = [];
  const push: Push = (from, field, role, kind, ids) => {
    for (const id of ids) if (id) out.push({ from, field, role, to: [kind, id] });
  };
  settingsReferences(core, out);
  profileReferences(core, push);
  const { config } = core;
  for (const b of config.bundles.list()) {
    push(["bundle", b.id ?? ""], "feeds", "member", "feed", (b.feeds ?? []).map((f) => f.feed));
    if ((b.purpose ?? "block") === "block") push(["bundle", b.id ?? ""], "ignore", "ignore", "bundle", [ignoreBundleOf(b)].filter((id) => config.bundles.has(id ?? "")));
  }
  for (const f of config.feeds.list()) push(["feed", f.id ?? ""], "provider", "provider", "feed_provider", [f.provider]);
  for (const p of config["feed-providers"].list()) {
    const from: [RefKind, string] = ["feed_provider", p.id ?? ""];
    push(from, "proxy", "proxy", "proxy", [p.proxy]);
    push(from, "trust_store", "trust", "trust_store", [p.trust_store]);
    if (p.trigger?.kind === "sqs") push(from, "trigger.queue", "queue", "sqs_queue", [p.trigger.queue]);
    push(from, "config", "credential", "secret", secretsIn(p.config));
  }
  for (const p of config["lookup-providers"].list()) {
    const from: [RefKind, string] = ["lookup_provider", p.id ?? ""];
    push(from, "scope.include_bundles", "lookup_scope", "bundle", p.scope?.include_bundles ?? []);
    push(from, "scope.exclude_bundles", "lookup_scope", "bundle", p.scope?.exclude_bundles ?? []);
    push(from, "trust_store", "trust", "trust_store", [p.trust_store]);
    const group = (p.config as { servers?: { group?: unknown } } | undefined)?.servers?.group;
    push(from, "proxy", "proxy", "proxy", [p.proxy]);
    push(from, "dns_group", "upstream_group", "upstream_group", [p.dns_group]);
    push(from, "config.servers.group", "verdict_servers", "upstream_group", [typeof group === "string" ? group : undefined]);
    push(from, "config", "credential", "secret", secretsIn(p.config));
  }
  for (const u of config.upstreams.list()) push(["upstream", u.id ?? ""], "trust_store", "trust", "trust_store", [u.trust_store]);
  for (const g of config["upstream-groups"].list()) {
    push(["upstream_group", g.id ?? ""], "upstreams", "member", "upstream", g.upstreams ?? []);
    push(["upstream_group", g.id ?? ""], "proxy", "proxy", "proxy", [g.proxy]);
  }
  for (const z of config["forward-zones"].list()) push(["forward_zone", z.id ?? ""], "group", "upstream_group", "upstream_group", [z.group]);
  connectionReferences(core, push);
  return out;
}

function nameOf(core: Core, kind: RefKind, id: string): { name: string | null; exists: boolean } {
  const collection = COLLECTION[kind];
  if (!collection) return { name: null, exists: kind === "settings" || core.areas.system.hasSecret(id) };
  const entity = core.config[collection].get(id) as { name?: string } | undefined;
  return { name: entity?.name ?? null, exists: entity !== undefined };
}

export function referencesOf(core: Core, kind: RefKind, id: string): Schemas["References"] {
  const all = allReferences(core);
  const item = (r: Reference, [k, other]: [RefKind, string]): Schemas["RefItem"] => ({ kind: k, id: other, field: r.field, role: r.role, ...nameOf(core, k, other) });
  return {
    kind,
    id,
    used_by: all.filter((r) => r.to[0] === kind && r.to[1] === id).map((r) => item(r, r.from)),
    uses: all.filter((r) => r.from[0] === kind && r.from[1] === id).map((r) => item(r, r.to)),
    complete: true,
  };
}

/** Core keeps what something else names: it refuses the delete and says at which fields. */
export function refuseIfUsed(core: Core, kind: RefKind, id: string) {
  const { used_by } = referencesOf(core, kind, id);
  // A feed leaves its bundles as it goes. A provider with feeds is refused with another answer.
  const blocking = used_by.filter((r) => !(kind === "feed_provider" && r.kind === "feed") && !(kind === "feed" && r.kind === "bundle"));
  const first = blocking[0];
  if (!first) return;
  const issues = blocking.map((r): Schemas["Issue"] => ({
    severity: "error", entity: r.kind, id: r.id, field: r.field, code: `unknown_${kind}`, message: `${kind.replaceAll("_", " ")} "${id}" doesn't exist`,
  }));
  throw new Refusal(422, "invalid", `${first.kind.replaceAll("_", " ")} "${first.name ?? first.id}" still uses it`, { issues });
}
