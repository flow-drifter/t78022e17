// Core's upstreams and upstream groups with live defaults (#12, decision record 0220 "Upstreams and
// groups"; core's `config::presets` and `config::net_live`), for the tests and the demo: the
// presets as core builds them, each entity kept as its intent (managed fields and overrides), its
// view (`/resolved`, the draft endpoints) and its effective definition, and a group's owned
// members (`<group>--<slot>`) built from its preset on every read. Pure: the demo uses it too
// (test/net-core.ts serves it to the tests).
import { isPlain, resolveLayers } from "./layers";

type Rec = Record<string, unknown>;

export const SLOTS = ["v4a", "v4b", "v6a", "v6b"] as const;
const SEP = "--";

const SERVICES: Record<string, { title: string; operator: string; addrs: readonly [string, string, string, string] }> = {
  cloudflare: { title: "Cloudflare", operator: "cloudflare", addrs: ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"] },
  "cloudflare-security": { title: "Cloudflare Security", operator: "cloudflare", addrs: ["1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002"] },
  quad9: { title: "Quad9", operator: "quad9", addrs: ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"] },
  nextdns: { title: "NextDNS", operator: "nextdns", addrs: ["45.90.28.0", "45.90.30.0", "2a07:a8c0::", "2a07:a8c1::"] },
};

export const presetOperators = [...new Set(Object.values(SERVICES).map((service) => service.operator))];

// The presets' list (`GET upstream-presets`, `GET upstream-group-presets`) is among core's captured
// answers (fixtures/core.json); what each builds is here.

type Built<T> = { ok: T } | { error: string };

function paramsOf(p: unknown, allowed: string[]): Built<Rec> {
  const v = p === null || p === undefined ? {} : p;
  if (!isPlain(v)) return { error: "invalid preset parameters" };
  const unknown = Object.keys(v).find((k) => !allowed.includes(k));
  if (unknown) return { error: `invalid preset parameters: unknown field \`${unknown}\`` };
  if (v.transport !== undefined && v.transport !== "dot" && v.transport !== "doh") return { error: "invalid preset parameters: transport" };
  if (v.address !== undefined && !SLOTS.includes(v.address as never)) return { error: "invalid preset parameters: address" };
  return { ok: v };
}

function profileOf(p: unknown): Built<string> {
  const s = typeof p === "string" ? p.trim() : "";
  if (s === "" || s.length > 32 || !/^[A-Za-z0-9]+$/.test(s)) return { error: "profile: the NextDNS configuration ID, letters and digits" };
  return { ok: s.toLowerCase() };
}

/** A service's TLS name and DoH path over DoT or DoH (`presets::build_upstream`); NextDNS's carry the profile. */
const ENDPOINTS: Record<string, (t: string, prof: string | null) => [string, string | null]> = {
  cloudflare: (t) => (t === "dot" ? ["one.one.one.one", null] : ["cloudflare-dns.com", "/dns-query"]),
  "cloudflare-security": (t) => ["security.cloudflare-dns.com", t === "doh" ? "/dns-query" : null],
  nextdns: (t, prof) => (t === "dot" ? [`${prof}.dns.nextdns.io`, null] : ["dns.nextdns.io", `/${prof}`]),
  quad9: (t) => ["dns.quad9.net", t === "doh" ? "/dns-query" : null],
};

/** The NextDNS profile a preset's parameters name (required for NextDNS, none for the others). */
function presetProfile(id: string, params: Rec): Built<string | null> {
  if (id !== "nextdns") return { ok: null };
  if (params.profile === undefined) return { error: "invalid preset parameters: missing field `profile`" };
  return profileOf(params.profile);
}

/** An upstream preset built (`presets::build_upstream`): its layer and the name an owned member takes. */
export function buildUpstream(id: string, params: unknown): Built<{ title: string; name: string; layer: Rec }> {
  const service = Object.hasOwn(SERVICES, id) ? SERVICES[id] : undefined;
  if (!service) return { error: `there is no upstream preset "${id}"` };
  const p = paramsOf(params, id === "nextdns" ? ["profile", "transport", "address"] : ["transport", "address"]);
  if ("error" in p) return p;
  const prof = presetProfile(id, p.ok);
  if ("error" in prof) return prof;
  const t = (p.ok.transport as string | undefined) ?? "dot";
  const slot = (p.ok.address as string | undefined) ?? "v4a";
  const ip = service.addrs[SLOTS.indexOf(slot as never)]!;
  const [tls, path] = (ENDPOINTS[id] ?? ENDPOINTS.quad9!)(t, prof.ok);
  const dot = t === "dot";
  return {
    ok: {
      title: service.title,
      name: `${service.title} ${dot ? "DoT" : "DoH"} ${ip}`,
      layer: { protocol: t, ip, port: dot ? 853 : 443, tls_host: tls, path, operator: service.operator, block_page_ips: [] },
    },
  };
}

/** One member a group preset gives: its slot and the upstream preset it is built from. */
export interface Member {
  slot: string;
  preset: { id: string; params: Rec };
}

function membersOf(service: string, t: string, prof: string | null, prefix: boolean): Member[] {
  return SLOTS.map((slot) => ({ slot: prefix ? `${t}-${slot}` : slot, preset: { id: service, params: { transport: t, address: slot, ...(prof ? { profile: prof } : {}) } } }));
}

/** A group preset built (`presets::build_group`). */
export function buildGroup(id: string, params: unknown): Built<{ title: string; layer: Rec; members: Member[] }> {
  const layer = { strategy: "fastest", optimistic: true };
  if (id === "cloudflare" || id === "cloudflare-security") {
    const p = paramsOf(params, []);
    if ("error" in p) return p;
    return { ok: { title: SERVICES[id]!.title, layer, members: [...membersOf(id, "dot", null, true), { slot: "doh-v4a", preset: { id, params: { transport: "doh", address: "v4a" } } }] } };
  }
  if (id === "quad9") {
    const p = paramsOf(params, ["transport"]);
    if ("error" in p) return p;
    return { ok: { title: "Quad9", layer, members: membersOf("quad9", (p.ok.transport as string | undefined) ?? "dot", null, false) } };
  }
  if (id === "nextdns") {
    const p = paramsOf(params, ["profile", "transport"]);
    if ("error" in p) return p;
    if (p.ok.profile === undefined) return { error: "invalid preset parameters: missing field `profile`" };
    const r = profileOf(p.ok.profile);
    if ("error" in r) return r;
    return { ok: { title: "NextDNS", layer, members: membersOf("nextdns", (p.ok.transport as string | undefined) ?? "dot", r.ok, false) } };
  }
  return { error: `there is no upstream group preset "${id}"` };
}

export type Kind = "upstream" | "group";

/** The code defaults (layer 1): `UpstreamDef`'s and `UpstreamGroupDef`'s without the managed fields. */
export const DEFAULTS: Record<Kind, Rec> = {
  upstream: { block_page_ips: [], ip: "0.0.0.0", operator: null, path: null, port: 853, protocol: "dot", tls_host: null, trust_store: null },
  group: { exclude: [], optimistic: true, strategy: "fastest", upstreams: [] },
};
const MANAGED: Record<Kind, string[]> = { upstream: ["id", "name", "preset", "owner", "proxy"], group: ["id", "name", "preset", "members", "proxy"] };
const READ_ONLY: Record<Kind, string> = { upstream: "owner", group: "members" };

/** A body's managed fields and its overrides (`net_live::split`); read-only fields are dropped. */
export function split(kind: Kind, body: unknown): { managed: Rec; stored: Rec } {
  const managed: Rec = {};
  const stored: Rec = {};
  for (const [k, v] of Object.entries(isPlain(body) ? body : {})) {
    if (k === READ_ONLY[kind]) continue;
    if (MANAGED[kind].includes(k)) managed[k] = v;
    else stored[k] = v;
  }
  return { managed, stored };
}

function presetLayer(kind: Kind, preset: unknown): Built<{ id: string; title: string; layer: Rec; members: Member[] } | null> {
  if (preset === null || preset === undefined) return { ok: null };
  if (!isPlain(preset) || typeof preset.id !== "string") return { error: 'preset: {"id": …, "params": …}' };
  const id = preset.id;
  const built = kind === "upstream" ? buildUpstream(id, preset.params) : buildGroup(id, preset.params);
  if ("error" in built) return { error: `preset "${id}": ${built.error}` };
  return { ok: { id, title: built.ok.title, layer: built.ok.layer, members: "members" in built.ok ? built.ok.members : [] } };
}

const ownedId = (group: string, slot: string) => `${group}${SEP}${slot}`;

/** Core's view (`net_live::view`): stored, inherited, effective, provenance, chain, preset_problem. */
export function viewOf(kind: Kind, body: unknown) {
  const { managed, stored } = split(kind, body);
  const p = presetLayer(kind, managed.preset);
  const preset = "ok" in p ? p.ok : null;
  const { inherited, effective: resolved, provenance } = resolveLayers(DEFAULTS[kind], preset ? { id: preset.id, layer: preset.layer } : null, stored);
  const effective: Rec = { ...resolved, ...managed };
  if (kind === "group") {
    const id = typeof managed.id === "string" ? managed.id : "";
    const exclude = (effective.exclude as string[] | undefined) ?? [];
    const members = (preset?.members ?? []).filter((m) => !exclude.includes(m.slot)).map((m) => ownedId(id, m.slot));
    effective.upstreams = [...members, ...((effective.upstreams as string[] | undefined) ?? [])];
    effective.members = members;
    // Every member the preset offers, the ones left out included, each with the upstream it is (a view's only).
    effective.preset_members = (preset?.members ?? []).map((m) => ({ slot: m.slot, id: ownedId(id, m.slot), preset: m.preset, left_out: exclude.includes(m.slot), upstream: memberOf(id, m) }));
  }
  return {
    stored: { ...stored, ...managed },
    inherited,
    effective,
    provenance,
    chain: [{ layer: "defaults" }, ...(preset ? [{ layer: "preset", id: preset.id, title: preset.title }] : []), { layer: kind, ...(typeof managed.id === "string" ? { id: managed.id } : {}) }],
    ...("error" in p ? { preset_problem: p.error } : {}),
  };
}

/** One member of a group's preset as the upstream it is (`net_live::build_member`), or null when its preset does not build. */
function memberOf(group: string, m: Member): Rec | null {
  const b = buildUpstream(m.preset.id, m.preset.params);
  if ("error" in b) return null;
  return { ...viewOf("upstream", { id: ownedId(group, m.slot), name: b.ok.name, preset: m.preset }).effective, owner: group };
}

/** The upstreams a group owns, built from its preset (`net_live::owned`). */
export function ownedOf(group: Rec): Rec[] {
  const p = presetLayer("group", group.preset);
  if (!("ok" in p) || !p.ok) return [];
  const id = typeof group.id === "string" ? group.id : "";
  const exclude = (split("group", group).stored.exclude as string[] | undefined) ?? [];
  return p.ok.members.filter((m) => !exclude.includes(m.slot)).flatMap((m): Rec[] => {
      const u = memberOf(id, m);
      return u ? [u] : [];
    });
}

/** A group as an entity read serves it: its view's effective definition, without what only a view gives. */
function entityOf(group: Rec): Rec {
  const { preset_members: _, ...rest } = viewOf("group", group).effective;
  return rest;
}

/** Upstreams and groups kept as intents, with owned members built on every read. */
export class NetStore {
  upstreams: Rec[];
  groups: Rec[];
  constructor(upstreams: Rec[], groups: Rec[]) {
    this.upstreams = upstreams.map((x) => structuredClone(x));
    this.groups = groups.map((x) => structuredClone(x));
  }
  /** Every upstream's effective definition: the stored ones, then each group's owned members. */
  allUpstreams(): Rec[] {
    return [...this.upstreams.map((u) => viewOf("upstream", u).effective), ...this.groups.flatMap(ownedOf)];
  }
  allGroups(): Rec[] {
    return this.groups.map(entityOf);
  }
  upstream(id: string): Rec | undefined {
    return this.allUpstreams().find((u) => u.id === id);
  }
  group(id: string): Rec | undefined {
    const g = this.groups.find((x) => x.id === id);
    return g ? entityOf(g) : undefined;
  }
  /** `GET upstreams/{id}/resolved`: an owned member carries `owner`. */
  upstreamView(id: string) {
    const stored = this.upstreams.find((u) => u.id === id);
    if (stored) return viewOf("upstream", stored);
    const owned = this.groups.flatMap(ownedOf).find((u) => u.id === id);
    if (!owned) return undefined;
    const v = viewOf("upstream", { id: owned.id, name: owned.name, preset: owned.preset });
    return { ...v, stored: { ...v.stored, owner: owned.owner }, effective: { ...v.effective, owner: owned.owner } };
  }
  groupView(id: string) {
    const g = this.groups.find((x) => x.id === id);
    return g ? viewOf("group", g) : undefined;
  }
  isOwned(id: string) {
    return this.groups.flatMap(ownedOf).some((u) => u.id === id);
  }
}

/** The intents of the captured core's upstreams and groups: the system `cloudflare` group, named by its preset. */
export const SYSTEM_GROUP = { id: "cloudflare", name: "Cloudflare", preset: { id: "cloudflare", params: {} } };
/** Core's other system group, `cloudflare-security`: Cloudflare's malware-blocking resolvers. */
export const SECURITY_GROUP = { id: "cloudflare-security", name: "Cloudflare Security", preset: { id: "cloudflare-security", params: {} } };
