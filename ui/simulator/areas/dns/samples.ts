// The sample upstreams, upstream groups, forward zones and lookup providers.
import type { ForwardZoneDef, LookupProviderDef, UpstreamDef, UpstreamGroupDef } from "../../../src/api/types";
import { secretReference } from "../../../src/lib/secret-refs";
import { buildUpstream } from "../../../src/test/net-model";
import type { Core } from "../../core";
import { uuid } from "../../ids";
import { GROUP, LOOKUP, PLUGIN, PROXY, SECRET, STORE, ZONE } from "../../world";

export const QUAD9_FIRST = uuid("upstream:quad9");
/** A server of one of Core's presets, as an alert names it. */
export function presetServer(preset: string, group: string, upstream: string) {
  const built = buildUpstream(preset, {});
  const { ip, port, tls_host, operator } = "ok" in built ? built.ok.layer : {};
  return { group, upstream, ip, port, tls_host, operator, route: "direct" };
}
/** It answers now and then too late. */
export const QUAD9_SECOND = uuid("upstream:quad9-second");
const HOME_DNS = uuid("upstream:home-dns");
const OFFICE_DNS = uuid("upstream:office-dns");

/** Core's own groups. */
const SYSTEM_GROUPS: UpstreamGroupDef[] = [
  { id: GROUP.cloudflare, name: "Cloudflare", preset: { id: "cloudflare", params: {} }, system: true },
  { id: GROUP.security, name: "Cloudflare Security", preset: { id: "cloudflare-security", params: {} }, system: true },
];

const UPSTREAMS: UpstreamDef[] = [
  { id: QUAD9_FIRST, name: "Quad9 DoT", preset: { id: "quad9", params: {} } },
  { id: QUAD9_SECOND, name: "Quad9 secondary", preset: { id: "quad9", params: { address: "v4b" } } },
  { id: HOME_DNS, name: "Home DNS server", preset: null, operator: "home-dns", protocol: "udp", ip: "192.0.2.53", port: 53 },
  {
    id: OFFICE_DNS, name: "Office resolver", preset: null, operator: "office-dns", protocol: "doh", ip: "198.51.100.53", port: 443,
    tls_host: "dns.office.example", path: "/dns-query", trust_store: STORE.home,
  },
];

const GROUPS: UpstreamGroupDef[] = [
  { id: GROUP.quad9, name: "Quad9", preset: null, strategy: "failover", upstreams: [QUAD9_FIRST, QUAD9_SECOND] },
  { id: GROUP.lan, name: "Home LAN", preset: null, strategy: "failover", optimistic: false, upstreams: [HOME_DNS] },
  { id: GROUP.office, name: "Office", preset: null, upstreams: [OFFICE_DNS], proxy: PROXY.outbound },
];

const ZONES: ForwardZoneDef[] = [
  { id: ZONE.home, zone: "home.example", group: GROUP.lan, fallback: "none" },
  { id: ZONE.reverse, zone: "2.0.192.in-addr.arpa", group: GROUP.lan, fallback: "none" },
  { id: ZONE.work, zone: "intranet.work.example", group: GROUP.office, fallback: "default" },
];

const PROVIDERS: LookupProviderDef[] = [
  { id: LOOKUP.quad9, name: "Quad9", module: "dns", preset: { id: "quad9", params: {} }, config: { servers: { group: GROUP.quad9 } } },
  {
    id: LOOKUP.reputation, name: "Name reputation", module: PLUGIN.reputation, preset: null,
    config: { server: "https://reputation.example", key: secretReference(SECRET.partner) },
  },
];

const MANY = 70;
const pad = (n: number) => String(n).padStart(3, "0");
const nameOf = (what: string, n: number) => `${what} ${pad(n)}${n % 7 ? "" : " with a long descriptive name for the upstairs annex"}`;
const many = <T>(count: number, make: (n: number) => T) => Array.from({ length: count }, (_, i) => make(i + 1));
const branchUpstream = (n: number) => uuid(`upstream:branch:${n}`);
export const branchGroup = (n: number) => uuid(`group:branch:${n}`);
/** The providers of the full sample that stand for a state of their own. */
export const branchLookup = (n: number) => uuid(`lookup:branch:${n}`);

/** One provider of each module and with each kind of setting, over and over. */
function branchProvider(n: number): LookupProviderDef {
  const own = { id: branchLookup(n), name: nameOf("Branch lookup", n) };
  if (n % 3 === 0) {
    return {
      ...own, module: "http_json", preset: null, category: "mixed", fail_mode: "closed", dns_group: GROUP.cloudflare, trust_store: STORE.home,
      config: {
        url: `https://scores-${pad(n)}.example/v1/{domain}`, method: "GET",
        headers: { Authorization: `Bearer ${secretReference(n === 3 ? "scores-key" : SECRET.partner)}` },
        verdict: { path: "$.risk_score", block_if: ">= 7", clean_if: "< 4" },
      },
      scope: { qtypes: ["A", "AAAA"], include_bundles: [], exclude_bundles: ["lookup-exclude"] },
    };
  }
  if (n % 3 === 1) return { ...own, module: "dns", preset: { id: "cloudflare-security", params: {} }, config: { servers: { group: GROUP.security } }, cache: { block_ttl_s: 3600 } };
  return { ...own, module: "dns", preset: { id: "nextdns", params: { self_test: "blocked.example" } }, config: { servers: { group: branchGroup(NEXTDNS) } } };
}
/** The one branch group that gets its servers from a preset with a parameter. */
const NEXTDNS = 2;

function fullSample(core: Core) {
  const { upstreams, "upstream-groups": groups, "forward-zones": zones, "lookup-providers": providers } = core.config;
  many(MANY, (n) => upstreams.save({ id: branchUpstream(n), name: nameOf("Branch resolver", n), preset: null, operator: "branch-dns", protocol: n % 2 ? "udp" : "tcp", ip: `203.0.113.${n}`, port: 53 }));
  many(MANY, (n) => groups.save(
    n === NEXTDNS
      ? { id: branchGroup(n), name: nameOf("Branch group", n), preset: { id: "nextdns", params: { profile: "abc123" } }, exclude: ["v6b"] }
      : { id: branchGroup(n), name: nameOf("Branch group", n), preset: null, strategy: n % 2 ? "failover" : "fastest", upstreams: many(1 + (n % 5), (i) => branchUpstream(((n + i) % MANY) + 1)) },
  ));
  many(MANY, (n) => zones.save({ id: uuid(`zone:branch:${n}`), zone: `branch-${pad(n)}.example`, group: branchGroup(n), fallback: n % 9 ? "none" : "default" }));
  many(12, (n) => providers.save(branchProvider(n)));
  providers.save({ id: branchLookup(13), name: nameOf("Branch lookup", 13), module: PLUGIN.scores, preset: null, config: { server: "https://scores.example" } });
}

export function seedDns(core: Core) {
  const { config, sample } = core;
  for (const group of SYSTEM_GROUPS) config["upstream-groups"].save(group);
  if (sample === "new") return;
  for (const upstream of UPSTREAMS) config.upstreams.save(upstream);
  for (const group of GROUPS) config["upstream-groups"].save(group);
  for (const zone of ZONES) config["forward-zones"].save(zone);
  for (const provider of PROVIDERS) config["lookup-providers"].save(provider);
  if (sample === "full") fullSample(core);
}
