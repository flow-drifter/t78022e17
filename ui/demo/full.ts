import { slugFromName } from "../src/lib/ids";
import { blockId, fullBundle, fullFeed, KIDS_BUNDLE, numbered } from "./ids";
// The demo's Full records: more of each type than a page holds, long names, several addresses each, every
// alert kind and the rare states the console can show. Made by rule, so every load is the same.
import { alertExamples, bundle, feed, workstation, type AlertExample } from "./full-alerts";
import { addRecords } from "./investigate";
import { required } from "./required";
import { areaOfKind, bundleEntries, feedRuns, iso, recordManualRun, TABLET, type DemoState } from "./seed";
import { mac } from "./unifi";

type AlertRow = DemoState["alerts"][number];
const MIN = 60_000;
const HOUR = 60 * MIN;

const pad = (n: number) => String(n).padStart(3, "0");
const many = <T>(count: number, make: (n: number, id: string) => T) => Array.from({ length: count }, (_, i) => make(i + 1, pad(i + 1)));
const macOf = (block: number, n: number) => `02:00:00:${[block, n >> 8, n & 255].map((x) => x.toString(16).padStart(2, "0")).join(":")}`;
const long = (n: number) => (n % 7 ? "" : " with a long descriptive name for the upstairs annex");
const stationName = (n: number) => (n % 11 ? "Workstation " + pad(n) : `Workstation-${pad(n)}-warehouse-inventory-scanner-loading-dock`);
const stationAddress = (n: number) => `10.77.${(n % NETWORKS) + 1}.${10 + (n % 200)}`;
const sample = <T>(rows: T[], find: (row: T) => boolean) => structuredClone(required(rows.find(find), "sample record"));

const PROFILES = 60;
const FEEDS = 250;
const BUNDLES = 80;
const NETWORKS = 60;

/** Adds the Full records to the Basic ones. */
export function fillState(s: DemoState) {
  const now = s.startedAt;
  fillLists(s, now);
  fillNetworks(s);
  fillAlerts(s, now);
  // Answers from an expired cache entry, given while its renewal ran.
  s.logs.filter((r) => (r.upstream as { cached?: boolean } | null)?.cached).forEach((r, i) => {
    if (i % 5 === 0) r.upstream = { ...(r.upstream as object), stale: true, cause: "optimistic" };
  });
  const job = (kind: string, name: string, target: string, n: number) =>
    ({ kind, name, target, priority: kind === "bundle_build" ? 0 : 1, base_priority: kind === "bundle_build" ? 0 : 1, phase: null, completed_steps: 0, wait_ms: n * 1700 });
  s.waitingJobs = [
    ...many(BUNDLES, (n) => job("bundle_build", "Bundle builds and compaction", fullBundle(n), n)),
    ...many(40, (n) => job("feed_ingest", "Feed ingest", fullFeed(n), n)),
  ];
}

function fillLists(s: DemoState, now: number) {
  const manual = sample(s.feeds, (f) => f.id === "manual-block");
  s.feeds.push(...many(FEEDS, (n, id) => ({
    ...manual, id: fullFeed(n), name: `Supplementary manual feed list-${id}${long(n)}`, system: false,
    category: (["mixed", "privacy", "security"] as const)[n % 3], enabled: n % 25 !== 0,
  })));
  many(FEEDS, (n) => recordManualRun(s, fullFeed(n), now - n * HOUR, { dns: 40 + (FEEDS - n) * 137 }));
  const list = (n: number) => ({ feed: fullFeed(((n - 1) % FEEDS) + 1) });
  const block = sample(s.bundles, (b) => b.def.id === KIDS_BUNDLE);
  const bundles = many(BUNDLES, (n, id) => ({
    ...structuredClone(block),
    def: { ...block.def, id: fullBundle(n), name: `Office blocklist ${id}${long(n)}`, feeds: many(1 + (n % 9), (i) => list(n * 3 + i)) },
  }));
  s.bundles.push(...bundles);
  // One bundle of very many feeds.
  const common = required(s.bundles.find((b) => b.def.id === "block-common"), "Common blocks");
  common.def.feeds = [...(common.def.feeds ?? []), ...many(120, list)];
  for (const b of [...bundles, common]) {
    b.built = { ...bundleEntries(s, b), ...b.built };
    b.runs = feedRuns(s, b);
  }
  const profile = sample(s.profiles, (p) => p.id === "default");
  const colours = s.profiles.map((p) => p.colour);
  s.profiles.push(...many(PROFILES, (n, id) => ({
    ...structuredClone(profile), id: "office-" + id, name: `Office DNS profile office-${id}${long(n)}`, dns_name: "office-" + id,
    colour: colours[n % colours.length], block: ["block-common", ...many(n % 12, (i) => fullBundle(n + i))],
  })));
}

function fillNetworks(s: DemoState) {
  const { networks, bindings, stations } = s.unifi;
  const network = { ...sample(networks, () => true), ipv6_pd: false };
  const binding = sample(bindings, (b) => !b.additional);
  const policies = (required(s.edges.find((e) => e.def.id === network.edge)?.def.unifi, "UniFi settings").networks ??= []);
  networks.push(...many(NETWORKS, (n, id) => ({
    ...network, id: numbered(1, n), name: `VLAN ${id}${long(n)}`, vlan: 100 + n, purpose: n % 10 ? "corporate" : "guest", enabled: n % 15 !== 0,
    subnets: [`10.77.${n}.1/24`, `2001:db8:77:${n.toString(16)}::1/64`],
  })));
  const vpn = { ...network, vlan: null };
  networks.push(
    { ...vpn, id: numbered(2, 1), name: "Remote workers VPN", purpose: "remote-user-vpn", vpn: "wireguard_server", subnets: ["10.88.1.1/24"] },
    { ...vpn, id: numbered(2, 2), name: "Remote workers VPN (L2TP)", purpose: "remote-user-vpn", subnets: ["10.88.2.1/24"] },
    { ...vpn, id: numbered(2, 3), name: "Warehouse site tunnel with a long descriptive name", purpose: "site-vpn", vpn: "ipsec_site", subnets: [], tunnel: { interface: "vti64", remote: ["10.89.1.0/24", "10.89.2.0/24"] } },
    { ...vpn, id: numbered(2, 4), name: "Outbound VPN client", purpose: "vpn-client", subnets: ["10.88.4.2/32"] },
  );
  const bind = (object: string, profile: string, additional = false) => {
    const { name = object } = required(networks.find((x) => x.id === object), "network");
    bindings.push({ ...binding, id: "binding-" + bindings.length, object, profile, additional, name, name_at_bind: name });
  };
  many(NETWORKS, (n, id) => {
    if (n % 5 === 0) return;
    bind(numbered(1, n), "office-" + id);
    many(n % 6, (i) => bind(numbered(1, n), "office-" + pad(((n + i) % PROFILES) + 1), true));
    if (n % 3 === 0) policies.push({ network: numbered(1, n), destination: n % 2 ? "enforce" : "monitor" });
  });
  bind(numbered(2, 1), "default");
  bind(numbered(2, 3), "office-001");

  const tv = required(stations.find((d) => d.name === "Living room TV"), "Living room TV");
  tv.allowed = [...tv.allowed, ...many(12, (_, id) => "office-" + id)];
  const client = sample(stations, (d) => d.name === "Office workstation");
  const infrastructure = sample(stations, (d) => d.name === "Office switch");
  stations.push(...many(300, (n, id) => {
    const vlan = (n % NETWORKS) + 1;
    const active = n % 8 !== 0;
    return {
      ...client, id: numbered(3, n), mac: macOf(1, n), hostname: "ws-" + id, network_id: numbered(1, vlan), active, wired: n % 2 === 1,
      name: stationName(n),
      ips: [stationAddress(n), `2001:db8:77:${vlan.toString(16)}:3:4:5:${n.toString(16)}`, `fe80::ff:fe01:${n.toString(16)}`],
      uplink: n % 2 ? { switch_mac: macOf(2, (n % 40) + 1), port: (n % 24) + 1, port_name: "Desk " + id } : { ap_mac: macOf(2, 41 + (n % 30)), essid: "Office" },
      profiles: n % 20 ? [] : ["office-" + pad((n % PROFILES) + 1)],
      last_seen: active ? client.last_seen : (client.last_seen ?? 0) - n * 600,
    };
  }), ...many(70, (n, id) => {
    const model = n > 40 ? "Access point" : "Switch";
    return {
      ...infrastructure, id: numbered(4, n), mac: macOf(2, n), name: `${model} ${id}${long(n)}`, model, connected: n % 9 !== 0,
      ips: [`10.77.0.${n}`], uplink: { switch_mac: mac(2), port: (n % 48) + 1, port_name: "Rack port " + id },
    };
  }));
}

function fillAlerts(s: DemoState, now: number) {
  let id = Math.max(...s.alerts.map((a) => a.id));
  const kinds = new Map((s.fixtures["/alert-kinds"] as { kind: string; type: AlertRow["type"] }[]).map((k) => [k.kind, k.type]));
  // What an edge or Core finds holds until it ends, and is raised once. Only what happens anew counts up.
  const raisedAgain = (kind: string) => ["blocked_name_reached", "feed_rules_dropped", "feed_redirect_added", "possible_overblock", "ui_auth_failures", "allow_override"].includes(kind);
  /** An alert last raised at `at`, which the example's times are relative to. */
  const add = (kind: string, at: number, more: Partial<AlertRow>, swaps: [from: string, to: string][] = []) => {
    const example = required(alertExamples(at)[kind], "alert example");
    const { key, ...fields } = JSON.parse(swaps.reduce((text, [from, to]) => text.replaceAll(from, to), JSON.stringify(example))) as AlertExample;
    s.alerts.push({
      id: ++id, kind, type: required(kinds.get(kind), "alert kind"), area: areaOfKind(s.fixtures, kind), dedupe_key: [kind, key].filter(Boolean).join(":"),
      edge: null, feed_provider: null, feed: null, bundle: null, first_seen: iso(at - (more.count && more.count > 1 ? 4 * HOUR : 0)), last_seen: iso(at),
      count: 1, state: "open", resolved_by_hand: false, ...fields, ...more,
    });
  };
  Object.entries(alertExamples(now)).forEach(([kind, { count }], i) => add(kind, now - (i + 1) * 8 * MIN, { count: count ?? (raisedAgain(kind) ? 1 + ((i * i) % 40) : 1) }));
  citeQueries(s, now);
  // One alert for each of many clients, feeds and bundles.
  const active = many(150, (n) => n).filter((n) => n % 8 && ((n % NETWORKS) + 1) % 5).slice(0, 100);
  for (const n of active) {
    const vlan = (n % NETWORKS) + 1;
    add("blocked_name_reached", now - n * 4 * MIN, { count: n * 977 }, [
      ["ads.example.net", `tracker-${pad(n)}.example.net`], [workstation.name, stationName(n)], [workstation.mac, macOf(1, n)],
      [workstation.address, stationAddress(n)], [workstation.profile, "office-" + pad(vlan)],
    ]);
  }
  const named = (kind: string, one: { id?: string; name?: string }) => ({ id: required(one.id, kind + " ID"), name: required(one.name, kind + " name") });
  for (const [i, def] of s.feeds.filter((f) => /^Supplementary manual feed list-1[0-5]\d/.test(f.name ?? "")).entries()) {
    const { id: other, name } = named("feed", def);
    add("feed_rebuilt", now - i * HOUR, {}, [[feed.name, name], [feed.id, other]]);
  }
  for (const [i, { def }] of s.bundles.filter((b) => /^Office blocklist 0[1-6]\d/.test(b.def.name ?? "")).entries()) {
    const { id: other, name } = named("bundle", def);
    const swaps: [string, string][] = [[bundle.name, name], [bundle.id, other], [feed.id, required(def.feeds?.[0], "member").feed]];
    ["bundle_build_failed", "bundle_cold_share"].forEach((kind, k) =>
      add(kind, now - (48 + 2 * i + k) * HOUR, { state: "resolved", resolved_by_hand: i % 4 === 0 }, swaps));
  }
}

/** Logs the queries that two alerts name, at the time each was last raised. */
function citeQueries(s: DemoState, now: number) {
  const log = (kind: string, qname: string, bundle: string) => {
    const alert = required(s.alerts.findLast((a) => a.kind === kind), kind);
    const [query] = addRecords(s, now, { device: TABLET, qname, decision: "block", bundle, minutesAgo: [(now - Date.parse(alert.last_seen)) / MIN] });
    return { details: alert.details as Record<string, unknown>, query: required(query, "query") };
  };
  const mismatch = log("attribution_mismatch", "ads.example.net", "block-common");
  Object.assign(mismatch.details, { seq: mismatch.query.seq, record: mismatch.query.id });
  const { details, query } = log("possible_overblock", "shop.example.org", bundle.id);
  Object.assign(query, {
    profile: details.profile, ctag: "picket_office_001", cname: ["cdn.example.net"],
    reason: { step: 3, bundle: bundle.id, key: "cdn.example.net", kind: "subs", stage: "cname", block_id: blockId("cdn.example.net") },
  });
  details.examples = (details.examples as object[]).map((example) => ({ ...example, record: query.id }));
}

interface TimedQuery {
  decision: string;
  upstream?: unknown;
  traceTruncated?: boolean;
  async_waterfall?: { spans: unknown[]; truncated: boolean };
}

/** Marks some queries' timings as cut short, as Core does with those of very many steps. */
export function truncateTimings(queries: TimedQuery[]) {
  const allowed = queries.filter((q) => q.decision === "allow" && q.upstream);
  allowed.forEach((q, i) => { if (i % 40 === 1) q.traceTruncated = true; });
  for (const { async_waterfall } of queries) if (async_waterfall) async_waterfall.truncated = true;
}

type Values = Record<string, string | string[]>;
type Id = (n: number) => string;
interface Row { id: string; name: string; values: Values }

/** Adds connections to the console's lists of them, each like one of the Basic ones. */
export function fillCatalog<A extends string>(catalog: Record<A | "upstreams" | "groups" | "lookups" | "zones" | "stores" | "proxies" | "secrets" | "queues", Row[]>) {
  // The console makes these ids from the names. Only a lookup provider gets a UUID.
  const named = (name: string) => (n: number) => slugFromName(`${name} ${pad(n)}`);
  const [upstream, group, secret] = ["Branch resolver", "Branch group", "Branch key"].map(named) as [Id, Id, Id];
  const add = (rows: Row[], id: Id, count: number, name: string, like: string, values: (n: number, id: string) => Values = () => ({})) => {
    const row = sample(rows, (r) => r.name === like);
    rows.push(...many(count, (n, no) => ({ ...row, id: id(n), name: `${name} ${no}${long(n)}`, values: { ...row.values, ...values(n, no) } })));
  };
  add(catalog.upstreams, upstream, 70, "Branch resolver", "Home DNS server", (n) => ({ ip: `10.77.0.${n}` }));
  add(catalog.groups, group, 70, "Branch group", "Home LAN", (n) => ({ members: many(1 + (n % 5), (i) => upstream(((n + i) % 70) + 1)) }));
  add(catalog.secrets, secret, 70, "Branch key", "Partner key");
  add(catalog.zones, (n) => slugFromName(`branch-${pad(n)}.example`), 70, "Branch zone", "Home LAN", (n, id) => ({ zone: `branch-${id}.example`, group: group(n) }));
  add(catalog.stores, named("Branch CA"), 70, "Branch CA", "Home CA");
  add(catalog.proxies, named("Branch proxy"), 70, "Branch proxy", "Outbound proxy", (n, id) => ({ address: `10.77.0.${n}:443`, serverName: `proxy-${id}.example.org` }));
  add(catalog.queues, named("Branch events"), 70, "Branch events", "Partner events", (n) => ({ secret: secret(n) }));
  add(catalog.lookups, (n) => numbered(18, n), 12, "Branch lookup", "Quad9");
}
