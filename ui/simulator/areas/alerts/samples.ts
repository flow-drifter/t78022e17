// The alerts of the sample beside those whose cause still holds: what devices asked for, and what is over.
import type { Core } from "../../core";
import { EDGE_CABIN, EDGE_HOME, EDGE_OFFICE, EDGE_WAREHOUSE, hash } from "../../ids";
import { DAY, HOUR, iso, MINUTE, SECOND } from "../../time";
import { BOGUS, BUNDLE, DEVICE, FEED, GROUP, LISTED, LOOKUP, LOOKUP_BLOCKED, MANY_PROFILES, PROFILE, PROVIDER, PROXY, QUEUE } from "../../world";
import { presetServer, QUAD9_FIRST } from "../dns/samples";
import type { NewAlert } from "../alerts";
import { OVERBLOCKED, type Query } from "../traffic/queries";
import { bootOf, idOf } from "../traffic/record";
import { alertExamples, type Subjects } from "./kinds";
import { CORE_DISK } from "./catalogue";

/** An alert of the past: when it was raised, each time, and when it was resolved. */
export interface Past extends NewAlert {
  raised: number[];
  resolved?: number;
  byHand?: boolean;
}

const threat = LISTED.find((l) => l.name === "c2.malware-hub.example");
const later = LISTED.find((l) => l.name === "telemetry.badcdn.example");
const THREATS = "HaGeZi Threat Intelligence Feeds";
const feedName = (core: Core, id: string, otherwise = id) => core.config.feeds.get(id)?.name ?? otherwise;

/** What an alert says of the query it is about. */
const ofQuery = (q: Query) => ({
  name: q.name, edge: q.edge, profile: q.access.profile, source_addr: q.address, device: q.device?.mac, mac: q.device?.mac, device_key: `mac:${q.device?.mac}`,
  record: idOf(q), answered_at: iso(q.at), network: q.device?.network, assignment: q.access.assignment, selected: q.access.selected,
});

/** The queries of a device for a name, oldest first, also those that the log has dropped since. */
const queriesOf = (core: Core, mac: string, name: string, from: number, to: number) =>
  core.areas.traffic.log.between(from, to).filter((q) => q.device?.mac === mac && q.name === name);

function blocked(core: Core, mac: string, from: number, to: number, resolved?: number): Past[] {
  if (!threat) return [];
  const queries = queriesOf(core, mac, threat.name, from, to).filter((q) => q.decision === "block");
  const last = queries.at(-1);
  if (!last) return [];
  const domain = "malware-hub.example";
  return [{
    kind: "category_blocked", severity: "warning", title: `${last.device?.name ?? mac} was blocked from ${domain} by a feed its profile alerts on`, dedupe_key: `category_blocked:${last.edge}/mac:${mac}:${domain}`, edge: last.edge,
    raised: queries.map((q) => q.at), resolved, byHand: resolved !== undefined, details: { ...ofQuery(last), domain, feeds: [{ category: "security", feed: threat.feed }] },
  }];
}

/** A name that a list has blocked only since devices got an answer for it. */
function answered(core: Core): Past[] {
  const { startedAt } = core;
  const added = startedAt - (later?.addedAgo ?? 0);
  const queries = later ? queriesOf(core, DEVICE.kidsConsole, later.name, startedAt - 3 * DAY, added).filter((q) => q.decision === "allow") : [];
  const first = queries[0];
  if (!later || !first) return [];
  const domain = "badcdn.example";
  return [{
    kind: "category_answered", severity: "warning", title: `Kids console got an answer for ${domain}, which feed ${feedName(core, later.feed, THREATS)} now blocks`,
    dedupe_key: `category_answered:feed:${later.feed}:${first.edge}:${first.edge}/mac:${DEVICE.kidsConsole}:${domain}`, edge: first.edge, feed: later.feed, raised: [added],
    details: { ...ofQuery(first), source: "feed", feed: later.feed, category: "security", domain, stage: "query", value: later.name, line: later.line, rule: later.rule, run: core.areas.lists.state.inUse(later.feed)?.id, added_at: iso(added), matches: queries.length },
  }];
}

const bogus = (core: Core): Past[] => {
  const queries = queriesOf(core, DEVICE.tablet, BOGUS.name, core.startedAt - 2 * HOUR, core.startedAt);
  const answerer = queries[0]?.answerer;
  if (!answerer) return [];
  const validator = presetServer("cloudflare", "cloudflare", "cloudflare--dot-v4a");
  return [{
    kind: "dnssec_bogus", severity: "critical", title: `DNSSEC validation failed for ${BOGUS.zone} (EDE 7 Signature Expired)`, dedupe_key: `dnssec_bogus:${BOGUS.zone}`, edge: EDGE_HOME, raised: [core.startedAt - 50 * MINUTE],
    details: {
      zone: BOGUS.zone, ede: 7, ede_text: "Signature Expired", proof: "the A records' signature expired", validator_group: validator.group, validator_answered_by: [validator],
      check: "logged answer, with the chain from the validator group's view", edges: [EDGE_HOME],
      names: [{ name: BOGUS.name, qtype: "A", kind: "answer", edges: [EDGE_HOME], clients: [DEVICE.tablet], groups: [answerer.group], resolved_by: [{ edge: EDGE_HOME, client: DEVICE.tablet, group: answerer.group }] }],
    },
  }];
};

/** What an upstream disagrees with a provider about. The queries were of a profile whose log leaves allowed ones out. */
const byProvider = ({ startedAt, config }: Core): Past => {
  const name = config["lookup-providers"].get(LOOKUP.quad9)?.name ?? "Quad9";
  const domain = "files-cdn.example";
  return {
    kind: "category_answered", severity: "warning", title: `A client got an answer for ${LOOKUP_BLOCKED} that lookup provider ${name} blocks`, dedupe_key: `category_answered:provider:${LOOKUP.quad9}:unrecorded:${LOOKUP_BLOCKED}`,
    edge: EDGE_HOME, raised: [4, 2, 0.7].map((h) => startedAt - h * HOUR),
    details: {
      by: "provider", provider: LOOKUP.quad9, provider_name: name, name: LOOKUP_BLOCKED, domain, score: null, reason: "Blocked (EDE 15)", obtained_at: iso(startedAt - 4 * HOUR), block_source: "core",
      detail: { server: presetServer("quad9", GROUP.quad9, QUAD9_FIRST).ip, transport: "dot", rcode: "NXDOMAIN", ede: [15], answers: [], cname: [], soa: false },
      answers: 3, unrecorded_answers: 3, evidence_retained: false, add_to_manual_block: { feed: FEED.manualBlock, line: `||${domain}^` },
    },
  };
};

function over(core: Core): Past[] {
  const { startedAt } = core;
  const video = feedName(core, FEED.video, "Video sites");
  const kids = core.config.bundles.get(BUNDLE.kids)?.name ?? "Kids";
  const config = hash("config:before");
  return [
    {
      kind: "feed_down", severity: "warning", title: `Feed ${feedName(core, FEED.threats, THREATS)}: every check is failing`, dedupe_key: `feed_down:${FEED.threats}`, feed: FEED.threats, feed_provider: PROVIDER.hagezi,
      raised: [startedAt - 30 * HOUR], resolved: startedAt - 27 * HOUR, details: { since: iso(startedAt - 31 * HOUR), last_error: "the server answered 503", file_gone: false, provider: PROVIDER.hagezi },
    },
    {
      kind: "bundle_guardrail", severity: "warning", title: `Feed ${video} in bundle ${kids} blocks major sites: example.com, example.org`, dedupe_key: `bundle_guardrail:${BUNDLE.kids}:major_site:${FEED.video}`, bundle: BUNDLE.kids, feed: FEED.video,
      raised: [startedAt - 52 * HOUR], resolved: startedAt - 50 * HOUR,
      details: { bundle: BUNDLE.kids, warning: "major_site", feed: FEED.video, count: 2, sites: [{ name: "example.com", rule: "||example.com^", line: 30 }, { name: "example.org", rule: "||example.org^", line: 31 }] },
    },
    {
      kind: "edge_activation_failed", severity: "warning", title: "Edge Home gateway can't put its new configuration into service; the settings before it stay in use", dedupe_key: `edge_activation_failed:${EDGE_HOME}:config:${config}`, edge: EDGE_HOME,
      raised: [startedAt - 29 * HOUR], resolved: startedAt - 29 * HOUR + 2 * MINUTE,
      details: { edge: EDGE_HOME, target: { config }, part: null, stage: "firewall", reason: "removing the firewall rules first: iptables-restore: Resource temporarily unavailable (os error 11)", dns_ends: null },
    },
  ];
}

/** What an outage of Core brings about: its cause, and what Core finds when it is back. */
function afterOutage(core: Core): Past[] {
  return core.outages.flatMap(({ from, to }): Past[] => [
    {
      kind: "core_disk_low", severity: "warning", title: "Little free space for core's data or logs", dedupe_key: "core_disk_low", raised: [from - 25 * MINUTE], resolved: to + 30 * SECOND,
      details: { free_bytes: 1_610_612_736, total_bytes: CORE_DISK, directory: "/data", logs_paused: false, logs_pause_below_bytes: 536_870_912 },
    },
    {
      kind: "edge_offline", severity: "warning", title: "Edge Office is offline", dedupe_key: `edge_offline:${EDGE_OFFICE}`, edge: EDGE_OFFICE, raised: [to + 5 * MINUTE], resolved: to + 9 * MINUTE,
      details: { edge: EDGE_OFFICE, last_seen: iso(from - 20 * SECOND) },
    },
    {
      kind: "edge_spool_evicting", severity: "warning", title: "Edge Home gateway: the log spool is evicting records", dedupe_key: `edge_spool_evicting:${EDGE_HOME}`, edge: EDGE_HOME, raised: [to + MINUTE], resolved: to + 6 * MINUTE,
      details: { edge: EDGE_HOME, condition: "spool_evicting", key: null, since: iso(to - 40 * MINUTE), detail: "ssd_dir" },
    },
    {
      kind: "lookup_self_test_failed", severity: "warning", title: "Lookup provider Quad9 failed its self-test twice", dedupe_key: `lookup_self_test_failed:${LOOKUP.quad9}`, raised: [to + 2 * MINUTE], resolved: to + 62 * MINUTE,
      details: { provider: LOOKUP.quad9, provider_name: "Quad9", name: "isitblocked.org", expect: "block", result: "unreachable", verdict: null, reason: null, detail: null, why: "the servers didn't answer in time", flush: { action: `lookup-providers/${LOOKUP.quad9}/flush`, label: "Flush cached verdicts" } },
    },
  ]);
}

// ---- The full sample ----

const named = (entity: { id?: string; name?: string } | undefined, id: string) => ({ id: entity?.id ?? id, name: entity?.name ?? id });

function subjectsOf(core: Core): Subjects {
  const { config, world } = core;
  const edge = (id: string) => named(config.edges.get(id), id);
  const feeds = config.feeds.list();
  const manual = feeds.filter((f) => !f.provider && !f.picket && !f.system);
  const own = config.bundles.list().filter((b) => !b.system && (b.purpose ?? "block") === "block");
  const downloaded = feeds.filter((f) => f.provider);
  const last = (n: number) => {
    const f = downloaded.at(-n);
    return { ...named(f, FEED.oisd), provider: f?.provider ?? PROVIDER.oisd };
  };
  const workstation = world.devices.find((d) => d.edge === EDGE_HOME && d.name.startsWith("Workstation"));
  const queue = config["sqs-queues"].list().find((q) => q.id !== QUEUE.partner && config["feed-providers"].list().some((p) => p.trigger?.kind === "sqs" && p.trigger.queue === q.id));
  return {
    home: edge(EDGE_HOME), office: edge(EDGE_OFFICE), cabin: edge(EDGE_CABIN), warehouse: edge(EDGE_WAREHOUSE),
    common: named(config.bundles.get(BUNDLE.block), BUNDLE.block), profile: named(config.profiles.get(PROFILE.default), PROFILE.default),
    bundle: named(own.at(-1), BUNDLE.kids), feed: named(manual.at(-1), FEED.video), downloaded: named(config.feeds.get(FEED.light), FEED.light), quiet: last(1), gone: last(2),
    provider: named(config["feed-providers"].get(PROVIDER.hagezi), PROVIDER.hagezi), accessPoint: { mac: DEVICE.accessPoint, name: "Hall access point" },
    workstation: { mac: workstation?.mac ?? "", name: workstation?.name ?? "", address: workstation?.address ?? "", profile: PROFILE.default },
    proxy: named(config.proxies.get(PROXY.outbound), PROXY.outbound), queue: named(queue ?? config["sqs-queues"].get(QUEUE.partner), QUEUE.partner),
    quad9: named(config["lookup-providers"].get(LOOKUP.quad9), LOOKUP.quad9),
  };
}

/** What happens anew counts up. What lasts is raised once. */
const COUNTS = new Set(["blocked_name_reached", "feed_rules_dropped", "feed_redirect_added", "possible_overblock", "ui_auth_failures", "allow_override"]);
/** Core records the repair and resolves it at once. */
const OVER = new Set(["dns_redirect_repaired"]);

/** The times of `count` raises that end at a moment. Their history is kept short, as Core keeps it. */
const times = (count: number, at: number) => Array.from({ length: count }, (_, i) => at - (count - 1 - i) * 9 * MINUTE);

/** Names the query that two of the examples are about. */
function cite(core: Core, kind: string, alert: Past): Past {
  const { log } = core.areas.traffic;
  const from = core.startedAt - 2 * DAY;
  const details = alert.details as Record<string, unknown>;
  if (kind === "possible_overblock") {
    const q = queriesOf(core, DEVICE.tablet, OVERBLOCKED.name, from, core.startedAt)[0];
    const { rule, via } = OVERBLOCKED;
    const example = q && { record: idOf(q), at: iso(q.at), name: q.name, qtype: q.type, stage: "cname", value: via, result: "pass" };
    return q && example ? { ...alert, raised: [q.at], bundle: rule.bundle, feed: rule.feed, title: `Feed ${feedName(core, rule.feed)} in bundle Common blocks blocked the answer of a name it exempts`, details: {
      ...details, profile: q.access.profile, bundle: rule.bundle, feed: rule.feed, block: { text: rule.rule, line: rule.line }, hop: { stage: "cname", value: via }, record: idOf(q), last_hit_at: iso(q.at), examples: [example] } } : alert;
  }
  if (kind !== "attribution_mismatch") return alert;
  const q = log.between(from, core.startedAt - HOUR).findLast((r) => r.edge === EDGE_HOME && r.logged && r.decision === "block" && r.name === "ads.example.net");
  return q ? { ...alert, raised: [q.at + MINUTE], details: { ...details, seq: q.seq, boot: bootOf(q.edge), record: idOf(q), qtype: q.type } } : alert;
}

function wireMismatch(core: Core): Past[] {
  const q = core.areas.traffic.log.between(core.startedAt - 2 * DAY, core.startedAt).find((r) => r.rare === "wire" && r.logged);
  if (!q) return [];
  const gateway = core.world.gateways.find((g) => g.id === q.edge);
  return [{
    kind: "wire_mismatch", severity: "warning", title: `Edge ${gateway?.name ?? q.edge} (${gateway?.version ?? ""}): core's decode of a logged answer disagrees with what the edge logged`, dedupe_key: `wire_mismatch:${q.edge}:${gateway?.version ?? ""}`,
    edge: q.edge, raised: [q.at + MINUTE], details: { edge: q.edge, release: gateway?.version, kinds: ["answers"], qname: q.name, record: idOf(q) },
  }];
}

/** One alert for each of many clients, feeds and bundles, and an example of each kind that the sample has none of. */
function many(core: Core, known: ReadonlySet<string>): Past[] {
  const { startedAt, config, world } = core;
  const subjects = subjectsOf(core);
  const example = (kind: string, at: number, about = subjects, more: Partial<Past> = {}): Past[] => {
    const made = alertExamples(about, at)[kind]?.();
    if (!made) return [];
    const { key, count, ...fields } = made;
    return [{ ...fields, kind, dedupe_key: [kind, key].filter(Boolean).join(":"), raised: times(count ?? 1, at), ...more }];
  };
  const kinds = Object.keys(alertExamples(subjects, startedAt)).filter((kind) => !known.has(kind));
  const clients = world.devices.filter((d) => d.edge === EDGE_HOME && d.active && d.name.startsWith("Workstation")).slice(1, 101);
  const manual = config.feeds.list().filter((f) => !f.provider && !f.picket && !f.system).slice(0, 60);
  // A build that fails now has its alert already, and Core keeps one for each key.
  const fails = (id = "") => core.areas.lists.state.builds.get(id)?.failed;
  const bundles = config.bundles.list().filter((b) => !b.system && (b.purpose ?? "block") === "block" && !fails(b.id)).slice(0, 60);
  return [
    ...kinds.flatMap((kind, i) => {
      const at = startedAt - (i + 1) * 8 * MINUTE;
      const counted = COUNTS.has(kind) ? { raised: times(1 + ((i * i) % 40), at) } : {};
      return example(kind, at, subjects, { ...counted, ...(OVER.has(kind) ? { resolved: at } : {}) }).map((a) => cite(core, kind, a));
    }),
    ...wireMismatch(core),
    ...clients.flatMap((d, i) => example("blocked_name_reached", startedAt - i * 4 * MINUTE, { ...subjects, workstation: { ...d, profile: d.profiles[0] ?? MANY_PROFILES[i % MANY_PROFILES.length]?.id ?? PROFILE.default } }, { count: (i + 1) * 977 })),
    ...manual.flatMap((f, i) => example("feed_rebuilt", startedAt - (i + 1) * HOUR, { ...subjects, feed: named(f, "") })),
    ...bundles.flatMap((b, i) => ["bundle_build_failed", "bundle_cold_share"].flatMap((kind, k) => {
      const at = startedAt - (48 + 2 * i + k) * HOUR;
      return example(kind, at, { ...subjects, bundle: named(b, "") }, { resolved: at + 40 * MINUTE, byHand: i % 4 === 0 });
    })),
  ];
}

/** Every alert of the sample that isn't standing. `known` are the kinds of those that are. */
export function pastAlerts(core: Core, known: ReadonlySet<string>): Past[] {
  const { sample, startedAt } = core;
  if (sample === "new") return [];
  const usual = [
    ...blocked(core, DEVICE.tv, startedAt - HOUR, startedAt), ...blocked(core, DEVICE.tablet, startedAt - 3 * DAY, startedAt - DAY, startedAt - 47 * HOUR),
    ...answered(core), ...bogus(core), byProvider(core), ...over(core), ...afterOutage(core),
  ];
  return sample === "full" ? [...usual, ...many(core, known)] : usual;
}
