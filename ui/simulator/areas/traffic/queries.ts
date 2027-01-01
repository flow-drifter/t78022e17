// The queries of the sample, made hour by hour from the clock. What a device asks in an hour depends on the hour and the
// device alone, so the same hour always holds the same queries under the same ids, in every tab. What the gateway
// decides is worked out when the query's moment comes, from the configuration at that time.
import type { Core } from "../../core";
import { EDGE_HOME, EDGE_OFFICE, random, randomNumbers, seedOf } from "../../ids";
import { DAY, HOUR, MINUTE } from "../../time";
import { BOGUS, BROKEN, BUNDLE, DEVICE, FEED, LISTED, LOOKUP_BLOCKED, ORDINARY, type Device, type Interest, type Listed } from "../../world";
import type { Answerer } from "../dns";
import type { Access } from "../network";

export type Decision = "allow" | "block" | "rewrite" | "refused" | "servfail";
/** What the full sample shows beside ordinary answers. */
type Rare = "stale" | "firewall" | "cold" | "wire" | "missing" | "cut";

/** A lookup provider's check of a query. */
export interface Check {
  provider: string;
  verdict: "clean" | "block" | "timeout";
  /** Whether the query waited for it. */
  waited: boolean;
  cached: boolean;
  ms: number;
}

export interface Query {
  at: number;
  seq: number;
  edge: string;
  /** Missing for an address that no controller knows. */
  device?: Device;
  address: string;
  name: string;
  type: "A" | "AAAA";
  listener: "dns" | "dot" | "doh";
  access: Access;
  decision: Decision;
  /** The rule that decided, and the name of the answer it matched if that isn't the one asked for. */
  rule?: Listed;
  via?: string;
  allow?: string;
  /** What a blocked query is answered with. */
  blocked?: { rcode: string; address: string | null };
  /** The lookup provider that blocked it. */
  blockedBy?: string;
  answerer?: Answerer;
  /** When the upstream gave the answer: before `at` for one from the cache. */
  fetched?: number;
  ms: number;
  failed?: "timeout" | "upstream";
  checks: Check[];
  /** The trial bundles that would have blocked it. */
  trials: { bundle: string; rule: Listed }[];
  /** False for what the profile's query log leaves out. */
  logged: boolean;
  rare?: Rare;
  /** What the gateway's own steps took, in microseconds. */
  filterUs: number;
  restUs: number;
}

interface Source {
  edge: string;
  device?: Device;
  address: string;
  interest: Interest;
  busy: number;
  /** No queries after this moment. */
  until: number;
}

/** Asked at a set moment before the start, for what the alerts tell of. */
interface Planted {
  mac: string;
  name: string;
  ago: number;
  rule?: Listed;
  via?: string;
}

interface Asked {
  at: number;
  seq: number;
  source: Source;
  name: string;
  type: "A" | "AAAA";
  planted?: Planted;
  roll: number;
  draw: () => number;
}

/** Since when the office's gateway has no controller to take profiles from, and refuses every query. */
const OFFICE_REFUSED_AGO = 40 * MINUTE;
/** How far back the log reaches at the start, if it is kept that long. */
const HISTORY = 3 * DAY;
/** Room for each source's queries of an hour in the gateway's numbers, and for those of an hour. */
const PER_SOURCE = 128;
const PER_HOUR = 2048 * PER_SOURCE;
const MOST_ASKED = 120;
const FIRST_HOUR = Date.parse("2026-01-01T00:00:00Z") / HOUR;

/** Names of the office and the home that no controller lists. */
const UNLISTED = [
  { edge: EDGE_OFFICE, address: "198.51.100.23", interest: "office", busy: 14 },
  { edge: EDGE_OFFICE, address: "198.51.100.31", interest: "office", busy: 9 },
  { edge: EDGE_HOME, address: "192.0.2.77", interest: "things", busy: 2 },
] as const;

/** An overblock: the answer leads to a name that a feed blocks, though it exempts the one asked for. */
export const OVERBLOCKED = {
  name: "shop.example.org",
  ago: 95 * MINUTE,
  via: "cdn.example.net",
  rule: { name: "cdn.example.net", does: "block", feed: FEED.pro, bundle: BUNDLE.block, rule: "||cdn.example.net^", line: 41 } satisfies Listed,
};
const PLANTED: readonly Planted[] = [
  ...[14, 22, 31, 40].map((m) => ({ mac: DEVICE.tv, name: "c2.malware-hub.example", ago: m * MINUTE })),
  { mac: DEVICE.tablet, name: "c2.malware-hub.example", ago: 2 * DAY },
  ...[DAY, 2 * DAY].map((ago) => ({ mac: DEVICE.kidsConsole, name: "telemetry.badcdn.example", ago: ago + 10 * MINUTE })),
  ...[52, 58].map((m) => ({ mac: DEVICE.tablet, name: BOGUS.name, ago: m * MINUTE })),
  ...[6, 19].map((m) => ({ mac: DEVICE.tablet, name: "videos.tv.example", ago: m * MINUTE })),
];

const listed = (test: (l: Listed) => boolean) => LISTED.filter(test).map((l) => l.name);
const ADS = listed((l) => l.does === "block" && l.bundle === BUNDLE.block && l.feed !== FEED.threats);
const KIDS = listed((l) => l.bundle === BUNDLE.kids);
const SOCIAL = listed((l) => l.feed === FEED.social);
const OTHER = listed((l) => l.does !== "block");
const LONG_NAMES = ["a1", "b7", "c3"].map((id) =>
  `${random(id, 24)}.telemetry-collector-for-the-warehouse-inventory-scanners.eu-central.services.vendor.example`);

/** How busy a device is at a moment, by the clock of whoever looks: 1 in its busiest hours. */
export function dayShape(at: number, interest: Interest): number {
  const hour = new Date(at).getHours();
  if (interest === "things" || interest === "infrastructure") return 0.6;
  if (hour < 6) return 0.06;
  if (hour < 8 || hour >= 22) return 0.35;
  if (interest === "office") return hour < 18 ? 1 : 0.25;
  if (interest === "media") return hour < 17 ? 0.3 : 1;
  return hour < 16 ? 0.55 : 1;
}

const pick = <T>(draw: () => number, from: readonly T[]): T => from[Math.floor(draw() * from.length)] as T;

function nameFor(draw: () => number, interest: Interest, full: boolean): string {
  const roll = draw();
  if (interest === "infrastructure") return pick(draw, ORDINARY.infrastructure);
  if (roll < 0.15) return pick(draw, ADS);
  if (roll < 0.2) return pick(draw, OTHER);
  if (roll < 0.215) return pick(draw, BROKEN);
  if (roll < 0.22) return LOOKUP_BLOCKED;
  if (roll < 0.3 && interest === "kids") return pick(draw, KIDS);
  if (roll < 0.235 && interest !== "things") return pick(draw, SOCIAL);
  if (roll > 0.97 && full) return pick(draw, LONG_NAMES);
  return pick(draw, ORDINARY[interest]);
}

/** How long an answer stays in a gateway's cache. */
export const ttlOf = (name: string) => 300 + (seedOf(`ttl:${name}`) % 6) * 300;

/** A rule's bundle, as far as the sample's lists say. */
const inBundle = (core: Core, bundle: string, name: string) => {
  const feeds = core.config.bundles.get(bundle)?.feeds ?? [];
  return LISTED.find((l) => l.does === "block" && feeds.some((f) => f.feed === l.feed) && (name === l.name || name.endsWith("." + l.name)));
};

/** The answer that a profile gives in place of a blocked one. */
function blockReply(core: Core, profile: string, type: Query["type"]): Query["blocked"] {
  const { type: kind = "null_ip", ipv4, ipv6 } = core.config.profiles.get(profile)?.block_response ?? {};
  if (kind === "null_ip") return { rcode: "NOERROR", address: type === "A" ? "0.0.0.0" : "::" };
  if (kind === "custom_ip") return { rcode: "NOERROR", address: (type === "A" ? ipv4 : ipv6) ?? null };
  return { rcode: { nxdomain: "NXDOMAIN", nodata: "NOERROR", refused: "REFUSED" }[kind], address: null };
}

/** What several queries of one pass share, so that each is worked out once. */
class Pass {
  readonly #core: Core;
  readonly #known = new Map<string, unknown>();
  constructor(core: Core) {
    this.#core = core;
  }

  #once<T>(key: string, make: () => T): T {
    if (!this.#known.has(key)) this.#known.set(key, make());
    return this.#known.get(key) as T;
  }

  access(device: Device): Access {
    return this.#once(`access:${device.id}`, () => this.#core.areas.network.accessOf(device));
  }

  rule(profile: string | null, name: string): Listed | undefined {
    return this.#once(`rule:${profile}:${name}`, () => this.#core.areas.lists.decide(profile, name));
  }

  answerer(profile: string | null, name: string): Answerer {
    return this.#once(`answer:${profile}:${name}`, () => this.#core.areas.dns.answererOf(profile, name));
  }

  /** What the bundles that the profile tried at that moment would have blocked. */
  trials(profile: string, name: string, at: number): Query["trials"] {
    const tried = this.#once(`trials:${profile}`, () => this.#core.areas.network.trials.all().filter((t) => t.profile === profile));
    return tried.filter((t) => at >= t.from && at < (t.to ?? Infinity)).flatMap(({ bundle }) => {
      const rule = this.#once(`trial:${bundle}:${name}`, () => inBundle(this.#core, bundle, name));
      return rule ? [{ bundle, rule }] : [];
    });
  }
}

const NONE: readonly never[] = [];

/** A client that names its own profile may use encrypted DNS. */
const maySecure = ({ device }: Source) => device !== undefined && !device.equipment && device.uplink?.essid !== undefined;

export class QueryLog {
  readonly #core: Core;
  readonly #sources: Source[];
  readonly #planted: readonly Planted[];
  /** From when on there are queries. */
  readonly #madeFrom: number;
  /** What the log had at the start. A longer retention doesn't bring back what had expired then. */
  readonly #oldest: number;
  /** Oldest first. */
  readonly #list: Query[] = [];
  /** Up to where the queries are made. */
  #until: number;
  #hour: { hour: number; asked: Asked[] } | undefined;
  /** When each answer in a cache came from its upstream. */
  readonly #cached = new Map<string, number>();

  constructor(core: Core) {
    this.#core = core;
    const { startedAt, areas, world, sample } = core;
    const gateways = new Map(world.gateways.map((g) => [g.id, g.offlineFor === undefined ? Infinity : startedAt - g.offlineFor]));
    const offline = (edge: string) => gateways.get(edge) ?? -Infinity;
    this.#sources = world.devices.map((device) => ({
      ...device, device, until: Math.min(offline(device.edge), device.active ? Infinity : startedAt - device.seenAgo),
    }));
    if (gateways.size > 0) this.#sources.push(...UNLISTED.map((u) => ({ ...u, until: offline(u.edge) })));
    this.#planted = sample === "full" ? [...PLANTED, { ...OVERBLOCKED, mac: DEVICE.tablet }] : PLANTED;
    this.#madeFrom = startedAt - Math.min(HISTORY, areas.system.installedMs());
    this.#until = this.#madeFrom;
    this.#oldest = Math.max(this.#madeFrom, startedAt - areas.system.shortTermMs());
  }

  /** The oldest moment that the log still has queries of. */
  keptFrom(): number {
    return Math.max(this.#core.logsFrom(), this.#oldest);
  }

  /** Every query of `[from, to)` with those that expired, oldest first, as the metrics count them. */
  between(from: number, to: number): readonly Query[] {
    this.#extend();
    if (from >= to || this.#list.length === 0) return NONE;
    return this.#list.slice(this.#index(from), this.#index(to));
  }

  /** The logged queries of `[from, to)`, oldest first. */
  logged(from: number, to: number): Query[] {
    return this.between(Math.max(from, this.keptFrom()), to).filter((q) => q.logged);
  }

  /** The place of the first query at or after a moment. */
  #index(at: number): number {
    let low = 0;
    let high = this.#list.length;
    while (low < high) {
      const middle = (low + high) >>> 1;
      if ((this.#list[middle]?.at ?? Infinity) < at) low = middle + 1;
      else high = middle;
    }
    return low;
  }

  /** Makes the queries whose time has come since the last call, from the configuration as it is now. */
  #extend() {
    const now = this.#core.now();
    if (now <= this.#until) return;
    const pass = new Pass(this.#core);
    for (let hour = Math.floor(this.#until / HOUR); hour * HOUR < now; hour++) {
      for (const asked of this.#askedIn(hour)) {
        if (asked.at >= this.#until && asked.at < now && this.#core.config.edges.has(asked.source.edge)) this.#list.push(this.#decide(pass, asked));
      }
    }
    this.#until = now;
  }

  #askedIn(hour: number): Asked[] {
    if (this.#hour?.hour === hour) return this.#hour.asked;
    const asked: Asked[] = [];
    for (const [i, source] of this.#sources.entries()) asked.push(...this.#askedBy(source, i, hour));
    asked.sort((a, b) => a.at - b.at || a.seq - b.seq);
    this.#hour = { hour, asked };
    return asked;
  }

  #askedBy(source: Source, index: number, hour: number): Asked[] {
    const start = hour * HOUR;
    if (start >= source.until) return [];
    const base = (hour - FIRST_HOUR) * PER_HOUR + index * PER_SOURCE;
    const draw = randomNumbers(seedOf(`${source.device?.mac ?? source.address}:${hour}`));
    const expected = source.busy * dayShape(start, source.interest) * (0.6 + 0.8 * draw());
    const count = Math.min(MOST_ASKED, Math.floor(expected + draw()));
    const out: Asked[] = [];
    const add = (at: number, seq: number, name: string, planted?: Planted) => {
      const own = randomNumbers(seq);
      if (at < source.until && !this.#core.wasDown(at)) out.push({ at, seq, source, name, type: own() < 0.8 || planted ? "A" : "AAAA", planted, roll: own(), draw: own });
    };
    for (let i = 0; i < count; i++) add(start + Math.floor(draw() * HOUR), base + i, nameFor(draw, source.interest, this.#core.sample === "full"));
    for (const [i, planted] of this.#planted.entries()) {
      const at = this.#core.startedAt - planted.ago;
      if (planted.mac === source.device?.mac && Math.floor(at / HOUR) === hour) add(at, base + MOST_ASKED + (i % 8), planted.name, planted);
    }
    return out;
  }

  #accessOf(pass: Pass, { edge, device }: Source, at: number): Access {
    if (device) return pass.access(device);
    if (edge !== EDGE_OFFICE) return { profile: null, selected: null, refusal: "unresolved_identity", assignment: null, named: [] };
    const served = at < this.#core.startedAt - OFFICE_REFUSED_AGO;
    return { profile: served ? "default" : null, selected: served ? "network_profile" : null, refusal: served ? null : "assignment_missing", assignment: null, named: [] };
  }

  #decide(pass: Pass, { at, seq, source, name, type, planted, roll, draw }: Asked): Query {
    const access = this.#accessOf(pass, source, at);
    const { profile } = access;
    const listener = profile !== null && maySecure(source) ? pick(draw, ["dns", "dot", "doh"] as const) : "dns";
    const q: Query = {
      at, seq, name, type, listener, access, edge: source.edge, device: source.device, decision: "allow", ms: 0, checks: [], trials: [], logged: true,
      address: type === "AAAA" && listener !== "dns" ? (source.device?.more[0] ?? source.address) : source.address,
      filterUs: 4 + Math.floor(draw() * 20), restUs: 30 + Math.floor(draw() * 350),
    };
    if (!profile) return { ...q, decision: "refused", filterUs: 0 };
    this.#judge(pass, q, profile, planted, draw);
    if (q.decision === "block") return { ...q, blocked: blockReply(this.#core, profile, type) };
    this.#resolve(pass, q, draw);
    if (roll < (this.#core.sample === "full" ? 0.03 : 0.004)) this.#makeRare(q, draw);
    q.logged = this.#isLogged(q, profile);
    return q;
  }

  /** What the profile's rules say of a query, and its lookup providers where no rule does. */
  #judge(pass: Pass, q: Query, profile: string, planted: Planted | undefined, draw: () => number) {
    const allow = q.device && this.#core.areas.alerts.allowFor(q.device, q.name, q.at);
    if (allow) {
      q.allow = allow;
      return;
    }
    const rule = this.#ruleFor(pass, profile, q.name, q.at, planted);
    if (rule) {
      q.rule = rule;
      if (rule.does !== "allow") q.decision = rule.does;
      if (rule.does === "block") q.via = planted?.via;
      return;
    }
    this.#check(q, profile, draw);
    if (q.blockedBy) q.decision = "block";
    else q.trials = pass.trials(profile, q.name, q.at);
  }

  #isLogged(q: Query, profile: string): boolean {
    const everything = this.#core.config.profiles.get(profile)?.query_log !== "blocked_and_problems";
    return everything || q.decision !== "allow" || q.failed !== undefined || q.trials.length > 0;
  }

  #ruleFor(pass: Pass, profile: string, name: string, at: number, planted: Planted | undefined): Listed | undefined {
    const rule = planted?.rule ?? pass.rule(profile, name);
    const addedAgo = LISTED.find((l) => l.name === rule?.name)?.addedAgo ?? Infinity;
    return addedAgo !== Infinity && at < this.#core.startedAt - addedAgo ? undefined : rule;
  }

  /** The lookup providers of the profile, for a name that no list decides. */
  #check(q: Query, profile: string, draw: () => number) {
    for (const { provider = "", timing } of this.#core.config.profiles.get(profile)?.lookup_providers ?? []) {
      const waited = timing === "before_answer";
      const late = draw() < 0.01;
      const verdict = q.name === LOOKUP_BLOCKED ? "block" : "clean";
      const cached = this.#fresh(`check:${q.edge}:${provider}:${q.name}`, q.at, HOUR);
      q.checks.push({ provider, waited, cached, verdict: late && !cached ? "timeout" : verdict, ms: cached ? 0 : 8 + Math.floor(draw() * 24) });
      if (waited && verdict === "block") q.blockedBy ??= provider;
    }
  }

  /** Whether something was fetched within `ttl`, and if not, that it is now. */
  #fresh(key: string, at: number, ttl: number): boolean {
    const fetched = this.#cached.get(key);
    if (fetched !== undefined && at - fetched < ttl) return true;
    this.#cached.set(key, at);
    return false;
  }

  #resolve(pass: Pass, q: Query, draw: () => number) {
    const name = q.rule?.answer ?? q.name;
    q.answerer = pass.answerer(q.access.profile, name);
    if (name === BROKEN[0]) {
      q.failed = "timeout";
      q.decision = "servfail";
      q.ms = 2_000;
    } else if (name === BROKEN[1]) {
      // The upstream checks signatures, and says SERVFAIL itself.
      q.failed = "upstream";
      q.ms = 30 + Math.floor(draw() * 90);
    } else {
      const key = `answer:${q.edge}:${q.answerer.group}:${name}:${q.type}`;
      const cached = this.#fresh(key, q.at, ttlOf(name) * 1000);
      q.fetched = this.#cached.get(key);
      q.ms = cached ? 0 : 6 + Math.floor(draw() ** 2 * 70);
    }
  }

  #makeRare(q: Query, draw: () => number) {
    if (q.decision !== "allow" || q.fetched === undefined) return;
    const kinds: readonly Rare[] = this.#core.sample === "full" ? ["stale", "firewall", "cold", "wire", "missing", "cut"] : ["stale"];
    const rare = pick(draw, kinds);
    if (rare === "stale" && q.fetched === q.at) return;
    q.rare = rare;
    // The gateway gave its own SERVFAIL in place of the answer.
    if (rare === "firewall" || rare === "cold") q.decision = "servfail";
  }
}
