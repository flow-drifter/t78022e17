// Live defaults (#12, decision record 0220): the paths an intent sets, how a stored one is
// compared, and "Save mine over it" on intents, by core's merge rules (objects key by key; lists,
// scalars and null are leaves; a missing key inherits, `null` is a value).
import { describe, expect, it } from "vitest";
import { W5 } from "@/test/core-w5";
import type { ResolvedView } from "@/api/types";
import { FEED_LAYERS, FEED_PROVIDER_LAYERS, at, keysOf, leafPaths, mergeIntents, overIntent, put, sameJson, segment, storedIntent, UPSTREAM_LAYERS, type Layers } from "./inherit";

const VIEW = W5["/lookup-providers/q9/resolved"] as ResolvedView;
const MANAGED = { id: "q9", name: "q9", module: "dns", preset: { id: "quad9", params: {} } };
/** A kind with a preset and fields core sets on its own, as a lookup provider has. */
const LAYERS: Layers = {
  managed: ["id", "name", "module", "preset", "cache_generation", "last_self_test", "trust_store"],
  sent: ["id", "name", "module", "preset", "trust_store"],
};
/** What the captured q9 sets: its servers are an upstream group (a `dns` provider names one, and only that: #11, #12). */
const GROUP = { config: { servers: { group: "quad9" } } };

describe("saving over a preset switched elsewhere", () => {
  const base = { id: "u", name: "Mine", preset: { id: "quad9", params: {} }, port: 853 };
  it("keeps the overrides made for a preset with that preset", () => {
    const theirs = { id: "u", name: "Mine", preset: { id: "cloudflare", params: {} } };
    // Only the name was edited here: their preset, without the port set for the old one.
    expect(overIntent(base, { ...base, name: "New" }, theirs, UPSTREAM_LAYERS)).toEqual({ ...theirs, name: "New" });
    // An address set here for the old preset is not put on theirs.
    expect(overIntent(base, { ...base, ip: "192.0.2.1" }, theirs, UPSTREAM_LAYERS)).toEqual({ ...base, ip: "192.0.2.1" });
  });
  it("merges a preset's parameters one by one while the preset stays", () => {
    const quad9 = (params: object) => ({ id: "u", name: "Mine", preset: { id: "quad9", params } });
    const was = quad9({ transport: "dot", address: "v4a" });
    expect(overIntent(was, quad9({ transport: "dot", address: "v4b" }), quad9({ transport: "doh", address: "v4a" }), UPSTREAM_LAYERS)).toEqual(quad9({ transport: "doh", address: "v4b" }));
  });
  it("merges keys added by both sides to an empty object", () => {
    const quad9 = (params: object) => ({ id: "u", name: "Mine", preset: { id: "quad9", params } });
    expect(overIntent(quad9({}), quad9({ address: "v4b" }), quad9({ transport: "doh" }), UPSTREAM_LAYERS)).toEqual(quad9({ transport: "doh", address: "v4b" }));
    expect(overIntent(quad9({}), { ...quad9({}), name: "New" }, quad9({}), UPSTREAM_LAYERS)).toEqual({ ...quad9({}), name: "New" });
  });
  it("keeps a preset's changed transport with the fields that fit it", () => {
    const doh = { id: "u", name: "Mine", preset: { id: "quad9", params: { transport: "doh" } } };
    const dot = { ...doh, preset: { id: "quad9", params: { transport: "dot" } } };
    expect(overIntent(doh, { ...doh, path: "/mine" }, { ...dot, name: "Theirs" }, UPSTREAM_LAYERS)).toEqual({ ...doh, name: "Theirs", path: "/mine" });
  });
  it("keeps a changed protocol's fields together", () => {
    const dot = { id: "u", name: "Mine", preset: null, protocol: "dot", ip: "192.0.2.1", port: 853, tls_host: "dns.example" };
    const udp = { id: "u", name: "Mine", preset: null, protocol: "udp", ip: "192.0.2.1", port: 53 };
    expect(overIntent(dot, udp, { ...dot, name: "Theirs", trust_store: "lan-ca" }, UPSTREAM_LAYERS)).toEqual({ ...udp, name: "Theirs" });
  });
  it("merges field by field while the preset stays", () => {
    expect(overIntent(base, { ...base, name: "New" }, { ...base, trust_store: null }, UPSTREAM_LAYERS)).toEqual({ ...base, name: "New", trust_store: null });
  });
});

describe("the paths set here", () => {
  it("takes lists, scalars, null and an empty object as leaves", () => {
    expect(leafPaths({ a: { b: 1, c: [1, 2] }, d: null, e: {}, f: { g: { h: "x" } } })).toEqual(["a.b", "a.c", "d", "e", "f.g.h"]);
    expect(leafPaths({})).toEqual([]);
  });
});

describe("a stored intent", () => {
  it("compares stored intents without what core sets on its own", () => {
    expect(storedIntent(VIEW.stored, LAYERS)).toEqual({ ...MANAGED, ...GROUP });
  });
});

describe("comparing intents strictly", () => {
  it("never takes an explicit null for a missing key, at any depth; key order aside", () => {
    expect(sameJson({ a: 1, b: [1, { c: null }] }, { b: [1, { c: null }], a: 1 })).toBe(true);
    expect(sameJson({ recheck: { max_per_day: null } }, { recheck: {} })).toBe(false);
    expect(sameJson({ config: { self_test: null } }, { config: {} })).toBe(false);
    expect(sameJson([{ port: null }], [{}])).toBe(false);
    expect(sameJson(null, undefined)).toBe(false);
    // An own property holding undefined is a key left out, as in JSON.
    expect(sameJson({ a: undefined }, {})).toBe(true);
    expect(sameJson([1, 2], { 0: 1, 1: 2 })).toBe(false);
  });

  it("removes a key that goes back to inheriting nothing, leaving no own property behind", () => {
    const v = put({ config: { extra: "x", qtype: "A" } }, "config.extra", undefined);
    expect(v).toEqual({ config: { qtype: "A" } });
    expect(Object.hasOwn(v.config, "extra")).toBe(false);
  });
});

describe("Save mine over it, on intents", () => {
  it("keeps a reset here a reset when the other side turned the same setting from a list into a group, or back (CodeRabbit)", () => {
    const list = { ...MANAGED, config: { servers: [{ ip: "1.1.1.1" }] }, retries: true };
    const group = { ...MANAGED, config: { servers: { group: "g" } }, retries: true };
    // Reset here (inherit the preset's servers); there, list → group, and an unrelated edit.
    expect(mergeIntents(list, { ...MANAGED, retries: true }, { ...group, retries: false }, LAYERS)).toEqual({ ...MANAGED, retries: false });
    // And group → list.
    expect(mergeIntents(group, { ...MANAGED, retries: true }, { ...list, retries: false }, LAYERS)).toEqual({ ...MANAGED, retries: false });
  });

  it("keeps the whole object set here when the other side set a leaf over it (CodeRabbit)", () => {
    const base = { ...MANAGED, config: { self_test: { name: "a.example", expect: "block", cron: "5 * * * *" } } };
    const mine = { ...MANAGED, config: { self_test: { name: "b.example", expect: "block", cron: "5 * * * *" } } };
    const theirs = { ...MANAGED, config: { self_test: null, qtype: "AAAA" } };
    // The self-test as edited here, every field of it; their unrelated change stays.
    expect(mergeIntents(base, mine, theirs, LAYERS)).toEqual({ ...MANAGED, config: { self_test: mine.config.self_test, qtype: "AAAA" } });
    // Untouched here, their leaf replaces it.
    expect(mergeIntents(base, base, theirs, LAYERS)).toEqual(theirs);
  });

  it("keeps a null set here apart from a key left out, inside the module's settings too", () => {
    const base = { ...MANAGED, config: { self_test: null } };
    // Another admin reset the self-test (it inherits the preset's again); the draft changed nothing there.
    expect(mergeIntents(base, base, { ...MANAGED }, LAYERS)).toEqual(MANAGED);
    // The draft turned the preset's self-test off; core still has it inherited.
    expect(mergeIntents(MANAGED, base, { ...MANAGED, retries: false }, LAYERS)).toEqual({ ...base, retries: false });
    // A null inside a list is the list's value, not the same list without it.
    const list = { ...MANAGED, config: { servers: [{ ip: "1.1.1.1", port: null }] } };
    const other = { ...MANAGED, config: { servers: [{ ip: "1.1.1.1" }] } };
    expect(mergeIntents(other, list, other, LAYERS)).toEqual(list);
  });

  it("keeps a path set elsewhere, keeps a path reset elsewhere reset, and mine wins where both changed one", () => {
    const base = { ...MANAGED, limits: { rps: 10 }, retries: false };
    const mine = { ...MANAGED, limits: { rps: 10 }, retries: true, before_answer_timeout_ms: 90 };
    const theirs = { ...MANAGED, name: "Theirs", retries: false, after_answer_max_attempts: 3 };
    expect(mergeIntents(base, mine, theirs, LAYERS)).toEqual({ ...MANAGED, name: "Theirs", retries: true, before_answer_timeout_ms: 90, after_answer_max_attempts: 3 });
  });

  it("tells null (a value) from a missing key (inherit)", () => {
    const base = { ...MANAGED };
    const mine = { ...MANAGED, recheck: { max_per_day: null } };
    expect(mergeIntents(base, mine, base, LAYERS)).toEqual(mine);
    expect(mergeIntents(mine, base, mine, LAYERS)).toEqual(base);
  });

  it("lets mine win where one side made a path a leaf and the other set a path inside it", () => {
    const base = { ...MANAGED, config: { servers: [{ ip: "1.1.1.1" }] } };
    const mine = { ...MANAGED, config: { servers: [{ ip: "2.2.2.2" }] } };
    const theirs = { ...MANAGED, config: { servers: { group: "g" } } };
    expect(mergeIntents(base, mine, theirs, LAYERS)).toEqual(mine);
    expect(mergeIntents(base, theirs, mine, LAYERS)).toEqual(theirs);
  });
});

describe("keys with dots", () => {
  it("keeps a header named with dots as one segment through a save", () => {
    const values = { config: { headers: { "X.Service.Key": "${secret:k}" } } };
    const paths = leafPaths(values);
    expect(paths).toEqual(["config.headers.X~1Service~1Key"]);
    expect(at(values, paths[0]!)).toBe("${secret:k}");
    expect(put({}, paths[0]!, "${secret:k}")).toEqual(values);
    expect(mergeIntents(MANAGED, { ...MANAGED, ...values }, MANAGED, LAYERS)).toEqual({ ...MANAGED, ...values });
    expect(keysOf("config.a~1b~0c")).toEqual(["config", "a.b~c"]);
    expect(segment("a.b~c")).toBe("a~1b~0c");
  });
});

describe("keys that name object members (CodeRabbit)", () => {
  it("are kept as own keys through put and a merge, without touching a prototype", () => {
    const headers = Object.fromEntries([["constructor", "a"], ["prototype", "b"], ["__proto__", "c"]]);
    const body = mergeIntents(MANAGED, { ...MANAGED, config: { headers } }, MANAGED, LAYERS) as { config: { headers: Record<string, unknown> } };
    expect(Object.entries(body.config.headers).sort()).toEqual(Object.entries(headers).sort());
    expect(put({}, "__proto__.polluted", 1)).toBeTruthy();
    expect(({} as { polluted?: unknown }).polluted).toBeUndefined();
  });

  it("merges fields that only make sense together as one", () => {
    const layers: Layers = { managed: ["id", "name", "preset"], sent: ["id", "name", "preset"], together: ["preset", "exclude"] };
    const base = { id: "g", name: "G", preset: { id: "quad9", params: {} } };
    const mine = { ...base, preset: { id: "nextdns", params: {} } };
    const theirs = { ...base, exclude: ["v4a"] };
    expect(mergeIntents(base, mine, theirs, layers)).toEqual(mine);
    expect(mergeIntents(base, { ...base, name: "Mine" }, theirs, layers)).toEqual({ ...theirs, name: "Mine" });
  });
});

describe("declared leaves (#70: a feed provider's trigger, a feed's modes)", () => {
  it("keeps a declared leaf whole in the paths", () => {
    const stored = { id: "p", trigger: { kind: "cron", cron: "0 * * * *" }, config: { url: "https://x.example/l" } };
    expect(leafPaths(stored, "", FEED_PROVIDER_LAYERS.leaves)).toEqual(["id", "trigger", "config.url"]);
  });

  it("merges a declared leaf as one slot in Save mine over it: no trigger is made of two sides' fields", () => {
    const base = { id: "p", trigger: { kind: "dynamic", min_interval: "2m" } };
    const mine = { id: "p", trigger: { kind: "cron", cron: "0 3 * * *" } };
    const theirs = { id: "p", trigger: { kind: "dynamic", min_interval: "10m" } };
    expect(mergeIntents(base, mine, theirs, FEED_PROVIDER_LAYERS)).toEqual(mine);
  });

  it.each(["dns", "ip", "browser", "suricata"])("merges a feed's %s mode and its expiry as one", (type) => {
    const feed = (mode: object) => ({ id: "f", name: "F", modes: { [type]: mode } });
    const base = feed({ mode: "aggregate", expire_after: "7d" });
    const mine = feed({ mode: "replace" });
    const theirs = feed({ mode: "aggregate", expire_after: "30d" });
    expect(mergeIntents(base, mine, theirs, FEED_LAYERS)).toEqual(mine);
  });
});

describe("a stored intent compared with what a save sends (#70)", () => {
  it("leaves empty managed fields out and says no preset as null, so an untouched one is no change", () => {
    const feed = { id: "f", name: "F", format: "plain" };
    expect(storedIntent({ ...feed, category: null, provider: "p", system: false }, FEED_LAYERS)).toEqual(feed);
    const provider = { id: "p", name: "P", module: "http", files: [], exclude: [] };
    expect(storedIntent({ ...provider, proxy: null }, FEED_PROVIDER_LAYERS)).toEqual({ ...provider, preset: null });
  });
});
