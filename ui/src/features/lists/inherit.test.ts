// Live defaults (#12, decision record 0220): the paths a form sets here, what a save sends, and
// "Save mine over it" on intents, by core's merge rules (objects key by key; lists, scalars and
// null are leaves; a missing key inherits, `null` is a value).
import { describe, expect, it } from "vitest";
import { W5 } from "@/test/core-w5";
import type { ResolvedView } from "@/api/types";
import { FEED_LAYERS, FEED_PROVIDER_LAYERS, GROUP_LAYERS, LOOKUP_LAYERS, UPSTREAM_LAYERS, at, byPath, changedLeaves, intentOf, keysOf, leafPaths, leafRoot, mergeIntents, normalize, originOf, overlay, overridesOf, presetRefOf, put, rebase, sameJson, segment, storedIntent, tallyOf, tallyWords } from "./inherit";

const VIEW = W5["/lookup-providers/q9/resolved"] as ResolvedView;
const MANAGED = { id: "q9", name: "q9", module: "dns", preset: { id: "quad9", params: {} } };
/** What the captured q9 sets: its servers are an upstream group (a `dns` provider names one, and only that: #11, #12). */
const GROUP = { config: { servers: { group: "quad9" } } };

describe("the paths set here", () => {
  it("takes lists, scalars, null and an empty object as leaves", () => {
    expect(leafPaths({ a: { b: 1, c: [1, 2] }, d: null, e: {}, f: { g: { h: "x" } } })).toEqual(["a.b", "a.c", "d", "e", "f.g.h"]);
    expect(leafPaths({})).toEqual([]);
  });

  it("marks the leaves an edit changed and nothing else, a module's whole settings handed over included", () => {
    const before = { transport: "dot", servers: [{ ip: "9.9.9.9" }], self_test: { name: "a", expect: "block", cron: "0 * * * *" } };
    expect(changedLeaves(before, { ...before, self_test: { ...before.self_test, name: "b" } }, "config")).toEqual(["config.self_test.name"]);
    expect(changedLeaves(before, { ...before }, "config")).toEqual([]);
    // Servers as a list or from a group are one choice either way.
    expect(changedLeaves(before.servers, { group: "g" }, "config.servers")).toEqual(["config.servers", "config.servers.group"]);
    // `null` is a value, not "inherit".
    expect(changedLeaves(undefined, null, "recheck.max_per_day")).toEqual(["recheck.max_per_day"]);
    expect(changedLeaves(before.self_test, null, "config.self_test")).toEqual(["config.self_test"]);
  });

  it("keeps the paths that are still leaves: one whose value became an object gives way to the object's leaves", () => {
    expect(normalize(["config.servers", "config.servers.group", "b"], { config: { servers: { group: "g" } }, b: 1 })).toEqual(["b", "config.servers.group"]);
    expect(normalize(["config.servers.group", "config.servers"], { config: { servers: [] } })).toEqual(["config.servers"]);
    // A key that went inherits.
    expect(normalize(["gone"], {})).toEqual([]);
  });

  it("reads what a stored intent sets: its leaves outside the managed fields", () => {
    expect(overridesOf(VIEW, LOOKUP_LAYERS)).toEqual(["config.servers.group"]);
    const stored = { ...VIEW.stored as object, cache: { block_ttl_s: 3600 }, config: { servers: { group: "g" }, self_test: null }, recheck: {} };
    expect(overridesOf({ ...VIEW, stored }, LOOKUP_LAYERS).sort(byPath)).toEqual(["cache.block_ttl_s", "config.self_test", "config.servers.group"]);
  });
});

describe("what a save sends", () => {
  it("is the managed fields and each path set here, nested; nothing inherited", () => {
    const values = { ...(VIEW.effective as object), cache_generation: "x", last_self_test: { result: "pass" } };
    expect(intentOf(values, [], LOOKUP_LAYERS)).toEqual(MANAGED);
    const edited = overlay(values, { cache: { block_ttl_s: 60 }, recheck: { max_per_day: null }, config: { servers: { group: "g" } } });
    expect(intentOf(edited, ["cache.block_ttl_s", "config.servers.group", "recheck.max_per_day"], LOOKUP_LAYERS)).toEqual({ ...MANAGED, cache: { block_ttl_s: 60 }, config: { servers: { group: "g" } }, recheck: { max_per_day: null } });
    // No preset: the reference is sent as none.
    expect(intentOf({ id: "a", name: "A", module: "dns" }, [], LOOKUP_LAYERS)).toEqual({ id: "a", name: "A", module: "dns", preset: null });
  });

  it("compares stored intents without what core sets on its own", () => {
    expect(storedIntent(VIEW.stored, LOOKUP_LAYERS)).toEqual({ ...MANAGED, ...GROUP });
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

  it("sets a leaf here when an edit turns a value inside it from null to left out", () => {
    expect(changedLeaves([{ ip: "1.1.1.1", port: null }], [{ ip: "1.1.1.1" }], "config.servers")).toEqual(["config.servers"]);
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
    expect(mergeIntents(list, { ...MANAGED, retries: true }, { ...group, retries: false }, LOOKUP_LAYERS)).toEqual({ ...MANAGED, retries: false });
    // And group → list.
    expect(mergeIntents(group, { ...MANAGED, retries: true }, { ...list, retries: false }, LOOKUP_LAYERS)).toEqual({ ...MANAGED, retries: false });
  });

  it("keeps the whole object set here when the other side set a leaf over it (CodeRabbit)", () => {
    const base = { ...MANAGED, config: { self_test: { name: "a.example", expect: "block", cron: "5 * * * *" } } };
    const mine = { ...MANAGED, config: { self_test: { name: "b.example", expect: "block", cron: "5 * * * *" } } };
    const theirs = { ...MANAGED, config: { self_test: null, qtype: "AAAA" } };
    // The self-test as edited here, every field of it; their unrelated change stays.
    expect(mergeIntents(base, mine, theirs, LOOKUP_LAYERS)).toEqual({ ...MANAGED, config: { self_test: mine.config.self_test, qtype: "AAAA" } });
    // Untouched here, their leaf replaces it.
    expect(mergeIntents(base, base, theirs, LOOKUP_LAYERS)).toEqual(theirs);
  });

  it("keeps a null set here apart from a key left out, inside the module's settings too", () => {
    const base = { ...MANAGED, config: { self_test: null } };
    // Another admin reset the self-test (it inherits the preset's again); the draft changed nothing there.
    expect(mergeIntents(base, base, { ...MANAGED }, LOOKUP_LAYERS)).toEqual(MANAGED);
    // The draft turned the preset's self-test off; core still has it inherited.
    expect(mergeIntents(MANAGED, base, { ...MANAGED, retries: false }, LOOKUP_LAYERS)).toEqual({ ...base, retries: false });
    // A null inside a list is the list's value, not the same list without it.
    const list = { ...MANAGED, config: { servers: [{ ip: "1.1.1.1", port: null }] } };
    const other = { ...MANAGED, config: { servers: [{ ip: "1.1.1.1" }] } };
    expect(mergeIntents(other, list, other, LOOKUP_LAYERS)).toEqual(list);
  });


  it("keeps a path set elsewhere, keeps a path reset elsewhere reset, and mine wins where both changed one", () => {
    const base = { ...MANAGED, limits: { rps: 10 }, retries: false };
    const mine = { ...MANAGED, limits: { rps: 10 }, retries: true, before_answer_timeout_ms: 90 };
    const theirs = { ...MANAGED, name: "Theirs", retries: false, after_answer_max_attempts: 3 };
    expect(mergeIntents(base, mine, theirs, LOOKUP_LAYERS)).toEqual({ ...MANAGED, name: "Theirs", retries: true, before_answer_timeout_ms: 90, after_answer_max_attempts: 3 });
  });

  it("tells null (a value) from a missing key (inherit)", () => {
    const base = { ...MANAGED };
    const mine = { ...MANAGED, recheck: { max_per_day: null } };
    expect(mergeIntents(base, mine, base, LOOKUP_LAYERS)).toEqual(mine);
    expect(mergeIntents(mine, base, mine, LOOKUP_LAYERS)).toEqual(base);
  });

  it("lets mine win where one side made a path a leaf and the other set a path inside it", () => {
    const base = { ...MANAGED, config: { servers: [{ ip: "1.1.1.1" }] } };
    const mine = { ...MANAGED, config: { servers: [{ ip: "2.2.2.2" }] } };
    const theirs = { ...MANAGED, config: { servers: { group: "g" } } };
    expect(mergeIntents(base, mine, theirs, LOOKUP_LAYERS)).toEqual(mine);
    expect(mergeIntents(base, theirs, mine, LOOKUP_LAYERS)).toEqual(theirs);
  });
});

describe("what a form shows over what is inherited", () => {
  it("puts the inherited values under each path set here, and keeps the managed fields", () => {
    const values = { ...MANAGED, name: "Mine", before_answer_timeout_ms: 90, config: { servers: { group: "g" } } };
    const next = rebase(values, ["before_answer_timeout_ms", "config.servers.group"], VIEW.inherited, LOOKUP_LAYERS, { config: { transport: "dot", rules: [] } });
    expect(next).toMatchObject({ name: "Mine", preset: MANAGED.preset, before_answer_timeout_ms: 90, after_answer_timeout_ms: 10000, config: { servers: { group: "g" }, qtype: "A", transport: "dot" } });
    expect((next.config as { rules: unknown[] }).rules).toHaveLength(4);
  });

  it("says where an inherited value comes from: the preset by title, or Picket's default", () => {
    expect(originOf(VIEW, "config.rules", LOOKUP_LAYERS.presetGives)).toEqual({ source: "preset", preset: "Quad9", id: "quad9" });
    expect(originOf(VIEW, "config.self_test", LOOKUP_LAYERS.presetGives)).toEqual({ source: "preset", preset: "Quad9", id: "quad9" });
    expect(originOf(VIEW, "cache.block_ttl_s", LOOKUP_LAYERS.presetGives)).toEqual({ source: "default" });
    // The group set here replaces nothing inherited: the preset gives no servers (they are the group's).
    expect(originOf(VIEW, "config.servers", LOOKUP_LAYERS.presetGives)).toEqual({ source: "default" });
    // Set here, core says what Reset brings back, not from where: the layers tell.
    const set = { ...VIEW, provenance: { ...VIEW.provenance, "config.qtype": { source: "override" as const } } };
    expect(originOf(set, "config.qtype", LOOKUP_LAYERS.presetGives)).toEqual({ source: "preset", preset: "Quad9", id: "quad9" });
    expect(originOf({ ...set, preset_problem: "no such preset" }, "config.qtype", LOOKUP_LAYERS.presetGives)).toEqual({ source: "default" });
    // Core says it itself when it says it (`inherited_from`): the branch production takes.
    const told = { ...VIEW, provenance: { ...VIEW.provenance, "config.qtype": { source: "override" as const, inherited: "A", inherited_from: "preset" as const } } };
    expect(originOf(told, "config.qtype", () => false)).toEqual({ source: "preset", preset: "Quad9", id: "quad9" });
  });
});

describe("keys with dots", () => {
  it("keeps a header named with dots as one segment through a save", () => {
    const values = { id: "h", name: "H", module: "http_json", preset: null, config: { headers: { "X.Service.Key": "${secret:k}" } } };
    const paths = leafPaths({ config: values.config });
    expect(paths).toEqual(["config.headers.X~1Service~1Key"]);
    expect(at(values, paths[0]!)).toBe("${secret:k}");
    expect(intentOf(values, paths, LOOKUP_LAYERS)).toEqual({ id: "h", name: "H", module: "http_json", preset: null, config: { headers: { "X.Service.Key": "${secret:k}" } } });
    expect(changedLeaves({ "a.b": 1 }, { "a.b": 2 }, "config")).toEqual(["config.a~1b"]);
    expect(keysOf("config.a~1b~0c")).toEqual(["config", "a.b~c"]);
    expect(segment("a.b~c")).toBe("a~1b~0c");
  });
});

describe("upstreams and groups (#12, decision record 0220)", () => {
  it("keep their identity, preset and read-only fields out of the layers, and send the managed ones", () => {
    const view = { stored: { id: "q", name: "Q", preset: { id: "quad9", params: {} }, owner: "g", port: 8853 }, inherited: { port: 853 } };
    expect(overridesOf(view, UPSTREAM_LAYERS)).toEqual(["port"]);
    expect(storedIntent(view.stored, UPSTREAM_LAYERS)).toEqual({ id: "q", name: "Q", preset: { id: "quad9", params: {} }, port: 8853 });
    expect(intentOf({ id: "g", name: "G", members: ["g--v4a"], strategy: "failover" }, ["strategy"], GROUP_LAYERS)).toEqual({ id: "g", name: "G", preset: null, strategy: "failover" });
    // The preset gives an upstream its endpoint and a group its strategy and cache setting; nothing else.
    expect(UPSTREAM_LAYERS.presetGives("tls_host", "dns.quad9.net")).toBe(true);
    expect(UPSTREAM_LAYERS.presetGives("trust_store", null)).toBe(false);
    expect(GROUP_LAYERS.presetGives("strategy", "fastest")).toBe(true);
    expect(GROUP_LAYERS.presetGives("upstreams", [])).toBe(false);
  });

  it("reads a preset reference, with no parameters as none", () => {
    expect(presetRefOf({ preset: { id: "cloudflare" } })).toEqual({ id: "cloudflare", params: {} });
    expect(presetRefOf({ preset: null })).toBeNull();
  });

  it("counts a section's settings by where their values come from, for its head", () => {
    const set = new Set(["a", "b"]);
    const t = tallyOf(["a", "b", "c", "d", "e"], (p) => set.has(p), (p) => (p === "e" ? { source: "default" } : { source: "preset", preset: "Quad9" }));
    expect(t).toEqual({ set: 2, preset: 2, default: 1 });
    expect(tallyWords(t)).toBe("2 overridden · 2 from preset · 1 default");
    expect(tallyWords({ set: 0, preset: 0, default: 3 })).toBe("3 defaults");
  });
});

describe("keys that name object members (CodeRabbit)", () => {
  it("are kept as own keys through put, overlay and a save, without touching a prototype", () => {
    const headers = Object.fromEntries([["constructor", "a"], ["prototype", "b"], ["__proto__", "c"]]);
    const values = { id: "h", name: "H", module: "http_json", preset: null, config: { headers } };
    const body = intentOf(values, leafPaths({ config: values.config }), LOOKUP_LAYERS) as { config: { headers: Record<string, unknown> } };
    expect(Object.entries(body.config.headers)).toEqual(Object.entries(headers));
    expect(Object.entries(overlay({}, headers) as object)).toEqual(Object.entries(headers));
    expect(put({}, "__proto__.polluted", 1)).toBeTruthy();
    expect(({} as { polluted?: unknown }).polluted).toBeUndefined();
  });

  it("merges a group's preset and its exclusions as one", () => {
    const base = { id: "g", name: "G", preset: { id: "quad9", params: {} } };
    const mine = { ...base, preset: { id: "nextdns", params: {} } };
    const theirs = { ...base, exclude: ["v4a"] };
    expect(mergeIntents(base, mine, theirs, GROUP_LAYERS)).toEqual(mine);
    expect(mergeIntents(base, { ...base, name: "Mine" }, theirs, GROUP_LAYERS)).toEqual({ ...theirs, name: "Mine" });
  });
});

describe("declared leaves (#70: a feed provider's trigger, a feed's modes)", () => {
  it("keeps a declared leaf whole: in its paths, in what is set here and in what a save sends", () => {
    const stored = { id: "p", trigger: { kind: "cron", cron: "0 * * * *" }, config: { url: "https://x.example/l" } };
    expect(leafPaths(stored, "", FEED_PROVIDER_LAYERS.leaves)).toEqual(["id", "trigger", "config.url"]);
    const inherited = { trigger: { kind: "dynamic", min_interval: "2m" }, config: {} };
    // An object over an inherited object sets nothing, unless it is a declared leaf.
    expect(overridesOf({ stored, inherited }, FEED_PROVIDER_LAYERS)).toEqual(["trigger", "config.url"]);
    expect(normalize(["trigger", "config.url"], stored, FEED_PROVIDER_LAYERS.leaves)).toEqual(["config.url", "trigger"]);
    expect(normalize(["trigger"], stored)).toEqual([]);
    expect(intentOf({ ...stored, name: "P", module: "http", preset: null }, ["trigger"], FEED_PROVIDER_LAYERS)).toEqual({ id: "p", name: "P", module: "http", preset: null, trigger: stored.trigger });
  });

  it("takes an edit inside a declared leaf for the whole of it", () => {
    expect(leafRoot(FEED_LAYERS.leaves, "modes.dns.expire_after")).toBe("modes.dns");
    expect(leafRoot(FEED_LAYERS.leaves, "modes.dns")).toBe("modes.dns");
    expect(leafRoot(FEED_LAYERS.leaves, "update_gates.min_entries")).toBe("update_gates.min_entries");
    expect(leafRoot(undefined, "trigger.cron")).toBe("trigger.cron");
    const changed = changedLeaves({ mode: "replace" }, { mode: "aggregate", expire_after: "7d" }, "modes.dns").map((p) => leafRoot(FEED_LAYERS.leaves, p));
    expect([...new Set(changed)]).toEqual(["modes.dns"]);
  });

  it("merges a declared leaf as one slot in Save mine over it: no trigger is made of two sides' fields", () => {
    const base = { id: "p", trigger: { kind: "dynamic", min_interval: "2m" } };
    const mine = { id: "p", trigger: { kind: "cron", cron: "0 3 * * *" } };
    const theirs = { id: "p", trigger: { kind: "dynamic", min_interval: "10m" } };
    expect(mergeIntents(base, mine, theirs, FEED_PROVIDER_LAYERS)).toEqual(mine);
  });

  it("sends a feed's own fields and the settings set here, never its provider or file", () => {
    const values = { id: "f", name: "F", format: "plain", category: "security", enabled: true, provider: "p", file: "x", system: false, safety_check_against: null, update_gates: { max_change_ratio: 0.2, min_entries: 1 }, modes: { dns: { mode: "aggregate", expire_after: "7d" } } };
    expect(intentOf(values, ["modes.dns", "update_gates.max_change_ratio"], FEED_LAYERS)).toEqual({ id: "f", name: "F", format: "plain", category: "security", enabled: true, update_gates: { max_change_ratio: 0.2 }, modes: { dns: { mode: "aggregate", expire_after: "7d" } } });
  });
});

describe("a stored intent compared with what a save sends (#70)", () => {
  it("normalises empty managed fields as intentOf sends them, so an untouched one is no change", () => {
    const stored = { id: "f", name: "F", safety_check_against: null, format: "plain" };
    const sent = intentOf(stored, [], FEED_LAYERS);
    expect(storedIntent(stored, FEED_LAYERS)).toEqual(sent);
    const provider = { id: "p", name: "P", module: "http", files: [], exclude: [] };
    expect(storedIntent(provider, FEED_PROVIDER_LAYERS)).toEqual(intentOf(provider, [], FEED_PROVIDER_LAYERS));
    expect(storedIntent(provider, FEED_PROVIDER_LAYERS).preset).toBeNull();
  });
});
