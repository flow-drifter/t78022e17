// Live defaults (#12, decision record 0220): the paths a form sets here, what a save sends, and
// "Save mine over it" on intents, by core's merge rules (objects key by key; lists, scalars and
// null are leaves; a missing key inherits, `null` is a value).
import { describe, expect, it } from "vitest";
import { W5 } from "@/test/core-w5";
import type { ResolvedView } from "@/api/types";
import { LOOKUP_LAYERS, changedLeaves, intentOf, leafPaths, mergeIntents, normalize, originOf, overlay, overridesOf, rebase, storedIntent } from "./inherit";

const VIEW = W5["/lookup-providers/q9/resolved"] as ResolvedView;
const MANAGED = { id: "q9", name: "q9", module: "dns", preset: { id: "quad9", params: {} } };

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
    expect(overridesOf(VIEW, LOOKUP_LAYERS)).toEqual([]);
    const stored = { ...VIEW.stored as object, cache: { block_ttl_s: 3600 }, config: { servers: { group: "g" }, self_test: null }, recheck: {} };
    expect(overridesOf({ ...VIEW, stored }, LOOKUP_LAYERS)).toEqual(["cache.block_ttl_s", "config.servers.group", "config.self_test"]);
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
    expect(storedIntent(VIEW.stored, LOOKUP_LAYERS)).toEqual(MANAGED);
  });
});

describe("Save mine over it, on intents", () => {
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
    expect(originOf(VIEW, "config.servers", LOOKUP_LAYERS.presetGives)).toEqual({ source: "preset", preset: "Quad9" });
    expect(originOf(VIEW, "config.self_test", LOOKUP_LAYERS.presetGives)).toEqual({ source: "preset", preset: "Quad9" });
    expect(originOf(VIEW, "cache.block_ttl_s", LOOKUP_LAYERS.presetGives)).toEqual({ source: "default" });
    // Set here, core says what Reset brings back, not from where: the layers tell.
    const set = { ...VIEW, provenance: { ...VIEW.provenance, "config.servers.group": { source: "override" as const } } };
    Reflect.deleteProperty(set.provenance, "config.servers");
    expect(originOf(set, "config.servers", LOOKUP_LAYERS.presetGives)).toEqual({ source: "preset", preset: "Quad9" });
    expect(originOf({ ...set, preset_problem: "no such preset" }, "config.servers", LOOKUP_LAYERS.presetGives)).toEqual({ source: "default" });
  });
});
