// The routes of feeds: their records, runs and uses, and the decision on an update that waits.
import { sorted } from "../../ids";
import type { FeedDef } from "../../../src/api/types";
import { ignoringBundles } from "../../../src/features/bundles/picket";
import { splitRecord } from "../../../src/features/bundles/rule-comment";
import type { Core } from "../../core";
import { entityRoutes } from "../../entities";
import { pageOf } from "../../paging";
import { found, Refusal, type Routes, type Schemas } from "../../routes";
import { DAY, iso, rangeOf, rangeUsed } from "../../time";
import { Content } from "./content";
import { appendLines, exportFeed, exportSize, feedOf, fileOf, importInto, importNew, kindOf, saveFile } from "./files";
import { glob, literal } from "./glob";
import { picketRules, switchPicketRule } from "./picket";
import { acceptedSubdomains } from "./review";
import { blockedTarget, type Rule, type RuleType } from "./rules";
import { allStatuses, formats, statusOf } from "./status";
import { keepsRule, stateOf, type FeedState, type ListsState, type RunRow } from "./state";

const reversed = (name: string) => name.split(".").reverse().join(".");
/** Where the entries that left the source come after the others. */
const LEFT = 10 ** 9;

function entryView(def: FeedDef, r: Rule, at: { first: RunRow | undefined; last: string; ignoring: boolean }): Schemas["EntryView"] {
  const named = r.effect === "block" && !r.conditional && ["dns_exact", "dns_subdomains", "ip_literal"].includes(r.kind) && !r.target.includes(":");
  const { rule } = splitRecord(r.raw, def.format);
  return {
    ...(rule === r.raw ? {} : { rule }),
    ...(/^@@\|{0,2}[\d.]+\/\d+\^?$/.test(rule) ? { range_exception: true } : {}),
    id: r.line * 10, rule_type: r.type, key: r.type === "dns" && !r.matches ? reversed(r.target) : r.target, kind: kindOf(r), flags: 3, raw: r.raw, line_no: r.line,
    effect: r.effect, ignores: at.ignoring ? takesOut(def, r) : null, source: def.provider ? "provider" : "manual", disabled: false,
    first_run: at.first?.id ?? 0, first_seen_at: at.first?.confirmed_at ?? at.last, last_seen_at: at.last, dropped_at: null, expires_at: null,
    permanent_allow_eligible: named, ...(named ? { permanent_allow_name: r.target } : {}),
  };
}

/** Whether a rule of an ignore bundle takes rules out: a plain block of a name, an address or a range, in a manual feed. */
const takesOut = (def: FeedDef, r: Rule) => !def.provider && !r.conditional && blockedTarget(r) !== undefined;

const isRuleType = (v: string | undefined): v is RuleType => v === "dns" || v === "ip" || v === "browser";

interface Wanted {
  after: number;
  limit: number;
  text: string;
  type: RuleType | undefined;
  /** An ignore bundle holds the feed. */
  ignoring: boolean;
}
const pageOfEntries = (items: readonly Schemas["EntryView"][], limit: number): Schemas["EntryViewPage"] =>
  ({ items: items.slice(0, limit), next_cursor: items.length > limit ? String(Math.floor((items[limit - 1]?.id ?? 0) / 10)) : null });

/** The signatures of a Suricata feed as they are in its file. */
function signatures(def: FeedDef, { content, runs }: FeedState, { after, limit, text, ignoring }: Wanted): Schemas["EntryViewPage"] {
  const first = runs.findLast((r) => r.status === "accepted");
  const at = first?.confirmed_at ?? "";
  const items: Schemas["EntryView"][] = [];
  for (let n = after; n < content.signatures && items.length <= limit; n++) {
    const sig = content.signature(n);
    if (!sig?.raw.toLowerCase().includes(text)) continue;
    items.push({
      id: (n + 1) * 10, rule_type: "suricata", key: /sid:(\d+)/.exec(sig.raw)?.[1] ?? "", kind: "signature", flags: 0, raw: sig.raw, line_no: sig.line, effect: sig.raw.split(" ")[0] ?? "alert", ignores: ignoring ? false : null,
      source: def.provider ? "provider" : "manual", disabled: sig.disabled, first_run: first?.id ?? 0, first_seen_at: at, last_seen_at: runs[0]?.confirmed_at ?? at, permanent_allow_eligible: false,
    });
  }
  return pageOfEntries(items, limit);
}

/** The entries that left the source and stay for a time. They come after all others. */
function leftEntries(def: FeedDef, { dropped = [], runs }: FeedState, { after, text, type, ignoring }: Wanted): Schemas["EntryView"][] {
  if (type !== undefined && type !== "dns") return [];
  return dropped.flatMap(({ raw, at }, i) => {
    const [r] = new Content(def, { text: raw }).parsed.rules;
    if (!r || LEFT + i < after || !raw.includes(text)) return [];
    const view = entryView(def, { ...r, line: LEFT + i + 1 }, { first: runs.at(-1), last: iso(at), ignoring });
    return [{ ...view, line_no: null, dropped_at: iso(at), expires_at: def.modes?.dns?.expire_after ? iso(at + 7 * DAY) : null }];
  });
}

function wanted(q: { q?: string; rule_type?: string; cursor?: string; limit?: string }, ignoring: boolean): Wanted {
  const limit = Number(q.limit ?? 100);
  const after = Number(q.cursor ?? 0);
  if (!Number.isInteger(limit) || limit < 1 || limit > 500) throw new Refusal(400, "bad_request", "limit: 1 to 500");
  if (!Number.isInteger(after) || after < 0) throw new Refusal(400, "bad_request", "bad cursor");
  if (q.rule_type && q.rule_type !== "suricata" && !isRuleType(q.rule_type)) throw new Refusal(400, "bad_request", "rule_type: dns, ip, browser or suricata");
  return { ignoring, after, limit, text: (q.q ?? "").trim().toLowerCase(), type: isRuleType(q.rule_type) ? q.rule_type : undefined };
}

/** A page of a feed's records. They are made as they are read, and the cursor is the last line given. */
function entries(s: ListsState, id: string, q: Parameters<typeof wanted>[0]): Schemas["EntryViewPage"] {
  const def = feedOf(s, id);
  const state = s.feed(id);
  const ignoring = s.bundlesOf(id).some((b) => b.purpose === "ignore");
  const want = wanted(q, ignoring);
  if (q.rule_type === "suricata") return signatures(def, state, want);
  const accepted = state.runs.filter((r) => r.status === "accepted");
  const last = accepted[0]?.confirmed_at ?? iso(s.core.now());
  // Most entries are as old as the feed, and some came with a later update.
  const firstOf = (line: number) => {
    if (state.gained?.includes(line)) return accepted[0];
    return line % 9 ? accepted.at(-1) : accepted[line % Math.max(1, accepted.length)];
  };
  const items: Schemas["EntryView"][] = [];
  for (const r of state.content.rows(want.after, want.text, want.type, keepsRule(def))) {
    const view = entryView(def, r, { first: firstOf(r.line), last, ignoring });
    const before = items.at(-1);
    // A line of a hosts file can hold several names.
    items.push(before?.line_no === r.line ? { ...view, id: before.id + 1 } : view);
    if (items.length > want.limit) return pageOfEntries(items, want.limit);
  }
  return pageOfEntries([...items, ...leftEntries(def, state, want)], want.limit);
}

function uses(s: ListsState, id: string): Schemas["FeedUses"] {
  feedOf(s, id);
  const { config } = s.core;
  const held = s.bundlesOf(id).filter((b) => b.id !== undefined);
  const acting = new Set(held.filter((b) => ["block", "allow"].includes(b.purpose ?? "block")).map((b) => b.id ?? ""));
  const naming = new Set(s.bundlesOf(id, "dns").map((b) => b.id ?? ""));
  const within = (set: ReadonlySet<string>, ids: readonly string[] | undefined) => sorted(new Set(ids ?? [])).filter((b) => set.has(b));
  const profiles = config.profiles.list();
  const by = (list: (p: (typeof profiles)[number]) => string[] | undefined) =>
    profiles.map((p) => ({ profile: p.id ?? "", bundles: within(acting, list(p)) })).filter((u) => u.bundles.length > 0);
  const sent = new Map<string, Schemas["ProviderUse"]>();
  const kept = new Map<string, Schemas["ProviderUse"]>();
  const add = (into: typeof sent, provider: string, profile: string, bundles: string[]) => {
    if (bundles.length === 0) return;
    const use = into.get(provider) ?? { provider, profiles: [], bundles: [] };
    into.set(provider, { provider, profiles: [...use.profiles, profile], bundles: sorted(new Set([...use.bundles, ...bundles])) });
  };
  for (const p of profiles) {
    for (const a of p.lookup_providers ?? []) {
      const scope = config["lookup-providers"].get(a.provider)?.scope;
      add(sent, a.provider ?? "", p.id ?? "", within(naming, [...(scope?.include_bundles ?? []), ...(a.include_bundles ?? [])]));
      add(kept, a.provider ?? "", p.id ?? "", within(naming, [...(scope?.exclude_bundles ?? []), ...(a.exclude_bundles ?? [])]));
    }
  }
  const out = {
    blocks: by((p) => p.block), trials: by((p) => p.trial_bundles), allows: by((p) => p.allow), sent_to: [...sent.values()], kept_from: [...kept.values()],
    ignored_in: held.filter((b) => b.purpose === "ignore").flatMap((b) => ignoringBundles(b.id ?? "", config.bundles.list()).map((x) => x.id ?? "")),
  };
  const named = new Set([...out.blocks, ...out.trials, ...out.allows, ...out.sent_to, ...out.kept_from].flatMap((u) => u.bundles));
  return { ...out, other_bundles: held.map((b) => b.id ?? "").filter((b) => !named.has(b)) };
}

const superseded = (run: number) => new Refusal(409, "superseded", `run ${run} no longer waits: a newer update took its place`);

/** An admin's decision ends the wait. An accept applies exactly the download that was looked at. */
function decidePending(s: ListsState, id: string, run: number, how: "accepted" | "discarded", blob?: string): RunRow {
  const def = feedOf(s, id);
  const state = s.feed(id);
  const row = found(state.runs.find((r) => r.id === run), "run");
  if (state.pending?.row.id !== run) throw superseded(run);
  if (how === "accepted" && blob !== row.blob) throw new Refusal(409, "superseded", `run ${run} holds other content than the update reviewed`, { details: { run, newer: null } });
  if (how === "accepted" && row.status !== "held") throw new Refusal(422, "not_overridable", `run ${run} was rejected by the ${row.gate} gate, which judges the content itself; only a held update can be accepted`);
  const now = s.core.now();
  const { source } = state.pending;
  delete state.pending;
  let applied = run;
  if (how === "accepted") {
    state.content = new Content(def, source);
    state.changedAt = now;
    const made = s.run(id, { kind: "download", at: now, total: s.totals(def), added: totalsOf(row.added), removed: totalsOf(row.removed), content: state.content, blob: row.blob ?? undefined, more: { source_run: run, downloaded_at: row.downloaded_at } });
    applied = made.id;
    state.runs.unshift(made);
  }
  row.resolution = { how, by: "admin", run: applied, at: iso(now) };
  if (how === "discarded") row.status = "rejected";
  const latest = state.runs[0] ?? row;
  if (how === "accepted") s.changed(id, latest);
  else s.tell(id, row);
  return how === "accepted" ? latest : row;
}
const totalsOf = (t: Schemas["TypeCounts"]) => ({ dns: t.dns ?? 0, ip: t.ip ?? 0, browser: t.browser ?? 0 });

/** Reads the feed's file again, with the changes approved. */
function replay(s: ListsState, id: string, approve: number | null | undefined): Schemas["ParserStatus"] {
  const def = feedOf(s, id);
  const state = s.feed(id);
  const { parser } = state;
  if (!parser || (parser.state !== "held" && parser.state !== "rejected")) throw new Refusal(409, "conflict", "no change of how the feed is read waits");
  if (parser.state === "held" && approve !== parser.replay?.id) throw new Refusal(409, "superseded", "the changes are others by now; look at them again");
  state.parser = { ...parser, state: "running", replay: null };
  s.core.areas.alerts.clear(`feed_parser_replay:${id}`);
  s.core.after(2_000, () => {
    delete state.parser;
    const row = s.run(id, { kind: "replay", at: s.core.now(), total: s.totals(def), content: state.content, more: { replayed_at: iso(s.core.now()), added: parser.replay?.added ?? {}, removed: parser.replay?.removed ?? {} } });
    state.runs.unshift(row);
    s.changed(id, row);
  });
  return state.parser;
}

function summaries(s: ListsState, id: string, q: { from?: string; to?: string }): Schemas["FeedDailySummary"][] {
  const def = feedOf(s, id);
  const { runs, content } = s.feed(id);
  const day = (t: string | null | undefined) => (t ?? "").slice(0, 10);
  const from = q.from ?? day(iso(s.core.now() - 30 * DAY));
  const to = q.to ?? day(iso(s.core.now()));
  const size = (t: Schemas["TypeCounts"]) => (t.dns ?? 0) + (t.ip ?? 0) + (t.browser ?? 0);
  return [...new Set(runs.map((r) => day(r.downloaded_at)))].filter((d) => d >= from && d <= to).map((d) => {
    const own = runs.filter((r) => day(r.downloaded_at) === d);
    const applied = own.filter((r) => r.status === "accepted");
    const sum = (of: (r: RunRow) => number, rows = own) => rows.reduce((n, r) => n + of(r), 0);
    return {
      feed_id: id, day: d, updated_at: own[0]?.updated_at ?? iso(s.core.now()), active_signatures: content.signatures, active_total: size(applied[0]?.total ?? s.totals(def)),
      added: sum((r) => size(r.added), applied), removed: sum((r) => size(r.removed), applied), applied_runs: applied.length,
      held_runs: own.filter((r) => r.status === "held").length, rejected_runs: own.filter((r) => r.status === "rejected").length, parse_errors: sum((r) => r.parse?.errors ?? 0),
    };
  }).sort((a, b) => b.day.localeCompare(a.day));
}

function runDetail(s: ListsState, id: string, run: string): Schemas["RunDetail"] {
  feedOf(s, id);
  const row = found(s.feed(id).runs.find((r) => String(r.id) === run), "run");
  const drops = Object.entries(row.policy_dropped).flatMap(([option, n]) => Array.from({ length: Math.min(n, 5) }, (_, i) => ({ option, n: i + 1 })));
  const raw = (option: string, n: number) => (option === "redirects" ? `||redirected-${n}.example^$dnsrewrite=192.0.2.${n}` : `||limited-${n}.example^$client=192.0.2.${n}`);
  return { run: row, policy_drops: drops.map(({ option, n }, i) => ({ id: row.id * 100 + i, option, raw: raw(option, n), status: "dropped", first_run: row.id, last_seen_run: row.id })) };
}

function runs(s: ListsState, id: string, q: { from?: string; to?: string; cursor?: string; limit?: string }, now: number) {
  feedOf(s, id);
  const range = q.from ? rangeOf(q, now, s.core.startedAt - 60 * DAY) : undefined;
  const rows = s.feed(id).runs.filter((r) => !range || (Date.parse(r.downloaded_at ?? "") >= range.from && Date.parse(r.downloaded_at ?? "") < range.to));
  return { ...pageOf(rows, q, (r) => r.id), range: range ? rangeUsed(range) : null };
}

const reads = (def: FeedDef | undefined) => JSON.stringify([def?.format, def?.format_options]);

/** A saved feed is read again if its settings read its list differently. */
function savedFeed(core: Core, next: FeedDef, before: FeedDef | undefined): string[] {
  const s = stateOf(core);
  const id = next.id ?? "";
  const state = s.feed(id);
  s.changes += 1;
  if (before && reads(next) !== reads(before)) {
    state.content = new Content(next, state.content.source);
    const row = s.run(id, { kind: "reingest", at: core.now(), total: s.totals(next), content: state.content });
    state.runs.unshift(row);
    s.tell(id, row);
  }
  const quiet = before && JSON.stringify({ ...before, name: "" }) === JSON.stringify({ ...next, name: "" });
  return quiet ? [] : s.bundlesOf(id).map((b) => b.id ?? "");
}

function checkFeed(_: Core, next: FeedDef, before: FeedDef | undefined): FeedDef {
  if (before?.picket) throw new Refusal(422, "invalid", `"${before.name}" is Picket's own list, which its releases keep up to date. Switch its rules off one by one, or the list in its bundle`);
  if (!before && next.provider) throw new Refusal(422, "invalid", "a provider feed is added by its provider's files: add the file to the provider's files");
  return { ...next, provider: before?.provider ?? null, file: before?.file ?? null };
}

/** A deleted feed leaves its bundles, and its file is not found again. Returns the bundles to build again. */
export function dropFeed(s: ListsState, gone: FeedDef): string[] {
  const id = gone.id ?? "";
  const { config, areas } = s.core;
  const held = s.bundlesOf(id);
  for (const b of held) config.bundles.save({ ...b, feeds: (b.feeds ?? []).filter((m) => m.feed !== id) });
  const provider = config["feed-providers"].get(gone.provider);
  const { file } = gone;
  if (provider?.id && file && !provider.exclude?.some((x) => glob(x, file))) s.edit("feed-providers", provider.id, { exclude: [...(provider.exclude ?? []), literal(file)] });
  config.feeds.remove(id);
  s.feeds.delete(id);
  s.changes += 1;
  // Other alerts about it end as their cause does.
  for (const kind of ["feed_stale", "feed_parser_replay"]) areas.alerts.clear(`${kind}:${id}`);
  return held.map((b) => b.id ?? "");
}

const entity = entityRoutes("feeds", { check: checkFeed, saved: savedFeed, deleted: (core, gone) => dropFeed(stateOf(core), gone) });

export const feedRoutes = {
  ...entity,
  "PUT /feeds/{id}": (core, call) => {
    const s = stateOf(core);
    acceptedSubdomains(s, { feed: { ...call.body, id: call.path.id } }, call.query.accept_subdomains);
    return entity["PUT /feeds/{id}"](core, call);
  },
  "GET /feeds/{id}/resolved": (core, { path }) => found(core.config.feeds.view(path.id), "feed"),
  "POST /feed-drafts/resolve": (core, { body }) => core.config.feeds.draft({ ...body }),
  "GET /feed-status": (core, { query }) => {
    const s = stateOf(core);
    const page = pageOf(core.config.feeds.list(), query, (f) => f.id ?? "");
    return { ...page, items: page.items.map(allStatuses(s)) };
  },
  "GET /feeds/{id}/status": (core, { path }) => statusOf(stateOf(core), feedOf(stateOf(core), path.id)),
  "GET /feeds/{id}/uses": (core, { path }) => uses(stateOf(core), path.id),
  "GET /feeds/{id}/runs": (core, { path, query, now }) => runs(stateOf(core), path.id, query, now),
  "GET /feeds/{id}/runs/{run}": (core, { path }) => runDetail(stateOf(core), path.id, path.run),
  "POST /feeds/{id}/runs/{run}/accept": (core, { path, body }) => {
    const row = decidePending(stateOf(core), path.id, Number(path.run), "accepted", body.blob);
    return { run: Number(path.run), state: "accepted", accepted_as: row.id, gate: null, reason: null, resolution: { how: "accepted", by: "admin", run: row.id, at: iso(core.now()) } };
  },
  "POST /feeds/{id}/runs/{run}/discard": (core, { path }) => decidePending(stateOf(core), path.id, Number(path.run), "discarded"),
  "POST /feeds/{id}/parser-replay": (core, { path, body }) => replay(stateOf(core), path.id, body.approve),
  "GET /feeds/{id}/summaries": (core, { path, query }) => summaries(stateOf(core), path.id, query),
  "GET /feeds/{id}/entries": (core, { path, query }) => entries(stateOf(core), path.id, query),
  "GET /feeds/{id}/export-size": (core, { path }) => exportSize(stateOf(core), path.id),
  "GET /feeds/{id}/export": (core, { path, query }) => exportFeed(stateOf(core), path.id, query.as),
  "GET /feeds/{id}/file": (core, { path }) => fileOf(stateOf(core), path.id),
  "PUT /feeds/{id}/file": (core, { path, query, body }) => saveFile(stateOf(core), path.id, body, query),
  "POST /feeds/{id}/file/lines": (core, { path, query, body }) => appendLines(stateOf(core), path.id, body.lines, query),
  "POST /feeds/import": (core, { query, body }) => {
    const done = importNew(stateOf(core), body, query);
    core.rollout.publish();
    return done;
  },
  "POST /feeds/{id}/import": (core, { path, query, body }) => importInto(stateOf(core), path.id, body, query),
  "GET /feeds/{id}/picket-rules": (core, { path }) => picketRules(stateOf(core), path.id),
  "PUT /feeds/{id}/picket-rules/{rule}": (core, { path, body }) => switchPicketRule(stateOf(core), path.id, path.rule, body.on),
  "GET /feed-formats": () => formats(),
} satisfies Partial<Routes>;
