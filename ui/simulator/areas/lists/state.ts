// What Core keeps of feeds, their providers and bundles beside the configuration.
import type { FeedDef } from "../../../src/api/types";
import type { Entities } from "../../collection";
import type { Core } from "../../core";
import { hash } from "../../ids";
import type { Schemas } from "../../routes";
import { iso } from "../../time";
import { Content, type Source } from "./content";
import type { Rule, RuleType, Totals } from "./rules";

export type RunRow = Schemas["RunRow"];

export interface Pending {
  row: RunRow;
  source: Source;
}

export interface FeedState {
  /** What it holds now. */
  content: Content;
  /** Newest first. */
  runs: RunRow[];
  /** A manual feed's file as it was last saved. */
  file?: { text: string; savedAt: number; version: string };
  changedAt: number | null;
  /** An update that waits for a decision, or that was refused. */
  pending?: Pending;
  /** When a check found its file; a feed that a person made has none. */
  foundAt?: number;
  /** Somebody decided to keep it outside bundles. */
  kept?: boolean;
  /** It was decided on before, and waits again. */
  reopened?: boolean;
  /** Its own file fails, while its provider's checks work. */
  fault?: { since: number; error: string };
  parser?: Schemas["ParserStatus"];
  retryAt?: number;
  /** Saved, and not read yet. */
  busy?: boolean;
  /** Files that the list includes and Picket doesn't fetch. */
  includes?: string[];
  pausedUntil?: number;
  /** The lines that came with its newest update. */
  gained?: number[];
  /** Entries that left the source and stay for a time. */
  dropped?: { raw: string; at: number }[];
}

export interface Build {
  head: string | null;
  builtAt: number | null;
  attempt: number;
  runs: Record<string, number>;
  /** Newest first. */
  versions: Schemas["VersionView"][];
  stats: Record<string, unknown>;
  failed?: { at: number; error: string };
  /** The pattern rules that don't fit its budget. */
  patterns?: Schemas["PatternNotice"];
  dryRun?: Schemas["DryRun"];
  earlierParser?: string[];
}

export interface ListedFile {
  file: string;
  /** What a probe finds; null for what isn't a list, and "error" for one that can't be read. */
  holds: Schemas["FeedFormat"] | "ambiguous" | "error" | null;
}

export interface ProviderState {
  files: ListedFile[];
  /** False where the source lists only what the patterns select. */
  whole: boolean;
  incomplete?: boolean;
  /** Counts the changes of its source. */
  source: number;
  /** When it was added. */
  since: number;
  /** Checks that the schedule didn't start. */
  extra: { at: number; cause: string; ok: boolean; error: string | null }[];
  checking: boolean;
  /** Its source is down since then. */
  failing?: { since: number; error: string; refusal?: Schemas["ArchiveRefusal"] };
  /** Earlier times its source was down. */
  outages: { from: number; to: number; error: string }[];
  probes: Map<string, Schemas["FileFormatProbe"]>;
  backup?: Schemas["BackupInUse"];
  pausedUntil?: number;
  /** Since when nothing asks it, as its plugin is missing or it is switched off. */
  stoppedAt?: number;
  /** What its preset still has to put into a bundle. */
  waiting?: Schemas["Pending"];
}

/** The area's state, for its routes. */
export const stateOf = (core: Core): ListsState => core.areas.lists.state;

const NONE: Totals = { dns: 0, ip: 0, browser: 0 };

/** Whether a feed keeps the rules of a type: a downloaded one drops browser rules unless it is told otherwise. */
export const keeps = (def: FeedDef, type: RuleType) => def.modes?.[type]?.mode !== "drop";
export const keepsRule = (def: FeedDef) => (r: Rule) =>
  keeps(def, r.type) &&
  !(r.effect === "rewrite" && def.rule_policy?.redirects === "drop") &&
  !(r.conditional && def.rule_policy?.client_rules === "drop");

export const versionOf = (text: string) => hash(text).slice(0, 16);

interface RunOptions {
  kind: Schemas["RunKind"];
  at: number;
  total: Totals;
  added?: Totals;
  removed?: Totals;
  content?: Content;
  blob?: string;
  status?: Schemas["RunStatus"];
  more?: Partial<RunRow>;
}

export class ListsState {
  readonly core: Core;
  readonly feeds = new Map<string, FeedState>();
  readonly builds = new Map<string, Build>();
  readonly providers = new Map<string, ProviderState>();
  /** Rules of Picket's own lists that are off. */
  readonly picketOff = new Map<string, Schemas["PicketRuleOff"]>();
  /** The pairs of a reference and a block bundle that are too large to compare. */
  readonly tooLarge = new Set<string>();
  /** Counts what changes the rules, so that what was worked out from them is worked out again. */
  changes = 0;
  #run = 0;

  constructor(core: Core) {
    this.core = core;
  }

  /** Changes some fields of what was saved for a feed or a provider; the others stay as they are. */
  edit<K extends "feeds" | "feed-providers">(kind: K, id: string, change: Partial<Entities[K]>): Entities[K] {
    return this.core.config[kind].save({ ...this.core.config[kind].intent(id), ...change, id });
  }

  def(id: string): FeedDef | undefined {
    return this.core.config.feeds.get(id);
  }

  feed(id: string): FeedState {
    const known = this.feeds.get(id);
    if (known) return known;
    const made: FeedState = { content: new Content(this.def(id) ?? {}, { text: "" }), runs: [], changedAt: null };
    this.feeds.set(id, made);
    return made;
  }

  /** What a feed holds by type, without what it drops. */
  totals(def: FeedDef, content = this.feed(def.id ?? "").content): Totals {
    const all = content.totals;
    const left = { ...NONE };
    for (const type of ["dns", "ip", "browser"] as const) if (keeps(def, type)) left[type] = all[type];
    return left;
  }

  /** The run whose entries a feed has now. */
  inUse(feed: string): RunRow | undefined {
    return this.feed(feed).runs.find((r) => r.status === "accepted" || r.status === null);
  }

  /** Why a provider's module can't run: its plugin is missing or switched off. */
  waitsFor(module: string | undefined): string | null {
    const plugin = this.core.areas.system.plugins().find((p) => p.module === module);
    return plugin?.waiting ?? null;
  }

  run(feed: string, { kind, at, total, added = NONE, removed = NONE, content, blob, status = "accepted", more }: RunOptions): RunRow {
    const id = ++this.#run;
    const hashed = blob ?? hash(`run:${feed}:${id}`);
    const time = iso(at);
    const lines = content?.parsed.lines ?? total.dns + total.ip + total.browser + 12;
    const errors = content?.parsed.errors ?? [];
    const kept = total.dns + total.ip + total.browser;
    return {
      id, feed_id: feed, kind, status, blob: hashed, version: hashed.slice(0, 16), added, removed, total,
      downloaded_at: time, updated_at: time, confirmed_at: status === "accepted" ? time : null,
      error: null, gate: null, source_run: null, policy_dropped: {}, parser_version: 3,
      parse: {
        lines, rule_lines: kept + errors.length, kept, entries: total, errors: errors.length, error_samples: errors.slice(0, 5), warnings: {},
        ...(content?.parsed.mispType ? { misp_type: content.parsed.mispType } : {}),
      },
      ...(content && content.signatures > 0 ? { sig_total: content.signatures, sig_added: 0, sig_removed: 0 } : {}),
      ...more,
    };
  }

  /** The bundles that hold a feed, and take one of its rule types if `type` is given. */
  bundlesOf(feed: string, type?: RuleType) {
    return this.core.config.bundles.list().filter((b) =>
      (b.feeds ?? []).some((m) => m.feed === feed && (type === undefined || (m.rule_types ?? [type]).includes(type))));
  }

  /** The feed's rules changed: its bundles are built again, and the page reads its runs again. */
  changed(feed: string, run: RunRow) {
    this.changes += 1;
    this.tell(feed, run);
    this.core.rollout.publish(this.bundlesOf(feed).map((b) => b.id ?? ""));
  }

  tell(feed: string, run?: RunRow) {
    const runs = run ? [{
      feed, run: run.id, kind: run.kind ?? "download", status: run.status ?? "accepted", gate: run.gate ?? null,
      source_run: run.source_run ?? null, version: run.version ?? null, saved_at: run.updated_at ?? null,
    }] : [];
    this.core.emit({ type: "feed_run", data: { runs, runs_truncated: false, stored: runs.length } });
  }
}
