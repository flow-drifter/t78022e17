// Core's DNSSEC check of the answers that devices got: each name and type once a day, soon after it was answered.
import type { Core } from "../../core";
import { seedOf } from "../../ids";
import { pageOf } from "../../paging";
import type { Call, Schemas } from "../../routes";
import { DAY, iso, rangeOf, rangeUsed, SECOND } from "../../time";
import { BOGUS } from "../../world";
import type { Query } from "../traffic/queries";
import { answerIdOf } from "../traffic/record";

type Result = Schemas["DnssecResult"];

const CHECKED_AFTER = 90 * SECOND;
/** Room for the results of a day in their numbers, which grow with time. */
const PER_DAY = 1000;
const FIRST_DAY = Date.parse("2026-11-01T00:00:00Z") / DAY;

const PLAIN = { zone: null, ede: null, ede_text: null, proof: null };
const EXPIRED = { zone: BOGUS.zone, ede: 7, ede_text: "Signature Expired", proof: "the A records' signature expired" };

function outcomeOf(name: string): Pick<Result, "outcome" | "zone" | "ede" | "ede_text" | "proof"> {
  if (name === BOGUS.name) return { outcome: "bogus", ...EXPIRED };
  const kind = seedOf(`dnssec:${name}`) % 10;
  if (kind === 0) return { outcome: "indeterminate", ...PLAIN, proof: "The zone's name servers did not answer the DNSKEY query." };
  return { outcome: kind < 5 ? "secure" : "insecure", ...PLAIN };
}

export class DnssecAudit {
  readonly #core: Core;
  /** Newest first. */
  #results: Result[] = [];
  #until = 0;
  readonly #checked = new Set<string>();
  readonly #numbers = new Map<number, number>();

  constructor(core: Core) {
    this.#core = core;
  }

  results(): Result[] {
    const core = this.#core;
    const due = core.now() - CHECKED_AFTER;
    if (due > this.#until) {
      const added = core.areas.traffic.log.between(this.#until, due).flatMap((q) => this.#check(q) ?? []);
      this.#results = [...added.toReversed(), ...this.#results];
      this.#until = due;
    }
    const kept = iso(core.areas.traffic.log.keptFrom());
    return this.#results.filter((r) => r.at >= kept);
  }

  #check(q: Query): Result | undefined {
    const day = Math.floor(q.at / DAY);
    const key = `${day}:${q.name}:${q.type}`;
    if (!q.logged || q.decision !== "allow" || q.fetched !== q.at || this.#checked.has(key)) return undefined;
    this.#checked.add(key);
    const n = (this.#numbers.get(day) ?? 0) + 1;
    this.#numbers.set(day, n);
    return {
      id: (day - FIRST_DAY) * PER_DAY + n, name: q.name, qtype: q.type, kind: "answer", ...outcomeOf(q.name),
      answer_id: answerIdOf(q), received_at: iso(q.fetched), at: iso(q.at + CHECKED_AFTER), group: this.#core.settings.dnssec?.group ?? null,
      edges: [q.edge], clients: [q.device?.mac ?? q.address], groups: q.answerer ? [q.answerer.group] : [],
    };
  }
}

export function dnssecResults(core: Core, { query, now }: Call<"GET /dnssec/results">): Schemas["DnssecResultPage"] {
  const range = query.from ? rangeOf(query, now, core.logsFrom()) : undefined;
  const name = query.name?.toLowerCase().replace(/\.$/, "");
  const found = core.areas.alerts.dnssecResults().filter((r) =>
    (!query.outcome || r.outcome === query.outcome) && (!name || r.name === name) && (!query.qtype || r.qtype === query.qtype) &&
    (!query.answer_id || r.answer_id === query.answer_id) && (!range || (Date.parse(r.at) >= range.from && Date.parse(r.at) < range.to)));
  // The cursor is the last result's number as it is.
  const { cursor, limit } = query;
  const before = cursor === undefined ? found : found.filter((r) => r.id < Number(cursor));
  const { items } = pageOf(before, { limit }, (r) => r.id);
  return { items, next_cursor: items.length < before.length ? String(items.at(-1)?.id) : null, range: range ? rangeUsed(range) : null };
}
