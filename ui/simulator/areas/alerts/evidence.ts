// The queries that an alert keeps copies of. They outlive the query log: a copy is taken when the query is logged, and
// stays until the alert goes.
import type { Alert } from "../../../src/api/types";
import type { Core } from "../../core";
import { pageOf } from "../../paging";
import { FileAnswer, found, type Call, type Schemas } from "../../routes";
import { DAY, iso } from "../../time";
import type { Query } from "../traffic/queries";
import { answerOf } from "../traffic/detail";
import { checkView, idOf, recordOf } from "../traffic/record";

type Rule = Schemas["EvidenceRule"];
type Counts = Schemas["EvidenceView"]["counts"];

const KEPT_BY_DEFAULT = 1000;

const textAt = (alert: Alert, field: string): string | undefined => {
  const value: unknown = alert.details && typeof alert.details === "object" ? Reflect.get(alert.details, field) : undefined;
  return typeof value === "string" ? value : undefined;
};

/** Which queries an alert copies; null for one that keeps none. */
function ruleOf(alert: Alert): Rule | null {
  const kinds: Record<string, string[] | undefined> = { dnssec_bogus: ["allow"], upstream_disagrees: ["allow"], category_answered: ["allow"], category_blocked: ["block"] };
  const decisions = kinds[alert.kind];
  const domain = textAt(alert, "domain") ?? textAt(alert, "zone");
  // Its queries were of a profile that doesn't log them.
  if (!decisions || !domain || (alert.details as { evidence_retained?: unknown }).evidence_retained === false) return null;
  const device = textAt(alert, "device");
  return { domain, decisions, ...(device ? { device } : {}) };
}

const follows = ({ domain, device, decisions }: Rule) => (q: Query) =>
  (q.name === domain || q.name.endsWith(`.${domain}`)) && (!device || q.device?.mac === device) && (!decisions || decisions.includes(q.decision));

interface Kept {
  /** In the order Core stored them. */
  queries: Query[];
  until: number;
}

export class Evidence {
  readonly #core: Core;
  readonly #kept = new Map<number, Kept>();

  constructor(core: Core) {
    this.#core = core;
  }

  forget(alert: number) {
    this.#kept.delete(alert);
  }

  /** Every query that the alert has met, with those logged since the last look. */
  #all(alert: Alert): Query[] {
    const rule = ruleOf(alert);
    if (!rule) return [];
    const answered = Date.parse(textAt(alert, "answered_at") ?? alert.first_seen);
    const kept = this.#kept.get(alert.id) ?? { queries: [], until: Math.min(answered, Date.parse(alert.first_seen) - DAY) };
    const to = alert.state === "resolved" && alert.resolved_at ? Date.parse(alert.resolved_at) : this.#core.now();
    if (to > kept.until) {
      kept.queries.push(...this.#core.areas.traffic.log.between(kept.until, to).filter((q) => q.logged).filter(follows(rule)));
      kept.until = to;
      this.#kept.set(alert.id, kept);
    }
    return kept.queries;
  }

  /** The copies with their numbers, newest stored first: the first and the last, where there are more than an alert may keep. */
  copies(alert: Alert): { row: number; q: Query }[] {
    const all = this.#all(alert).map((q, row) => ({ row, q }));
    const most = this.#core.settings.alerts?.evidence_per_alert ?? KEPT_BY_DEFAULT;
    const first = Math.floor(most / 2);
    return (all.length <= most ? all : [...all.slice(0, first), ...all.slice(first - most)]).reverse();
  }

  counts(alert: Alert): Counts {
    const counts: Counts = {};
    const count = (by: string, key: string) => {
      const of = (counts[by] ??= {});
      of[key] = (of[key] ?? 0) + 1;
    };
    for (const q of this.#all(alert)) {
      count("client", q.device?.mac ?? q.address);
      count("name", q.name);
    }
    return counts;
  }
}

function copyOf(core: Core, q: Query): Schemas["EvidenceRecord"] {
  const answer = answerOf(q);
  return {
    ...recordOf(core, q), device_id: q.device?.id ?? null, response: answer?.wire ?? null, response_decoded: answer?.decoded ?? null,
    lookups: q.checks.filter((c) => c.waited).map((c) => {
      const { verdict, ms, source, ...view } = checkView(c);
      return { ...view, verdict: verdict ?? "unknown", ms: ms ?? 0, cached: source === "cache", gen: core.areas.dns.lookups.generationOf(c.provider) };
    }),
  };
}

const answersOf = (queries: readonly Query[], validated: boolean): Schemas["EvidenceAnswer"][] => {
  const answers = new Map(queries.flatMap((q) => {
    const a = answerOf(q);
    return a ? [[a.id, { answer_id: a.id, source: "log", wire: a.wire, records: a.records, decoded: a.decoded ?? null }] as const] : [];
  }));
  const [first] = answers.values();
  // What the validator got for the same question.
  return [...answers.values(), ...(validated && first ? [{ ...first, source: "validator" }] : [])];
};

/** The answer that Core read otherwise than the gateway. */
function examplesOf(core: Core, alert: Alert): Schemas["WireExample"][] {
  if (alert.kind !== "wire_mismatch") return [];
  const q = core.areas.traffic.query(textAt(alert, "record") ?? "");
  if (!q) return [];
  const record = recordOf(core, q);
  const answer = answerOf(q);
  return [{
    kind: "answers", at: alert.first_seen, record: { ...record, answers: ["203.0.113.99"] }, wire: answer?.wire ?? null,
    decoded: { decoded: { addrs: record.answers, chain: record.cname, hints: [], qname: q.name, qtype: q.type === "A" ? 1 : 28, targets: [] } },
  }];
}

const alertOf = (core: Core, id: string) => found(core.areas.alerts.all().find((a) => String(a.id) === id), "alert");

export function evidence(core: Core, { path, query }: Call<"GET /alerts/{id}/evidence">): Schemas["EvidenceView"] {
  const alert = alertOf(core, path.id);
  const { evidence: kept } = core.areas.alerts;
  const copies = kept.copies(alert);
  const page = pageOf(copies, query, (c) => c.row);
  const shown = page.items.map((c) => c.q);
  return {
    items: shown.map((q) => copyOf(core, q)), next_cursor: page.next_cursor, total: copies.length, answers: answersOf(shown, alert.kind === "dnssec_bogus"),
    counts: query.cursor ? {} : kept.counts(alert), examples: examplesOf(core, alert), incomplete: false, rule: ruleOf(alert),
  };
}

export function evidenceCopy(core: Core, { path }: Call<"GET /alerts/{id}/evidence/{record}">): Schemas["EvidenceCopy"] {
  const { q } = found(core.areas.alerts.evidence.copies(alertOf(core, path.id)).find((c) => idOf(c.q) === path.record), "evidence copy");
  return { item: copyOf(core, q), answers: answersOf([q], false) };
}

export function exportEvidence(core: Core, { path, now }: Call<"GET /alerts/{id}/evidence/export">): FileAnswer {
  const alert = alertOf(core, path.id);
  const { alerts } = core.areas;
  const copies = alerts.evidence.copies(alert).map((c) => c.q);
  const body: Schemas["AlertEvidenceExport"] = {
    exported_at: iso(now),
    alert: alerts.detail(alert),
    evidence: {
      items: copies.map((q) => copyOf(core, q)), total: copies.length, answers: answersOf(copies, alert.kind === "dnssec_bogus"), counts: alerts.evidence.counts(alert),
      examples: examplesOf(core, alert), incomplete: false, rule: ruleOf(alert),
    },
  };
  return new FileAnswer(JSON.stringify(body, null, 2), "application/json", `picket-alert-${alert.id}.json`);
}
