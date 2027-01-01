// One query's page: the record, the time each step took, the lookups, the answer, the rules and the device.
import type { LogDetail } from "../../../src/api/types";
import type { Core } from "../../core";
import { hash, random } from "../../ids";
import type { Schemas } from "../../routes";
import { iso, MINUTE } from "../../time";
import type { Listed } from "../../world";
import { allowEligibility } from "../alerts/eligibility";
import type { Query } from "./queries";
import { answerRecords, answerIdOf, checkView, hasTrace, isCached, rcodeOf, recordOf, totalUs, ttlLeft } from "./record";
import { message } from "./wire";

type Span = Schemas["TraceSpan"];
/** One step: it starts where the last one ended, and the next starts beside it if it isn't waited for. */
type Step = Omit<Span, "id" | "start_us"> & { beside?: boolean };
const step = (operation: string, duration_us: number, outcome: string, more: Partial<Step> = {}): Step => ({ operation, duration_us, outcome, ...more });

/** The queue a background check waits in, and where its time starts. */
const QUEUE_US = 900;

const checkStep = (c: Query["checks"][number]): Step =>
  step("provider", c.cached ? 2 : c.ms * 1000, c.verdict, { source: c.provider, role: "blocking", cached: c.cached, fail_mode: "open" });

function answerSteps(q: Query, first: number): Step[] {
  const { answerer } = q;
  if (!answerer) return [];
  const cached = isCached(q);
  const steps = [step("answer_cache", 3, cacheOutcome(q, cached), { source: answerer.group })];
  if (!cached) {
    const outcome = q.failed === "timeout" ? "timeout" : "answer";
    const parent = first + steps.length;
    steps.push(
      step("resolution", q.ms * 1000, outcome, { source: answerer.group, beside: true }),
      step("upstream_attempt", q.ms * 1000, outcome, { parent, source: answerer.upstream, role: "primary" }),
    );
  }
  if (q.fetched !== undefined) steps.push(step("response_checks", 5, q.rare === "cold" ? "unchecked" : "pass"), step("firewall", 4, q.rare === "firewall" ? "timeout" : "allowed"));
  return steps;
}

function cacheOutcome(q: Query, cached: boolean) {
  if (q.rare === "stale") return "stale";
  return cached ? "fresh" : "miss";
}

function filterOutcome(q: Query) {
  if (q.rule?.does === "block") return "block";
  if (q.decision === "rewrite") return "rewrite";
  return q.rule || q.allow ? "allow" : "pass";
}

function traceOf(core: Core, q: Query): Schemas["RequestTrace"] {
  const steps = [step("admission", 4, q.decision === "refused" ? "refused" : "admitted")];
  if (q.decision !== "refused") {
    const checks = q.checks.filter((c) => c.waited).map(checkStep);
    steps.push(step("query_filter", q.filterUs, filterOutcome(q)), ...checks, ...answerSteps(q, steps.length + 1 + checks.length));
  }
  let at = 0;
  const spans = [...steps, step("reply", 4, "ready")].map(({ beside, ...s }, id): Span => {
    const start_us = at;
    if (!beside) at += s.duration_us;
    return { id, start_us, ...s };
  });
  const sent = totalUs(q);
  return {
    spans,
    // Core cuts the traces of queries with very many steps.
    truncated: core.sample === "full" && q.seq % 97 === 0,
    delivery: { start_us: sent, end_us: sent + 40, outcome: q.listener === "doh" ? "http_handoff" : "sent" },
  };
}

function backgroundOf(q: Query): Schemas["AsyncWaterfall"] | null {
  const queued = totalUs(q);
  const spans = q.checks.filter((c) => !c.waited).map((c): Schemas["AsyncLookup"] => ({
    provider: c.provider, outcome: c.verdict, prior_failures: 0, shared: false, queued_us: queued,
    start_us: c.cached ? queued : queued + QUEUE_US, end_us: c.cached ? queued + 2 : queued + QUEUE_US + c.ms * 1000,
  }));
  return spans.length > 0 ? { spans, truncated: false } : null;
}

const SIGNATURE_EXPIRED = [{ code: 7, name: "Signature Expired", text: "the signature of expired.dnssec.example has expired" }];

/** What the upstream gave, if Core holds it. */
export function answerOf(q: Query): Schemas["AnswerView"] | null {
  const id = answerIdOf(q);
  if (id === null || q.fetched === undefined || q.rare === "missing") return null;
  // Also for an answer the gateway didn't pass on.
  const records = answerRecords({ ...q, decision: "allow" }, ttlLeft({ ...q, at: q.fetched }));
  const own = q.rule?.answer ? records.slice(1) : records;
  const { wire, records: text, decoded } = message(q.rule?.answer ?? q.name, q.type, "NOERROR", own, { id: 0x1234 });
  return { id, received_at: iso(q.fetched), age_s: Math.floor((q.at - q.fetched) / 1000), wire, records: text, decoded, errors: [], blocked: false };
}

function replyOf(q: Query): Schemas["Reply"] {
  const rcode = rcodeOf(q);
  const tc = q.rare === "cut";
  const incomplete = q.rare === "missing";
  const records = tc ? [] : answerRecords(q, ttlLeft(q));
  const reply = message(q.name, q.type, rcode, records, { tc });
  if (incomplete) return { source: "preview", incomplete, wire: null, records: records.map((r) => `ADDRESS ${r.data}`), decoded: null, rcode, tc, approximate: false };
  const made = q.fetched === undefined || q.decision !== "allow" ? "response" : "answer";
  return { ...reply, source: tc ? "tc" : made, incomplete, rcode, tc, approximate: false };
}

const matchOf = (core: Core, rule: Listed, stage: string, value: string, role: Schemas["MatchRole"]): Schemas["Match"] => ({
  bundle: rule.bundle, feed: rule.feed, text: rule.rule, line: rule.line, format: core.config.feeds.get(rule.feed)?.format ?? "adblock",
  role, rule_type: "dns", stage, value, entry: rule.line,
});

function attributionOf(core: Core, q: Query): Schemas["AttributionView"] | null {
  const { rule } = q;
  if (!rule) return null;
  const matches = [matchOf(core, rule, q.via ? "cname" : "query", q.via ?? q.name, "decisive")];
  return { state: "complete", matches, decisive: [rule.does === "allow" ? 2 : 3, rule.bundle], comparisons: [], self_check: "ok", self_check_reason: null, unavailable: [] };
}

const SHORT = 16;
/** The version of a bundle that the gateways had at a moment. */
function versionAt(core: Core, bundle: string, at: number): { head: string; builtAt: string | null } {
  const versions = core.areas.lists.state.builds.get(bundle)?.versions ?? [];
  const then = versions.find((v) => Date.parse(v.published_at) <= at) ?? versions.at(-1);
  return then ? { head: then.head, builtAt: then.published_at } : { head: hash(`bundle:${bundle}`), builtAt: null };
}

function policyOf(core: Core, q: Query): { policy: Schemas["Policy"]; changed: string[] } {
  const profile = core.config.profiles.get(q.access.profile);
  const config = core.rollout.applied.get(q.edge)?.config ?? null;
  const used = [...(profile?.block ?? []), ...(profile?.allow ?? []), ...(profile?.trial_bundles ?? [])];
  const versions = used.map((id) => [id, versionAt(core, id, q.at)] as const);
  return {
    changed: versions.filter(([id, { head }]) => versionAt(core, id, core.now()).head !== head).map(([id]) => id),
    policy: {
      edge_config: config,
      edge_config_recorded: config?.slice(0, SHORT) ?? null,
      bundles: Object.fromEntries(versions.map(([id, { head, builtAt }]) => [id, { recorded: head.slice(0, SHORT), head, built_at: builtAt, partial: false }])),
    },
  };
}

/** Where the device was at a moment, as UniFi told. */
export function deviceContext(core: Core, q: Query): Schemas["DeviceContext"] | null {
  const { device, access } = q;
  if (!device) return null;
  const { switch_mac = null, ap_mac = null, port = null, port_name = null, essid = null } = device.uplink ?? {};
  const named = (mac: string) => core.world.devices.find((d) => d.mac === mac)?.name ?? null;
  const above = switch_mac ?? ap_mac;
  const located = switch_mac !== null || ap_mac !== null;
  const read = iso(Math.max(q.at - (q.at % (10 * MINUTE)), core.startedAt - core.areas.system.installedMs()));
  return {
    edge: q.edge, site: random(`site:${q.edge}`, 24), at: iso(q.at), record: recordOf(core, q).id, resolved_at: iso(q.at + 1_000), source_addr: q.address,
    mac: device.mac, device_key: `mac:${device.mac}`, name: device.name, device: device.equipment !== undefined, network: device.network ?? null,
    assignment: access.assignment, profile: access.profile, selected: access.selected, refusal: access.refusal,
    identity: "observed", location: located ? "observed" : "unknown", confidence: located ? "observed" : "unknown",
    wired: located ? switch_mac !== null : null, switch_mac, port, port_name, ap_mac, essid, located_at: located ? read : null, icon: null,
    parents: above ? [{ mac: above, name: named(above), port, port_name }] : [],
    membership: [], membership_at: read, neighbours: switch_mac === null ? [] : neighboursOf(core, q), gap: null, flags: [],
  };
}

const neighboursOf = (core: Core, { device }: Query): Schemas["Neighbour"][] =>
  core.world.devices
    .filter((d) => d !== device && d.uplink?.switch_mac === device?.uplink?.switch_mac && d.uplink?.port === device?.uplink?.port)
    .map((d) => ({ mac: d.mac, name: d.name, device: d.equipment !== undefined }));

export function detailOf(core: Core, q: Query): LogDetail {
  const record = recordOf(core, q);
  const trace = hasTrace(core, q) ? traceOf(core, q) : undefined;
  const background = trace && backgroundOf(q);
  const answer = answerOf(q);
  const { policy, changed } = policyOf(core, q);
  return {
    ...record,
    ...(trace ? { trace } : {}),
    ...(background ? { async_waterfall: background } : {}),
    attribution: attributionOf(core, q),
    lookups: q.checks.filter((c) => c.waited).map(checkView),
    versions: null,
    answer: answer ?? (q.failed === "upstream" ? failedAnswer(q) : null),
    response: replyOf(q),
    would_blocks: q.trials.map(({ bundle, rule }) => ({
      bundle, head: versionAt(core, bundle, q.at).head, key: rule.name, stage: "query", status: "complete", matches: [{ ...matchOf(core, rule, "query", q.name, "would_block"), bundle }],
    })),
    context: {
      profile_selection: { reason: record.selected ?? null, listener: q.listener },
      policy,
      since: { bundle_changed: changed, profile_changed: q.access.profile === null ? null : false, complete: true },
    },
    device_context: deviceContext(core, q),
    device_id: q.device?.id ?? null,
    ...(q.decision === "block" ? { temporary_allow: allowEligibility(core, q) } : {}),
  };
}

/** The upstream's own SERVFAIL, with what it said of it. */
function failedAnswer(q: Query): Schemas["AnswerView"] {
  const { wire, records, decoded } = message(q.name, q.type, "SERVFAIL", [], { id: 0x1234 });
  return { id: answerIdOf(q) ?? "", received_at: iso(q.at), age_s: 0, wire, records, decoded, errors: SIGNATURE_EXPIRED, blocked: false };
}
