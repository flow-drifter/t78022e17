// What a profile does with a name (`POST profiles/{id}/check-name`): its steps in the order of a gateway.
import type { Core } from "../../core";
import { found, Refusal, type Schemas } from "../../routes";
import { explain, type Asked } from "./lists";

type Step = Schemas["CheckStep"];
type Decision = Schemas["CheckDecision"];
type Profile = Schemas["ProfileDef"];
type Answer = ReturnType<typeof explain>;
/** What a bundle says of the value that is checked, asked once. */
type Ask = (bundle: string) => Answer;

const TYPES = new Set(["A", "AAAA", "ANY", "CAA", "CNAME", "DNSKEY", "DS", "HTTPS", "MX", "NAPTR", "NS", "PTR", "SOA", "SRV", "SSHFP", "SVCB", "TLSA", "TXT"]);
const undecided = { kind: "none", exception: null, rewrite: null } as const satisfies Decision;

function typeOf(text: string): string {
  const type = text.toUpperCase();
  if (TYPES.has(type) || /^TYPE\d{1,5}$/.test(type)) return type;
  throw new Refusal(400, "bad_request", `qtype: "${text}" is not a record type`);
}

function nameOf(text: string): string {
  const name = text.trim().toLowerCase().replace(/\.$/, "");
  const labels = name.split(".");
  if (!name || name.length > 253 || labels.some((l) => l.length === 0 || l.length > 63) || /\s/.test(name)) throw new Refusal(400, "bad_request", `name: "${text}" is not a DNS name`);
  return name;
}

const below = (name: string, zone: string) => zone === "" || name === zone || name.endsWith(`.${zone}`);
const PRIVATE_REVERSE = /(^|\.)(10|168\.192|(1[6-9]|2\d|3[01])\.172|254\.169|127)\.in-addr\.arpa$|(^|\.)([89ab]\.e\.f|[cd]\.f)\.ip6\.arpa$/;

/** The names that a gateway answers by itself before any other. */
function special(name: string, qtype: string): Decision | undefined {
  if (below(name, "localhost")) {
    const loopback: Record<string, string[]> = { A: ["127.0.0.1"], AAAA: ["::1"] };
    return { kind: "local", rcode: "NOERROR", addresses: loopback[qtype] ?? [] };
  }
  if (below(name, "invalid") || below(name, "onion")) return { kind: "local", rcode: "NXDOMAIN", addresses: [] };
  return below(name, "resolver.arpa") ? { kind: "local", rcode: "NOERROR", addresses: [] } : undefined;
}

/** The profile's forward zone that holds the name: the longest one. A private name without one is not passed on. */
function zoned(core: Core, p: Profile, name: string): { id: string; decision: Decision } | undefined {
  const local = ["local", "home.arpa", "test"].some((z) => below(name, z)) || (p.private_reverse !== "upstream" && PRIVATE_REVERSE.test(name));
  const zones = (p.forward_zones ?? []).flatMap((id) => {
    const z = core.config["forward-zones"].get(id);
    const zone = z?.zone?.toLowerCase().replace(/\.$/, "") ?? "";
    return z && below(name, zone) && !(local && zone === "") ? [{ id, zone, group: z.group ?? "" }] : [];
  });
  const [best] = zones.toSorted((a, b) => b.zone.length - a.zone.length);
  if (best) return { id: best.id, decision: { kind: "forward", zone: best.id, group: best.group } };
  return local ? { id: name, decision: { kind: "local", rcode: "NXDOMAIN", addresses: [] } } : undefined;
}

function routed(core: Core, p: Profile, name: string, qtype: string): { step: Step; decision: Decision } | undefined {
  const fixed = special(name, qtype);
  const route = fixed ? { id: name, decision: fixed } : zoned(core, p, name);
  if (!route) return undefined;
  const step = route.decision.kind === "forward" ? "forward_zone" : "special_name";
  return { step: { step, id: route.id, result: "decides", reason: null, rules: null }, decision: route.decision };
}

const RECORD_TYPES: Record<string, number> = { A: 1, AAAA: 28, CNAME: 5, TXT: 16, MX: 15, PTR: 12 };

/** What an answer of a block bundle decides; nothing for one that passes. `qtype` is missing for a value in an answer. */
function blocks(bundle: string, answer: Schemas["BundleAnswer"], qtype: string | undefined): Decision | undefined {
  const { outcome } = answer;
  if (outcome === "block") return { kind: "block", bundle };
  if (typeof outcome === "string") return undefined;
  if ("host_mapping" in outcome) return qtype ? { kind: "replace", bundle, records: true } : { kind: "block", bundle };
  if (!qtype) return { kind: "none", exception: null, rewrite: bundle };
  const { rewrite } = outcome;
  const records = "cname" in rewrite || ("records" in rewrite && rewrite.records.some(([type]) => type === RECORD_TYPES[qtype]));
  return { kind: "replace", bundle, records };
}

/** The first allow bundle that allows the value, then the first block bundle that blocks or replaces it. */
function ladder(p: Profile, ask: Ask, qtype: string | undefined): { last?: string; decision: Decision } {
  let exception: string | null = null;
  const lists = [...(p.allow ?? []).map((id) => [id, true] as const), ...(p.block ?? []).map((id) => [id, false] as const)];
  for (const [id, allows] of lists) {
    const answer = ask(id);
    if (answer === "missing") continue;
    if (typeof answer === "string") return { last: id, decision: { kind: "unknown", bundle: id } };
    if (allows && answer.outcome === "allow") return { last: id, decision: { kind: "allow", bundle: id } };
    const decision = allows ? undefined : blocks(id, answer, qtype);
    if (decision) return { last: id, decision };
    if (!allows && answer.outcome === "exception") exception ??= id;
  }
  return { decision: { ...undecided, exception } };
}

function bundleStep(step: Step["step"], id: string, answer: Answer, result: Step["result"]): Step {
  if (typeof answer !== "string") return { step, id, result, reason: null, rules: answer };
  return { step, id, result: answer === "missing" ? "skipped" : result, reason: answer, rules: null };
}

function walk(p: Profile, ask: Ask, qtype: string | undefined): { steps: Step[]; decision: Decision } {
  const { last, decision } = ladder(p, ask, qtype);
  const ends = { unknown: "unknown", none: "passes" } as const;
  let done = false;
  const of = (step: Step["step"]) => (id: string) => {
    const answer = ask(id);
    let result: Step["result"] = typeof answer !== "string" && answer.outcome === "exception" ? "exception" : "passes";
    if (done) result = "skipped";
    else if (id === last) {
      done = true;
      result = decision.kind === "unknown" || decision.kind === "none" ? ends[decision.kind] : "decides";
    }
    return bundleStep(step, id, answer, result);
  };
  return { steps: [...(p.allow ?? []).map(of("allow_bundle")), ...(p.block ?? []).map(of("block_bundle"))], decision };
}

function trialSteps(p: Profile, ask: Ask, decision: Decision): Step[] {
  const counts = decision.kind === "none" || (decision.kind === "replace" && decision.records);
  return (p.trial_bundles ?? []).map((id) => {
    const answer = ask(id);
    let result: Step["result"] = "passes";
    if (typeof answer === "string") result = "unknown";
    else if (!counts) result = "skipped";
    else if (blocks(id, answer, "A")) result = "would_block";
    return bundleStep("trial_bundle", id, answer, result);
  });
}

/** Whether a bundle holds the name; undefined when that isn't known. */
function holds(answer: Answer): boolean | undefined {
  return typeof answer === "string" ? undefined : answer.outcome !== "none" && answer.outcome !== "exception";
}

/** The names a provider is asked for with this attachment. */
export function effectiveScope(core: Core, a: Schemas["LookupAttachment"]): Schemas["EffectiveScope"] | null {
  const provider = core.config["lookup-providers"].get(a.provider);
  if (!provider) return null;
  const lists: Schemas["ScopeList"][] = [
    { from: "provider", bundles: provider.scope?.include_bundles ?? [] },
    { from: "attachment", bundles: a.include_bundles ?? [] },
  ];
  return {
    exclude_bundles: [...new Set([...(provider.scope?.exclude_bundles ?? []), ...(a.exclude_bundles ?? [])])],
    include_all_of: lists.filter((l) => l.bundles.length > 0),
    qtypes: provider.scope?.qtypes ?? ["A", "AAAA", "HTTPS"],
  };
}

function scopeResult(scope: Schemas["EffectiveScope"], ask: Ask, qtype: string): Pick<Step, "result" | "reason"> {
  const excluded = new Set(scope.exclude_bundles.map((b) => holds(ask(b))));
  const included = new Set(scope.include_all_of.map(({ bundles }) => {
    const of = new Set(bundles.map((b) => holds(ask(b))));
    if (of.has(true)) return true;
    return of.has(undefined) ? undefined : false;
  }));
  if (excluded.has(true) || included.has(false)) return { result: "skipped", reason: "out_of_scope" };
  if (excluded.has(undefined) || included.has(undefined)) return { result: "unknown", reason: "scope_unknown" };
  return qtype !== "ANY" && scope.qtypes.includes(qtype) ? { result: "asked", reason: null } : { result: "skipped", reason: "query_type" };
}

function lookupSteps(core: Core, p: Profile, { ask, qtype, decision }: { ask: Ask; qtype: string; decision: Decision }): Step[] {
  return (p.lookup_providers ?? []).filter((a) => a.timing !== "after_answer").map((a): Step => {
    const scope = effectiveScope(core, a);
    const step = { step: "lookup", id: a.provider ?? "", rules: null } as const;
    if (!scope) return { ...step, result: "skipped", reason: "missing" };
    if (decision.kind === "unknown") return { ...step, result: "unknown", reason: null };
    if (decision.kind !== "none") return { ...step, result: "skipped", reason: null };
    return { ...step, ...scopeResult(scope, ask, qtype) };
  });
}

/** Asks each bundle once about a value. */
function asking(core: Core, asked: Asked): { ask: Ask; unread: () => string[] } {
  const answers = new Map<string, Answer>();
  const ask: Ask = (bundle) => {
    const answer = answers.get(bundle) ?? explain(core, bundle, asked);
    answers.set(bundle, answer);
    return answer;
  };
  return { ask, unread: () => [...answers].filter(([, a]) => typeof a === "string" && a !== "missing").map(([id]) => id) };
}

export function checkName(core: Core, id: string, body: Schemas["CheckNameBody"]): Schemas["NameCheck"] {
  const p = found(core.config.profiles.get(id), "profile");
  const name = nameOf(body.name);
  const qtype = typeOf(body.qtype ?? "A");
  if (qtype === "OPT") throw new Refusal(400, "bad_request", "qtype: meta query types are not previewed");
  const given = body.answers ?? [];
  if (given.length > 32) throw new Refusal(400, "bad_request", "answers: at most 32 values");
  const who = { profile: id, client: body.client, source: body.source_addr };
  const { ask, unread } = asking(core, { value: name, qtype, type: "name", ...who });
  const route = routed(core, p, name, qtype);
  const noRules = (bundle: string): Answer => (core.config.bundles.has(bundle) ? { outcome: "none", matches: [], more_matches: 0, rewrite_order_unknown: false, built: "same" } : "missing");
  const asked = route ? noRules : ask;
  const walked = walk(p, asked, qtype);
  const decision = route?.decision ?? walked.decision;
  const own = route ? [route.step, ...walked.steps.map((s): Step => ({ ...s, result: "skipped", rules: null }))] : walked.steps;
  const checks = qtype !== "ANY" && (decision.kind === "none" || (decision.kind === "allow" && p.response_checks === "all"));
  return {
    name: body.name,
    qtype,
    steps: [...own, ...trialSteps(p, asked, decision), ...lookupSteps(core, p, { ask: asked, qtype, decision })],
    decision,
    edge_names_first: special(name, qtype) === undefined,
    checks_answer: checks,
    unread: route ? [] : unread(),
    answers: (checks ? given : []).map((a) => {
      const type = typeOf(a.qtype);
      const value = a.value_type === "name" ? nameOf(a.value) : a.value;
      return { value: a.value, qtype: type, ...walk(p, asking(core, { value, qtype: type, type: a.value_type, ...who }).ask, undefined) };
    }),
  };
}
