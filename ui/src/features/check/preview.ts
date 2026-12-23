// What a profile's lists say about a name, composed from each bundle's Explain answer in the
// order the edge consults them. Core's query preview (API-NEEDS A-16, #183) replaces this module
// one for one: the result has that answer's shape (`policy`, `steps`, `decision`, `could_change`).
//
// The order and the cases are the edge's (apps/picket-edge/src/dns/pipeline.rs, dns/filter.rs
// `ladder`):
//
//   before the ladder   localhost / invalid / onion                  -> fixed local answer
//                       the edge's own name or its direct child, core's name -> answered by the edge
//                       .local / home.arpa / .test without a zone    -> NXDOMAIN
//                       longest forward zone that is a suffix          -> forwarded; no lists, lookups or answer checks
//   step 1              a temporary allow of the device                -> not known here (could_change)
//   step 2              allow bundles, profile order: first `allow`    -> allowed
//   step 3              block bundles, profile order:
//                         `block`                                      -> blocked, by that bundle
//                         `rewrite` / `host_mapping`                   -> answered with a replaced answer
//                         `exception`                                  -> its own feed's block is cancelled; the next is read
//                         anything else                                -> the next is read
//                       none decided                                   -> no rule (with or without an exception)
//   step 4              lookup providers                               -> skipped after an allow bundle; else asked when in scope
//   step 5              checks of the answer                           -> skipped after an allow under "skip after
//                                                                         allow"; run after no decision (an exception
//                                                                         included), and always under "all"
//
// A bundle whose Explain could not be read makes everything after it unknown: the decision is
// then "unknown", never a guess.
import type { BuiltMatch, Explanation, ForwardZoneDef, ProfileDef } from "@/api/types";
import { isIpAddress, isIpv4Address, isIpv6Address } from "@/lib/ip";

export type StepKind = "special_name" | "forward_zone" | "allow_bundle" | "block_bundle" | "trial_bundle" | "lookup";

/** What to say of an Explain answer that is `partial`. */
export const PARTIAL_EXPLANATION =
  "This bundle has too many wildcard and regular expression rules to check here. None of them was checked, so the result can be wrong.";

/** What to say of an Explain answer whose `rewrite_order_unknown` is true. */
export const REWRITE_ORDER_UNKNOWN =
  "Several rewrite rules match, and which one answers is only known for a published version that Core can still read. The result shown can be wrong.";

/** How a bundle's built version relates to what Explain read (current feed content). */
export type Built = BuiltMatch;

export interface PreviewStep {
  step: StepKind;
  /** The bundle, forward zone or lookup provider of the step. */
  id: string;
  /**
   * `decides`: the request's fate is settled here. `passes`: nothing here decides. `exception`:
   * an exception cancelled its own feed's block, and no other feed of the bundle blocks. `would_block`: a trial bundle's match
   * (observed only). `skipped`: not consulted, with `note` saying why. `unknown`: could not be read.
   */
  result: "decides" | "passes" | "exception" | "would_block" | "skipped" | "asked" | "unknown";
  /** Explain's outcome for a bundle step. */
  outcome?: unknown;
  matches?: Explanation["matches"];
  built?: Built;
  note?: string;
}

export type PreviewDecision =
  | { kind: "local"; answer: string }
  | { kind: "forward"; zone: string; group?: string }
  | { kind: "allow"; bundle: string }
  | { kind: "block"; bundle: string }
  /** A rewrite or a host mapping decides. `records`: it answers with records; false for an error code or an empty answer. */
  | { kind: "replace"; bundle: string; records: boolean }
  /** `rewrite`: the bundle whose rewrite ended the check of an answer's value, which it neither changes nor blocks. */
  | { kind: "none"; exception: string | null; rewrite?: string }
  | { kind: "unknown"; bundle: string };

/** Why a trial bundle's match isn't counted, by what decided the name before it. */
function trialNotCounted(kind: PreviewDecision["kind"]): string {
  if (kind === "allow") return "Not counted: an allow bundle answers this name.";
  if (kind === "unknown") return "An earlier bundle could not be checked.";
  if (kind === "replace") return "Not counted: the profile's own lists refuse this name (a rewrite to an error or an empty answer counts as a block).";
  return "Not counted: the profile's own lists already block this name.";
}

export interface Preview {
  /** What the answer was computed from. Core's preview offers applied, published and draft; this is none of them. */
  policy: { kind: "current_feed_content" };
  steps: PreviewStep[];
  decision: PreviewDecision;
  /** What can make a device's real reply differ from `decision`. */
  could_change: string[];
}

export interface PreviewInput {
  name: string;
  profile: ProfileDef;
  /** Every forward zone definition; the profile's are picked by id. */
  forwardZones: ForwardZoneDef[];
  /** Explain's answer per bundle; a bundle without one could not be read. */
  explanations: Record<string, Explanation | undefined>;
  /** Bundles the profile names that do not exist: an edge skips a bundle it does not hold (filter.rs). */
  missing?: string[];
  /** The query type asked about: a lookup provider is called only for the types of its scope. */
  qtype?: string;
}

const labels = (name: string) => name.toLowerCase().replace(/\.$/, "").split(".");

/** Whether `zone` is `name` or a parent of it, by whole labels. */
export function underZone(name: string, zone: string): boolean {
  const n = labels(name);
  const z = labels(zone);
  return z.length <= n.length && z.every((l, i) => l === n[n.length - z.length + i]);
}

/** `.local` and `home.arpa` names, which the edge answers itself by default. */
export function isLocalZone(name: string): boolean {
  return underZone(name, "local") || underZone(name, "home.arpa");
}

/** A reverse-lookup name. Whether it is of a private range is not decided here. */
const isReverse = (name: string) => underZone(name, "in-addr.arpa") || underZone(name, "ip6.arpa");

/** An IPv4 or IPv6 address typed where a name belongs: Explain would match it as an answer address. */
export function isAddress(text: string): boolean {
  const t = text.trim().replace(/^\[|\]$/g, "");
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(t) || (t.includes(":") && /^[0-9a-f:.]+$/i.test(t));
}

/** The name as it goes on the wire: lower case, without the final dot, international names as A-labels. */
export function wireName(text: string): string | null {
  const t = text.trim().replace(/\.$/, "");
  if (!t || /[\s/?#@\\]/.test(t)) return null;
  // eslint-disable-next-line no-control-regex -- deciding whether the name needs converting
  if (/^[\x00-\x7f]*$/.test(t)) return t.toLowerCase();
  try {
    return new URL(`http://${t}`).hostname || null;
  } catch {
    return null;
  }
}

const DOMAIN_LABEL = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;

/**
 * Normalizes and validates a name a record holds, rejecting empty or oversized labels, >253 chars and malformed
 * syntax. Text such as `192.0.2.7` is a name here: the record says it was asked for or answered as one.
 */
export function validateRecordedName(recorded: string): string | null {
  const trimmed = recorded.trim();
  if (!trimmed || trimmed.includes(":") || trimmed.endsWith("..")) return null;
  const name = wireName(trimmed);
  if (!name || name.length > 253) return null;
  if (name.split(".").some((label) => !DOMAIN_LABEL.test(label))) return null;
  return name;
}

/** Validates a domain name someone typed: as a recorded one, but an IP address is refused. */
export function validateDomainInput(input: string): string | null {
  const name = validateRecordedName(input);
  return name && !isAddress(name) && !isIpAddress(name) ? name : null;
}

/** Validates a bundle Check a name target: either a valid domain name or a strict IPv4/IPv6 address. */
export function validateBundleCheckInput(input: string): string | null {
  const trimmed = input.trim();
  if (!trimmed) return null;
  const bareIp = trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed;
  if (isIpAddress(bareIp)) return bareIp;
  return validateDomainInput(trimmed);
}

/** The kind of an Explain outcome: `rewrite` and `host_mapping` are objects keyed by their name. */
export function outcomeName(outcome: unknown): string {
  if (typeof outcome === "string") return outcome;
  if (outcome && typeof outcome === "object") return Object.keys(outcome)[0] ?? "other";
  return "other";
}

/**
 * Whether a `host_mapping` outcome rewrites the reply rather than blocking: Core and Edge only
 * rewrite a hosts mapping when the profile's `block_response` is `null_ip` and the mapped IPs
 * contain an address matching the requested query family (`A` -> IPv4, `AAAA` -> IPv6).
 */
export function hostMappingRewrites(
  outcome: unknown,
  qtype: string | null | undefined = "A",
  blockResponseType = "null_ip",
): boolean {
  if (blockResponseType !== "null_ip" || !outcome || typeof outcome !== "object") return false;
  const ips = (outcome as { host_mapping?: unknown }).host_mapping;
  if (!Array.isArray(ips)) return false;
  const qt = (qtype || "A").toUpperCase();
  if (qt === "A") return ips.some((ip) => typeof ip === "string" && isIpv4Address(ip));
  if (qt === "AAAA") return ips.some((ip) => typeof ip === "string" && isIpv6Address(ip));
  return false;
}

/**
 * Whether a rewrite or a host mapping answers with records. A `$dnsrewrite` that returns only an
 * error code, or NOERROR with nothing, is a refusal: core counts it as a block (logs/record.rs
 * `answered`), and so does a trial.
 */
export function answersWithRecords(
  outcome: unknown,
  qtype: string | null | undefined = "A",
  blockResponseType = "null_ip",
): boolean {
  if (!outcome || typeof outcome !== "object") return false;
  const o = outcome as { host_mapping?: unknown; rewrite?: { cname?: unknown; rcode?: unknown; records?: unknown } };
  if (Array.isArray(o.host_mapping)) return hostMappingRewrites(outcome, qtype, blockResponseType);
  if (!o.rewrite || typeof o.rewrite !== "object") return false;
  if (typeof o.rewrite.cname === "string") return true;
  return Array.isArray(o.rewrite.records) && o.rewrite.records.length > 0;
}

/** A name is "in" a bundle for a lookup's scope when its rules match it in any way but an exception (filter.rs `in_bundle`). */
const inBundle = (e: Explanation | undefined): boolean | null => (e ? !["none", "exception"].includes(outcomeName(e.outcome)) : null);

/** The profile's forward zone that is the longest suffix of the name (pipeline.rs `longest_match`). */
function forwardZoneFor(name: string, profile: ProfileDef, zones: ForwardZoneDef[]): ForwardZoneDef | null {
  const mine = (profile.forward_zones ?? []).map((id) => zones.find((z) => z.id === id)).filter((z): z is ForwardZoneDef => !!z?.zone && underZone(name, z.zone));
  return mine.toSorted((x, y) => labels(y.zone ?? "").length - labels(x.zone ?? "").length)[0] ?? null;
}

/** Every bundle Explain must be asked about for a profile: its allow, block and trial bundles, and the bundles its lookups' scopes name. */
export function bundlesToExplain(profile: ProfileDef, scopeBundles: string[] = []): string[] {
  return [...new Set([...(profile.allow ?? []), ...(profile.block ?? []), ...(profile.trial_bundles ?? []), ...scopeBundles])];
}

export interface LookupScope {
  provider: string;
  /** A name in one of these is not sent. */
  skips: string[];
  /** When not empty, a name is sent only if it is in one bundle of each list. */
  onlyIn: string[][];
  /** The query types the provider is called for (its scope's). Not given: any type. */
  qtypes?: string[];
  /** The profile attaches a provider that does not exist: an edge skips it (pipeline.rs `run_lookups`). */
  missing?: boolean;
}

function localhostAnswer(qtype = "A"): string {
  switch (qtype.toUpperCase()) {
    case "A": return "127.0.0.1";
    case "AAAA": return "::1";
    default: return "an empty answer (NODATA)";
  }
}

export function previewFromLists(input: PreviewInput, lookups: LookupScope[] = []): Preview {
  const { name, profile, explanations } = input;
  const gone = new Set(input.missing ?? []);
  const GONE = "This bundle does not exist: an edge skips a bundle it does not hold.";
  const steps: PreviewStep[] = [];
  const could: string[] = [];
  const policy = { kind: "current_feed_content" } as const;
  const bundleStep = (step: StepKind, id: string, result: PreviewStep["result"], note?: string): PreviewStep => {
    const e = explanations[id];
    return { step, id, result, outcome: e?.outcome, matches: e?.matches, built: e?.built, note };
  };
  const skipRest = (why: string) => {
    for (const b of profile.allow ?? []) steps.push({ step: "allow_bundle", id: b, result: "skipped", note: why });
    for (const b of profile.block ?? []) steps.push({ step: "block_bundle", id: b, result: "skipped", note: why });
    for (const b of profile.trial_bundles ?? []) steps.push({ step: "trial_bundle", id: b, result: "skipped", note: why });
    for (const l of lookups) steps.push({ step: "lookup", id: l.provider, result: "skipped", note: why });
  };

  // Before the ladder: names the edge answers itself, then forward zones.
  const zone = forwardZoneFor(name, profile, input.forwardZones);
  const localhost = underZone(name, "localhost");
  const reserved = underZone(name, "invalid") || underZone(name, "onion");
  if (!localhost && !reserved) could.push("The edge answers its own name and its direct children, and core's names, before forward zones, local defaults or lists.");
  if (localhost || reserved || (!zone && (isLocalZone(name) || underZone(name, "test")))) {
    steps.push({ step: "special_name", id: name, result: "decides" });
    skipRest("The edge answers this special name itself.");
    const answer = localhost ? localhostAnswer(input.qtype) : "“no such name” (NXDOMAIN)";
    return { policy, steps, decision: { kind: "local", answer }, could_change: could };
  }
  if (zone) {
    steps.push({ step: "forward_zone", id: zone.id ?? "", result: "decides", note: zone.zone });
    skipRest("The name is sent to a forward zone.");
    return { policy, steps, decision: { kind: "forward", zone: zone.id ?? "", group: zone.group }, could_change: could };
  }
  if (isReverse(name) && (profile.private_reverse ?? "nxdomain") === "nxdomain") could.push("If this is the reverse name of a private-range address, the edge answers it itself with “no such name”; lists are not consulted.");
  could.push("A device that holds a temporary allow for this name gets it answered before any list is read.");

  // Step 2: allow bundles, first `allow` wins. Step 3: block bundles, first deciding one wins.
  let decision: PreviewDecision | null = null;
  let exception: string | null = null;
  for (const b of profile.allow ?? []) {
    const e = explanations[b];
    if (gone.has(b)) {
      steps.push({ step: "allow_bundle", id: b, result: "skipped", note: GONE });
      continue;
    }
    if (decision) steps.push(bundleStep("allow_bundle", b, "skipped", "An earlier step already decided."));
    else if (!e) {
      decision = { kind: "unknown", bundle: b };
      steps.push(bundleStep("allow_bundle", b, "unknown"));
    } else if (outcomeName(e.outcome) === "allow") {
      decision = { kind: "allow", bundle: b };
      steps.push(bundleStep("allow_bundle", b, "decides"));
    } else steps.push(bundleStep("allow_bundle", b, "passes"));
  }
  for (const b of profile.block ?? []) {
    const e = explanations[b];
    if (gone.has(b)) {
      steps.push({ step: "block_bundle", id: b, result: "skipped", note: GONE });
      continue;
    }
    if (decision) {
      let why = "An earlier block bundle decided.";
      if (decision.kind === "allow") why = "Allow bundles are checked before block bundles.";
      else if (decision.kind === "unknown") why = "An earlier bundle could not be checked.";
      steps.push(bundleStep("block_bundle", b, "skipped", why));
      continue;
    }
    if (!e) {
      decision = { kind: "unknown", bundle: b };
      steps.push(bundleStep("block_bundle", b, "unknown"));
      continue;
    }
    const o = outcomeName(e.outcome);
    const blockResponseType = profile.block_response?.type ?? "null_ip";
    if (o === "block") {
      decision = { kind: "block", bundle: b };
      steps.push(bundleStep("block_bundle", b, "decides"));
    } else if (o === "host_mapping") {
      decision = hostMappingRewrites(e.outcome, input.qtype, blockResponseType)
        ? { kind: "replace", bundle: b, records: true }
        : { kind: "block", bundle: b };
      steps.push(bundleStep("block_bundle", b, "decides"));
    } else if (o === "rewrite") {
      decision = { kind: "replace", bundle: b, records: answersWithRecords(e.outcome, input.qtype, blockResponseType) };
      steps.push(bundleStep("block_bundle", b, "decides"));
    } else if (o === "exception") {
      exception ??= b;
      steps.push(bundleStep("block_bundle", b, "exception", "An exception cancelled its own feed's block, and no other feed here blocks it. The next block bundle is still read."));
    } else steps.push(bundleStep("block_bundle", b, "passes"));
  }
  decision ??= { kind: "none", exception };

  // Trial bundles: observed only, and counted only for a request the profile otherwise answers
  // through steps 3 and later (core logs/trial.rs `eligible`): not after an allow bundle, not
  // after a block, and after a rewrite or host mapping only when it answers with records.
  const answered = decision.kind === "none" || (decision.kind === "replace" && decision.records);
  for (const b of profile.trial_bundles ?? []) {
    const e = explanations[b];
    if (gone.has(b)) steps.push({ step: "trial_bundle", id: b, result: "skipped", note: GONE });
    else if (!e) steps.push(bundleStep("trial_bundle", b, "unknown"));
    else if (!answered) steps.push(bundleStep("trial_bundle", b, "skipped", trialNotCounted(decision.kind)));
    else if (["block", "rewrite", "host_mapping"].includes(outcomeName(e.outcome))) steps.push(bundleStep("trial_bundle", b, "would_block", "Recorded as “would block”; the reply does not change. Core matches a trial bundle's built version."));
    else steps.push(bundleStep("trial_bundle", b, "passes"));
  }

  // Step 4: lookups run unless an allow bundle (or a temporary allow) answered. An exception does not skip them.
  // A name is in no bundle that does not exist.
  const within = (b: string) => (gone.has(b) ? false : inBundle(explanations[b]));
  const qtype = input.qtype?.toUpperCase();
  for (const l of lookups) {
    if (l.missing) steps.push({ step: "lookup", id: l.provider, result: "skipped", note: "This lookup provider does not exist: an edge skips it." });
    else if (decision.kind === "allow") steps.push({ step: "lookup", id: l.provider, result: "skipped", note: "Lookup providers are not asked after an allow bundle." });
    else if (decision.kind === "block" || decision.kind === "replace") steps.push({ step: "lookup", id: l.provider, result: "skipped", note: "The lists already decided." });
    else if (decision.kind === "unknown") steps.push({ step: "lookup", id: l.provider, result: "unknown" });
    else {
      const skip = new Set(l.skips.map(within));
      const only = l.onlyIn.map((group) => group.map(within));
      if (skip.has(true)) steps.push({ step: "lookup", id: l.provider, result: "skipped", note: "The name is in a bundle this lookup skips." });
      else if (only.some((g) => g.length > 0 && g.every((x) => x === false))) steps.push({ step: "lookup", id: l.provider, result: "skipped", note: "The name is not in the bundles this lookup is limited to." });
      else if (skip.has(null) || only.some((g) => g.includes(null))) steps.push({ step: "lookup", id: l.provider, result: "unknown", note: "A bundle of its scope could not be checked." });
      else if (qtype && (qtype === "ANY" || (l.qtypes && !l.qtypes.some((t) => t.toUpperCase() === qtype)))) {
        // Outside its query types (and for ANY) the provider is not called; a verdict it already gave for the name still applies from the edge's cache (pipeline.rs `run_lookups`).
        const types = l.qtypes?.length ? l.qtypes.join(", ") : "no query type";
        const covers = qtype === "ANY" ? "no provider is asked for ANY" : `its scope covers ${types}`;
        steps.push({ step: "lookup", id: l.provider, result: "skipped", note: `Not asked for ${qtype} queries: ${covers}. A verdict it already gave for this name can still apply.` });
        could.push(`The lookup provider ${l.provider} is not asked for ${qtype} queries, but a verdict it already gave for this name can still block it.`);
      } else {
        steps.push({ step: "lookup", id: l.provider, result: "asked", note: "Asked when a device requests the name; it can block a name no list has. Not asked here." });
        could.push(`The lookup provider ${l.provider} is asked about this name and can block it.`);
      }
    }
  }

  // Step 5: checks of the answer.
  if (decision.kind === "allow" && profile.response_checks === "all") could.push("This profile checks every answer: names the answer points to and its addresses are still checked against the block lists, even after an allow.");
  if (decision.kind === "none" && decision.exception) could.push("The exception does not cover the answer: names it points to and its addresses are still checked against the block lists.");
  if (decision.kind === "none" && !decision.exception) could.push("The answer is checked too: a rule can match a name the answer points to, or an address in it.");
  // A pattern rule Explain did not read can be an exception or a block: it can change any of these statements.
  could.push(
    decision.kind === "none"
      ? "Explain reads at most 200,000 pattern rules of a bundle: for a larger bundle “no rule” is not guaranteed."
      : "Explain reads at most 200,000 pattern rules of a bundle: in a larger bundle, a rule it did not read can change this.",
    "A rule limited to certain clients does not match in this check. Preview a query on a device's page counts them for that device.",
  );

  // Explain reads current feed content; an edge matches the version it has applied, and skips a bundle it does not hold.
  const stale = steps.filter((s) => s.built === "differs" || s.built === "not_built").map((s) => s.id);
  if (stale.length > 0) could.push(`The built version of ${stale.join(", ")} does not hold this list content yet: edges still use the content before it.`);
  could.push("Edges match the bundle versions they have applied, and skip a bundle they do not hold yet. Each bundle's page shows what every edge runs.");
  return { policy, steps, decision, could_change: could };
}

/** The decision as one statement about the profile's lists, never as what a device got. */
export function headline(p: Preview, name: string, profileName: string): string {
  const lists = `the lists of profile ${profileName}`;
  const d = p.decision;
  const first = (bundle: string) => {
    const m = p.steps.find((s) => s.id === bundle && s.result === "decides")?.matches?.[0];
    if (!m) return "";
    const line = m.line !== null && m.line !== undefined ? `, line ${m.line}` : "";
    return ` (feed ${m.feed}, rule ${m.rule}${line})`;
  };
  switch (d.kind) {
    case "local":
      if (p.could_change.length) return `The default answer for ${name} is ${d.answer}.`;
      return `The edge answers ${name} itself with ${d.answer}.`;
    case "forward":
      return `Profile ${profileName} sends ${name} to the forward zone ${d.zone} unless it is the edge's own name or core's.`;
    case "allow":
      return `With today's list content, ${lists} allow ${name}: ${d.bundle} matches${first(d.bundle)}, and allow bundles are checked before block bundles.`;
    case "block":
      return `With today's list content, ${lists} block ${name}: ${d.bundle} matches first${first(d.bundle)}.`;
    case "replace":
      return d.records
        ? `With today's list content, ${lists} answer ${name} with a replaced answer: a rule of ${d.bundle} matches first${first(d.bundle)}.`
        : `With today's list content, ${lists} refuse ${name}: a rule of ${d.bundle} matches first and answers with an error or an empty answer${first(d.bundle)}.`;
    case "none":
      return d.exception
        ? `With today's list content, ${lists} have no rule that blocks ${name}: an exception in ${d.exception} cancelled its own feed's block, and nothing else blocks it.`
        : `With today's list content, ${lists} have no rule for ${name}.`;
    case "unknown":
      return `What ${lists} say about ${name} is not known: ${d.bundle} could not be checked, and it comes before any bundle that matches.`;
  }
}
