// A query record's reason in words (DESIGN §6.11). Core reports the ladder step that decided,
// and what matched there; this turns it into the sentence an operator reads first.

/** A record's `reason` as core reports it (picket-api `Reason`). */
export interface Reason {
  /** 1 temporary allow, 2 allow bundle, 3 block bundle, 4 lookup, 5 response check, 6 default; 0 forward zone or local name. */
  step?: number;
  bundle?: string;
  key?: string;
  kind?: string;
  stage?: string;
  cold?: boolean;
  provider?: string;
  allow_id?: string;
  block_id?: string | null;
  value?: string;
}

export function asReason(reason: unknown): Reason | null {
  return reason && typeof reason === "object" ? reason : null;
}

const STAGE: Record<string, string> = {
  query: "the name asked for",
  cname: "a name the answer pointed to (CNAME)",
  answer_ip: "an address in the answer",
  ip: "an address in the answer",
  svcb_hint: "an address hint in the answer (SVCB/HTTPS)",
  svcb: "a target in the answer (SVCB/HTTPS)",
};

/** What a stage looked at, in words. */
export function stageText(stage: string | undefined): string {
  return STAGE[stage ?? ""] ?? (stage ? `the ${stage.replaceAll("_", " ")} stage` : "the query");
}

export interface ReasonWords {
  /** One short phrase for a list cell: "Block bundle", "Lookup provider". */
  short: string;
  /** The object the phrase names, when there is one. */
  subject?: { kind: "bundle" | "provider" | "allow"; id: string };
  /** The full sentence for the record view. */
  sentence: string;
}

/**
 * The words for a name the edge refused because it could not check it. With a reason, an allow rule
 * decided, and the SERVFAIL is the firewall's or an upstream's.
 */
export function uncheckedWords(decision: string | undefined, reason: unknown, unchecked: readonly string[], nameOf: NameOf = (_, id) => id): ReasonWords | undefined {
  const [first] = unchecked;
  if (decision !== "servfail" || first === undefined || asReason(reason)) return undefined;
  return {
    short: "Refused: not checked",
    subject: { kind: "bundle", id: first },
    sentence: `The edge could not check the name, or an address or alias in its answer, against ${unchecked.map((id) => nameOf("bundle", id)).join(", ")}, so it refused it with SERVFAIL. It is not known to be blocked.`,
  };
}

/** Whether an allowed query failed at its upstream. The edge's own SERVFAIL has the decision `servfail`. */
export function failedUpstream(record: { decision: string; rcode: string }): boolean {
  return record.decision === "allow" && record.rcode === "SERVFAIL";
}

/** Whether the upstream blocked an allowed query, as far as its kept reply tells. */
export function blockedByUpstream(record: { decision: string; answer?: { blocked: boolean } | null }): boolean {
  return record.decision === "allow" && record.answer?.blocked === true;
}

type UpstreamErrors = readonly { code: number; name?: string | null; text: string }[];

function upstreamReasons(errors: UpstreamErrors): string {
  const reasons = errors.map(({ code, name, text }) => {
    const label = name ? `${name} (EDE ${code})` : `EDE ${code}`;
    return text ? `${label}, “${text}”` : label;
  });
  return `${reasons.join("; ")}. Picket has not checked this.`;
}

/** What the upstream said of its SERVFAIL, as its own statement. `errors`: undefined when its reply isn't kept. */
export function upstreamFailureText(errors: UpstreamErrors | undefined): string {
  if (!errors) return "The upstream answered SERVFAIL. Its reply is not kept, so any reason it gave is not known.";
  if (errors.length === 0) return "The upstream answered SERVFAIL and gave no reason.";
  return `The upstream answered SERVFAIL and gave as its reason: ${upstreamReasons(errors)}`;
}

/** Why an answer counts as the upstream's block (`blockedByUpstream`). */
export function upstreamBlockText(errors: UpstreamErrors): string {
  if (errors.length === 0) return "The upstream gave only an address that stands for a blocked name: 0.0.0.0, :: or a block page. It gave no reason.";
  return `The upstream blocked this name. It said with its answer: ${upstreamReasons(errors)}`;
}

/** What a lookup gave instead of a verdict, by the record's `lookups[].verdict`. */
const NO_VERDICT: Record<string, string> = {
  timeout: "did not answer in time",
  error: "could not be asked, or its answer was an error",
  rejected: "rejected the request, or is paused after rejecting an earlier one",
  unknown: "had no verdict on the name",
};

/** The name of an object that a reason names by its ID. */
type NameOf = (kind: "bundle" | "provider" | "profile", id: string) => string;

type Lookups = readonly { provider: string; verdict: string | null }[];

function wordsWithoutReason(decision: string | undefined, by: string): ReasonWords {
  if (decision === "allow") return { short: "No rule matched", sentence: `No rule of the bundles ${by} uses matched, so the query was allowed.` };
  if (decision === "refused") return { short: "Not admitted", sentence: "The edge refused the query: the source or the query was not admitted." };
  if (decision === "servfail") return { short: "No answer", sentence: "No answer could be produced, so the device got SERVFAIL." };
  return { short: "Not reported", sentence: "The edge did not report what decided this query." };
}

function lookupWords(decision: string | undefined, r: Reason, by: string, where: string, lookups: Lookups | undefined, nameOf: NameOf): ReasonWords {
  const p = r.provider ? nameOf("provider", r.provider) : "a lookup provider";
  const subject = r.provider ? { kind: "provider" as const, id: r.provider } : undefined;
  if (decision !== "block") return { short: "Lookup provider", subject, sentence: `The lookup provider ${p} decided this query.${where}` };
  const failed = NO_VERDICT[lookups?.find((l) => l.provider === r.provider)?.verdict ?? ""];
  if (failed) {
    return {
      short: "No lookup verdict",
      subject,
      sentence: `The lookup provider ${p} ${failed}, and ${by} blocks a query when this lookup gives no verdict (fail mode closed).`,
    };
  }
  return {
    short: "Lookup provider",
    subject,
    sentence: `The lookup provider ${p} gave a block verdict before the answer was sent, so the query was blocked.${where}`,
  };
}

function bundleWords(decision: string | undefined, r: Reason, id: string, by: string, where: string, nameOf: NameOf): ReasonWords {
  const subject = { kind: "bundle" as const, id };
  const bundle = nameOf("bundle", id);
  const key = r.key ? ` on the entry ${r.key}` : "";
  const part = r.cold ? " The entry is in the bundle's on-disk part." : "";
  if (decision === "block")
    return { short: "Block bundle", subject, sentence: `The block bundle ${bundle} matched${key}, and ${by} uses that bundle, so the query was blocked.${where}${part}` };
  // Step 3 with an answer: an exception rule inside a block bundle let the name past that bundle
  // only (edge dns/filter.rs `ladder`: the other block bundles were still read, and none blocked).
  if (decision === "allow" && r.step === 3)
    return {
      short: "Exception rule",
      subject,
      sentence: `An exception rule in the block bundle ${bundle} matched${key}, which passes the name over that bundle only. No other block bundle of ${by} blocked it, so the query was allowed.${where}${part}`,
    };
  if (decision === "allow")
    return { short: "Allow bundle", subject, sentence: `The allow bundle ${bundle} matched${key}, so the query was allowed even if a block bundle lists the name.${where}${part}` };
  if (decision === "rewrite") return { short: "Rewrite rule", subject, sentence: `A rule of the bundle ${bundle} matched${key} and replaced the answer.${where}${part}` };
  return { short: "Bundle", subject, sentence: `The bundle ${bundle} matched${key}.${where}${part}` };
}

/** Where it matched, when that wasn't the name asked for. */
function whereMatched(r: Reason): string {
  if (!r.stage || r.stage === "query") return "";
  const value = r.value ? ` (${r.value})` : "";
  return ` It matched ${stageText(r.stage)}${value}, not the name asked for.`;
}

/**
 * Why a query got its decision. `decision` is the record's; the reason alone does not say whether
 * a bundle allowed or blocked, nor whether a lookup gave a verdict: `lookups` does.
 */
export function reasonWords(
  decision: string | undefined,
  reason: unknown,
  profile?: string | null,
  lookups?: Lookups,
  nameOf: NameOf = (_, id) => id,
): ReasonWords {
  const r = asReason(reason);
  const by = profile ? `the profile ${nameOf("profile", profile)}` : "the profile";
  if (!r) return wordsWithoutReason(decision, by);
  if (r.kind === "temp_allow" || r.allow_id) {
    return {
      short: "Temporary allow",
      subject: r.allow_id ? { kind: "allow", id: r.allow_id } : undefined,
      sentence: "A temporary allow let this through: the device had allowed the blocked name for itself for a limited time.",
    };
  }
  if (r.kind === "lookup" || r.provider) return lookupWords(decision, r, by, whereMatched(r), lookups, nameOf);
  if (r.kind === "forward") return { short: "Forward zone", sentence: "A forward zone answered this query. Filtering rules did not decide it." };
  if (r.kind === "local") return { short: "Answered by the edge", sentence: "The edge answers this special name itself. Filtering rules did not decide it." };
  if (r.bundle) return bundleWords(decision, r, r.bundle, by, whereMatched(r), nameOf);
  return wordsWithoutReason(r.step === 6 || decision === "allow" ? "allow" : undefined, by);
}
