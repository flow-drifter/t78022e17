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
export function uncheckedWords(decision: string | undefined, reason: unknown, unchecked: readonly string[]): ReasonWords | undefined {
  const [first] = unchecked;
  if (decision !== "servfail" || first === undefined || asReason(reason)) return undefined;
  return {
    short: "Refused: not checked",
    subject: { kind: "bundle", id: first },
    sentence: `The edge could not check the name, or an address or alias in its answer, against ${unchecked.join(", ")}, so it refused it with SERVFAIL. It is not known to be blocked.`,
  };
}

/**
 * Why a query got its decision. `decision` is the record's; the reason alone does not say whether
 * a bundle allowed or blocked.
 */
export function reasonWords(decision: string | undefined, reason: unknown, profile?: string | null): ReasonWords {
  const r = asReason(reason);
  const by = profile ? `the profile ${profile}` : "the profile";
  if (!r) {
    if (decision === "allow") return { short: "No rule matched", sentence: `No rule of the bundles ${by} uses matched, so the query was answered normally.` };
    if (decision === "refused") return { short: "Not admitted", sentence: "The edge refused the query: the source or the query was not admitted." };
    if (decision === "servfail") return { short: "No answer", sentence: "No answer could be produced, so the device got SERVFAIL." };
    return { short: "Not reported", sentence: "The edge did not report what decided this query." };
  }
  const value = r.value ? ` (${r.value})` : "";
  const where = r.stage && r.stage !== "query" ? ` It matched ${stageText(r.stage)}${value}, not the name asked for.` : "";
  const key = r.key ? ` on the entry ${r.key}` : "";
  if (r.kind === "temp_allow" || r.allow_id) {
    return {
      short: "Temporary allow",
      subject: r.allow_id ? { kind: "allow", id: r.allow_id } : undefined,
      sentence: "A temporary allow let this through: the device had allowed the blocked name for itself for a limited time.",
    };
  }
  if (r.kind === "lookup" || r.provider) {
    const p = r.provider ?? "a lookup provider";
    return {
      short: "Lookup provider",
      subject: r.provider ? { kind: "provider", id: r.provider } : undefined,
      sentence:
        decision === "block"
          ? `The lookup provider ${p} gave a block verdict before the answer was sent, so the query was blocked.${where}`
          : `The lookup provider ${p} decided this query.${where}`,
    };
  }
  if (r.kind === "forward") return { short: "Forward zone", sentence: "A forward zone answered this query. Filtering rules did not decide it." };
  if (r.kind === "local") return { short: "Answered by the edge", sentence: "The edge answers this special name itself. Filtering rules did not decide it." };
  if (r.bundle) {
    const subject = { kind: "bundle" as const, id: r.bundle };
    const part = r.cold ? " The entry is in the bundle's on-disk part." : "";
    if (decision === "block")
      return { short: "Block bundle", subject, sentence: `The block bundle ${r.bundle} matched${key}, and ${by} uses that bundle, so the query was blocked.${where}${part}` };
    // Step 3 with an answer: an exception rule inside a block bundle let the name past that bundle
    // only (edge dns/filter.rs `ladder`: the other block bundles were still read, and none blocked).
    if (decision === "allow" && r.step === 3)
      return {
        short: "Exception rule",
        subject,
        sentence: `An exception rule in the block bundle ${r.bundle} matched${key}, which passes the name over that bundle only. No other block bundle of ${by} blocked it, so the query was answered.${where}${part}`,
      };
    if (decision === "allow")
      return { short: "Allow bundle", subject, sentence: `The allow bundle ${r.bundle} matched${key}, so the query was answered even if a block bundle lists the name.${where}${part}` };
    if (decision === "rewrite") return { short: "Rewrite rule", subject, sentence: `A rule of the bundle ${r.bundle} matched${key} and replaced the answer.${where}${part}` };
    return { short: "Bundle", subject, sentence: `The bundle ${r.bundle} matched${key}.${where}${part}` };
  }
  if (r.step === 6 || decision === "allow") return { short: "No rule matched", sentence: `No rule of the bundles ${by} uses matched, so the query was answered normally.` };
  return { short: "Not reported", sentence: "The edge did not report what decided this query." };
}
