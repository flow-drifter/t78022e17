export interface ActivationTarget {
  config?: string;
  bundle?: string;
  verdict_set?: string;
  assignment?: string;
  head?: string;
}

export interface ActivationDetails {
  edge?: string;
  target?: ActivationTarget;
  part?: string;
  stage?: string;
  reason?: string;
  /** When DNS stops on the gateway's UniFi networks unless the new version runs before. */
  dns_ends?: string;
}

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" && value !== "" ? value : undefined;
}

/** Extracts structured fields from an `edge_activation_failed` alert's `details` payload. */
export function parseActivationDetails(details: unknown): ActivationDetails {
  if (!details || typeof details !== "object" || Array.isArray(details)) return {};
  const d = details as Record<string, unknown>;
  const rawTarget =
    d.target && typeof d.target === "object" && !Array.isArray(d.target)
      ? (d.target as Record<string, unknown>)
      : null;
  const target: ActivationTarget | undefined = rawTarget
    ? {
        config: nonEmptyString(rawTarget.config),
        bundle: nonEmptyString(rawTarget.bundle),
        verdict_set: nonEmptyString(rawTarget.verdict_set),
        assignment: nonEmptyString(rawTarget.assignment),
        head: nonEmptyString(rawTarget.head),
      }
    : undefined;
  return {
    edge: nonEmptyString(d.edge),
    stage: nonEmptyString(d.stage),
    part: nonEmptyString(d.part),
    reason: nonEmptyString(d.reason),
    dns_ends: nonEmptyString(d.dns_ends),
    target,
  };
}
