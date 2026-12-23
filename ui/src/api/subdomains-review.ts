import { ApiError } from "@/api/errors";
import type { ParseSummary } from "@/api/types";

/** Where a feed's rules let something through (core's `feeds::attach::Place`). */
export type WidePlace =
  | { role: "allow"; bundle: string }
  | { role: "lookup_exclusion"; bundle: string; provider: string; profile: string | null };

/** An option of a feed that makes its rules cover subdomains (core's `ReachOption`). */
export type ReachOption = "domains_as" | "all_as_dns" | "important_all_as_dns";

/** Core's `409 subdomains_review` details: feeds that cover the subdomains of their names, and the places a save gives them. */
export interface SubdomainsReview {
  total: number;
  /** `accept_subdomains` of the same save: these feeds and places, and no others. */
  accept: string;
  feeds: {
    feed: string;
    places: WidePlace[];
    options: ReachOption[];
    /** Null before the feed's first run, or without the option they are for. */
    names: { names: number; samples: string[] } | null;
    all_rules: NonNullable<ParseSummary["all_rules"]> | null;
  }[];
}

/** `again`: the operator accepted an earlier review of the same save, and it now lets through something else. */
type Ask = (review: SubdomainsReview, again: boolean) => Promise<boolean>;
let ask: Ask | null = null;

/** Sets who asks the operator (one dialog for the whole console); returns how to take it back. */
export function onSubdomainsReview(next: Ask): () => void {
  ask = next;
  return () => {
    if (ask === next) ask = null;
  };
}

/**
 * Sends a save. When core refuses it for a review of what subdomains it lets through, asks the
 * operator and sends exactly the same save again with what they accepted, so it needs no form of its
 * own. It asks again when the save lets through something else by then.
 */
export async function withSubdomainsReview<T>(send: (accept: { accept_subdomains?: string }) => Promise<T>): Promise<T> {
  let accept: { accept_subdomains?: string } = {};
  for (;;) {
    try {
      return await send(accept);
    } catch (e) {
      if (!(e instanceof ApiError) || e.code !== "subdomains_review" || !e.details || !ask) throw e;
      const review = e.details as unknown as SubdomainsReview;
      if (!(await ask(review, accept.accept_subdomains !== undefined))) {
        throw new Error("Not saved. Turn off what makes the feed match subdomains, or accept them.", { cause: e });
      }
      accept = { accept_subdomains: review.accept };
    }
  }
}
