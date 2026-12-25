import { ApiError } from "@/api/errors";
import type { ParseSummary, Reviewed, ReviewBody, ReviewResult } from "@/api/types";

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

/** What the operator is asked about. */
export type WideFeeds = Omit<SubdomainsReview, "accept">;

/** `again`: the operator accepted an earlier review of the same save, and it now lets through something else. */
type Ask = (review: WideFeeds, again: boolean) => Promise<boolean>;
let ask: Ask | null = null;

const DECLINED = "Not saved. Turn off what makes the feed match subdomains, or accept them.";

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
        throw new Error(DECLINED, { cause: e });
      }
      accept = { accept_subdomains: review.accept };
    }
  }
}

/**
 * Sends a review of a provider's feeds. Core saves each feed on its own and answers with a result per
 * feed, so one answer can hold several refusals: asks the operator about all of them at once, and
 * sends only those feeds again, each with what was accepted for it.
 */
export async function withSubdomainsReviewPerFeed(body: ReviewBody, send: (body: ReviewBody) => Promise<Reviewed>): Promise<Reviewed> {
  const results = new Map<string, ReviewResult>();
  let next = body;
  for (;;) {
    for (const r of (await send(next)).results) results.set(r.feed, r);
    const refused = [...results.values()].flatMap((r) =>
      r.code === "subdomains_review" && r.details ? [{ result: r, review: r.details as SubdomainsReview }] : [],
    );
    if (refused.length === 0 || !ask) break;
    const wide = {
      total: refused.reduce((sum, { review }) => sum + review.total, 0),
      feeds: refused.flatMap(({ review }) => review.feeds),
    };
    if (!(await ask(wide, next.accept_subdomains !== undefined))) {
      for (const { result } of refused) results.set(result.feed, { ...result, message: DECLINED });
      break;
    }
    next = {
      ...body,
      feeds: refused.map(({ result }) => result.feed),
      accept_subdomains: Object.fromEntries(refused.map(({ result, review }) => [result.feed, review.accept])),
    };
  }
  return { results: [...results.values()] };
}
