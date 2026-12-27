import { useState } from "react";
import { ApiError } from "@/api/errors";
import { escapeControl } from "@/lib/text";
import { Note } from "../../console/primitives";
import { fmt } from "../../console/routes";

type Breadth = "broad" | "public_suffix" | "private_suffix";

/** Core's `409 broad_blocks_review` details: the broad blocks a save would make effective. */
interface BroadReview {
  total: number;
  /** There were too many rules to compare them all. */
  more: boolean;
  rules: { feed: string; rule: string; line: number | null; breadth: Breadth }[];
}

const BREADTH_LABELS: Record<Breadth, string> = {
  broad: "top-level domain, most names or a very large range",
  public_suffix: "public suffix",
  private_suffix: "suffix shared by many sites",
};

/** What a save sends, compared part by part: the version it is based on and its content. */
type Draft = readonly unknown[];

/**
 * Core's review of the broad blocks a draft would make effective. A save asks for one
 * (`review_broad`) unless `reviewOf` has it for exactly what is sent, so an edit made meanwhile
 * or another base is reviewed again.
 */
export function useBroadReview() {
  const [answer, setAnswer] = useState<{ draft: Draft; review: BroadReview } | null>(null);
  return {
    reviewOf(draft: Draft): BroadReview | null {
      return answer?.draft.every((part, i) => part === draft[i]) ? answer.review : null;
    },
    /** Keeps core's review of `draft` and throws that nothing was saved; does nothing for any other error. */
    take(error: unknown, draft: Draft): void {
      if (!(error instanceof ApiError) || error.code !== "broad_blocks_review" || !error.details) return;
      setAnswer({ draft, review: error.details as unknown as BroadReview });
      throw new Error("Not saved. Review the broad blocks this change makes effective.", { cause: error });
    },
  };
}

function titleOf({ total, more }: BroadReview): string {
  if (!more) return `This change makes ${fmt(total)} broad ${total === 1 ? "block" : "blocks"} effective`;
  const count = total === 0 ? "" : `${fmt(total)} or more `;
  return `This change may make ${count}broad blocks effective`;
}

export function BroadReviewNote({
  review,
  feedName = (id) => id,
}: Readonly<{ review: BroadReview | null; feedName?: (id: string) => string }>) {
  if (!review) return null;
  const unlisted = review.total - review.rules.length;
  return (
    <div role="alert">
      <Note severity="warning" title={titleOf(review)}>
        <p>Many unrelated names can stop resolving. Save again to make the change anyway.</p>
        <ul>
          {review.rules.map((r) => (
            <li key={`${r.feed}:${r.line ?? ""}:${r.rule}`}>
              <code>{escapeControl(r.rule)}</code> in {escapeControl(feedName(r.feed))}
              {r.line === null ? "" : `, line ${fmt(r.line)}`} ({BREADTH_LABELS[r.breadth]})
            </li>
          ))}
        </ul>
        {unlisted > 0 && <p>And {fmt(unlisted)} more.</p>}
        {review.more && <p>There are too many rules to compare them all.</p>}
      </Note>
    </div>
  );
}
