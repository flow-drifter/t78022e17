import { useState } from "react";
import { ApiError } from "@/api/errors";
import { escapeControl } from "@/lib/text";
import { Note } from "../../console/primitives";
import { fmt } from "../../console/routes";

type Breadth = "broad" | "public_suffix" | "private_suffix";

/** Core's `409 broad_blocks_review` details: the broad blocks a save would make effective. */
interface BroadReview {
  total: number;
  rules: { feed: string; rule: string; line: number | null; breadth: Breadth }[];
}

const BREADTH_LABELS: Record<Breadth, string> = {
  broad: "top-level domain, most names or a very large range",
  public_suffix: "public suffix",
  private_suffix: "suffix shared by many sites",
};

function broadReviewOf(error: unknown): BroadReview | null {
  if (!(error instanceof ApiError) || error.code !== "broad_blocks_review" || !error.details) return null;
  return error.details as unknown as BroadReview;
}

/**
 * Asks core to refuse a save that makes broad blocks effective until they are reviewed. The
 * first save sends `reviewBroad`; once core has answered with the rules, the next one doesn't.
 * Clear it when the draft changes.
 */
export function useBroadReview() {
  const [review, setReview] = useState<BroadReview | null>(null);
  return {
    review,
    reviewBroad: review === null,
    clear: () => setReview(null),
    /** True when `error` is core's review, now shown; any other error is the caller's. */
    take(error: unknown): boolean {
      const found = broadReviewOf(error);
      if (found) setReview(found);
      return found !== null;
    },
  };
}

export function BroadReviewNote({
  review,
  feedName = (id) => id,
}: Readonly<{ review: BroadReview | null; feedName?: (id: string) => string }>) {
  if (!review) return null;
  const more = review.total - review.rules.length;
  return (
    <div role="alert">
      <Note
        severity="warning"
        title={`This change makes ${fmt(review.total)} broad ${review.total === 1 ? "block" : "blocks"} effective`}
      >
        <p>Many unrelated names can stop resolving. Nothing is saved yet. Save again to make the change anyway.</p>
        <ul>
          {review.rules.map((r) => (
            <li key={`${r.feed}:${r.line ?? ""}:${r.rule}`}>
              <code>{escapeControl(r.rule)}</code> in {escapeControl(feedName(r.feed))}
              {r.line === null ? "" : `, line ${fmt(r.line)}`} ({BREADTH_LABELS[r.breadth]})
            </li>
          ))}
        </ul>
        {more > 0 && <p>And {fmt(more)} more.</p>}
      </Note>
    </div>
  );
}
