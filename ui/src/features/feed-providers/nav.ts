// The sidebar's figure on Feed providers (DESIGN §2): the new feeds that wait for a review. Kept
// apart from the pages so the sidebar does not load them.
import { useReviewQueue } from "@/api/queries";
import type { NavCount } from "@/nav/types";

/** The new feeds waiting, as core's review queue counts them; "?" when it could not be read. */
export function useReviewCount(): NavCount | null {
  const q = useReviewQueue();
  if (q.data === undefined) return q.error ? { n: null, label: "New feeds to review: not known" } : null;
  return q.data.length === 0 ? null : { n: q.data.length, label: q.data.length === 1 ? "1 new feed to review" : `${q.data.length} new feeds to review` };
}
