import { searchText } from "@/lib/time-range";

// Kept apart from the page so the route file does not pull the page's code into the first chunk.

/** `/new/listener`: the edge the new listener starts assigned to. */
export interface NewListenerSearch {
  edge?: string;
}

export function parseNewListenerSearch(s: Record<string, unknown>): NewListenerSearch {
  return { edge: searchText(s.edge, 128) };
}

/** The key a listener's change is followed under (features/rollout/follow.ts). */
export const listenerFollowKey = (id: string) => `listener:${id}`;
/** A change to the listeners as a whole (a delete) is followed under this. */
export const LISTENERS_FOLLOW = "listeners:list";
