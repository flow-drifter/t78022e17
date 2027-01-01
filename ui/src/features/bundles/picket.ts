import type { BundleDef, BundleFeed } from "@/api/types";

/** Which of Picket's entries are off when `feeds` is what `saved` shall have: those that it leaves out. */
export function picketOff(saved: BundleDef, feeds: readonly BundleFeed[]): string[] {
  const on = new Set(feeds.map((m) => m.feed));
  return [...new Set([...(saved.picket_off ?? []), ...(saved.picket ?? [])])].filter((id) => !on.has(id));
}
