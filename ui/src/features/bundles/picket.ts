import type { BundleDef, BundleFeed } from "../../api/types";

/** Which of Picket's entries are off when `feeds` is what `saved` shall have: those that it leaves out. */
export function picketOff(saved: BundleDef, feeds: readonly BundleFeed[]): string[] {
  const on = new Set(feeds.map((m) => m.feed));
  return [...new Set([...(saved.picket_off ?? []), ...(saved.picket ?? [])])].filter((id) => !on.has(id));
}

/** The ignore bundle of a block bundle that sets none. */
const DEFAULT_IGNORE = "ignore-common";

/** Which ignore bundle a block bundle uses, or null for none. */
export const ignoreBundleOf = ({ ignore }: Pick<BundleDef, "ignore">) => (ignore ? ignore.bundle : DEFAULT_IGNORE);

/** Whether two settings of it are the same. Picket's default and the same bundle chosen are not. */
export const sameIgnore = (a: BundleDef["ignore"], b: BundleDef["ignore"]) => a?.bundle === b?.bundle;

/** The block bundles that leave out what an ignore bundle holds. */
export const ignoringBundles = <T extends BundleDef>(id: string, bundles: readonly T[]) =>
  bundles.filter((b) => (b.purpose ?? "block") === "block" && ignoreBundleOf(b) === id);
