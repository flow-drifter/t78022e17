// What a part of a guard's failure starts with when it goes on from the item before it: the guard
// splits a long one, as the edge cuts each item (`split_for_edge` in apps/picket-unifi-guard/src/check.rs).
const CONTINUES = "… ";

/** A health report's failures, each long one that came in parts put together again. */
export function wholeFailures(items: readonly string[]): string[] {
  const whole: string[] = [];
  for (const item of items) {
    const before = item.startsWith(CONTINUES) ? whole.pop() : undefined;
    whole.push(before === undefined ? item : `${before} ${item.slice(CONTINUES.length)}`);
  }
  return whole;
}
